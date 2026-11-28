mod helper;

use crate::client;
use crate::protocol::{DEFAULT_TIMEOUT_SECS, IO_TIMEOUT, Kind, Secret, Source, Status, Submission};
use anyhow::{Context, Result, ensure};
use futures_util::future::{AbortHandle, Abortable, BoxFuture};
use futures_util::stream::{FuturesUnordered, StreamExt, TryStreamExt};
use rustix::process::{getpid, getuid};
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::time::Duration;
use tokio::signal::unix::{SignalKind, signal};
use uuid::Uuid;
use zbus::fdo::DBusProxy;
use zbus::message::{Flags, Header, Message, Type};
use zbus::names::{BusName, OwnedUniqueName, WellKnownName};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Str};
use zbus::{Connection, MatchRule, MessageStream};
use zeroize::Zeroizing;

const AUTHORITY: &str = "org.freedesktop.PolicyKit1";
const AGENT: &str = "org.freedesktop.PolicyKit1.AuthenticationAgent";
const AGENT_PATH: &str = "/org/freedesktop/PolicyKit1/AuthenticationAgent";
const BUS: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";
const FAILED: &str = "org.freedesktop.PolicyKit1.Error.Failed";
const CANCELLED: &str = "org.freedesktop.PolicyKit1.Error.Cancelled";
const INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const MAX_PENDING: usize = 32;

const INTROSPECTION: &str = r#"<node>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg name="xml_data" type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.PolicyKit1.AuthenticationAgent">
    <method name="BeginAuthentication">
      <arg name="action_id" type="s" direction="in"/>
      <arg name="message" type="s" direction="in"/>
      <arg name="icon_name" type="s" direction="in"/>
      <arg name="details" type="a{ss}" direction="in"/>
      <arg name="cookie" type="s" direction="in"/>
      <arg name="identities" type="a(sa{sv})" direction="in"/>
    </method>
    <method name="CancelAuthentication"><arg name="cookie" type="s" direction="in"/></method>
  </interface>
</node>"#;

#[derive(clap::Parser)]
#[command(
    name = "upe-polkit-agent",
    version,
    about = "Forward polkit authentication to uped"
)]
pub struct Args;

type Identity = (String, HashMap<String, OwnedValue>);
type BeginBody<'a> = (
    String,
    String,
    &'a str,
    BTreeMap<String, String>,
    &'a str,
    Vec<Identity>,
);

#[zbus::proxy(
    interface = "org.freedesktop.PolicyKit1.Authority",
    default_service = "org.freedesktop.PolicyKit1",
    default_path = "/org/freedesktop/PolicyKit1/Authority",
    gen_blocking = false
)]
trait Authority {
    fn register_authentication_agent(
        &self,
        subject: &Identity,
        locale: &str,
        path: &str,
    ) -> zbus::Result<()>;
    fn unregister_authentication_agent(&self, subject: &Identity, path: &str) -> zbus::Result<()>;
}

#[zbus::proxy(
    interface = "org.freedesktop.login1.Manager",
    default_service = "org.freedesktop.login1",
    default_path = "/org/freedesktop/login1",
    gen_blocking = false
)]
trait LoginManager {
    fn get_session(&self, session: &str) -> zbus::Result<OwnedObjectPath>;
    #[zbus(name = "GetSessionByPID")]
    fn get_session_by_pid(&self, pid: u32) -> zbus::Result<OwnedObjectPath>;
}

#[zbus::proxy(
    interface = "org.freedesktop.login1.Session",
    default_service = "org.freedesktop.login1",
    gen_blocking = false
)]
trait LoginSession {
    #[zbus(property)]
    fn id(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn user(&self) -> zbus::Result<(u32, OwnedObjectPath)>;
    #[zbus(property, name = "Type")]
    fn session_type(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn remote(&self) -> zbus::Result<bool>;
}

async fn session_subject(connection: &Connection) -> Result<Identity> {
    let manager = LoginManagerProxy::new(connection).await?;
    let path = if let Some(session) = std::env::var("XDG_SESSION_ID")
        .ok()
        .filter(|id| !id.is_empty())
    {
        manager.get_session(&session).await?
    } else {
        manager
            .get_session_by_pid(getpid().as_raw_nonzero().get() as u32)
            .await?
    };
    let session = LoginSessionProxy::builder(connection)
        .path(path)?
        .build()
        .await?;
    ensure!(
        session.user().await?.0 == getuid().as_raw(),
        "polkit session belongs to another user"
    );
    ensure!(
        !session.remote().await?
            && matches!(session.session_type().await?.as_str(), "wayland" | "x11"),
        "polkit agent requires a local Wayland or X11 session"
    );
    Ok((
        "unix-session".into(),
        HashMap::from([(
            "session-id".into(),
            OwnedValue::from(Str::from(session.id().await?)),
        )]),
    ))
}

pub async fn run() -> Result<()> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut stop = std::pin::pin!(async {
        tokio::select! {
            _ = interrupt.recv() => {},
            _ = terminate.recv() => {},
        }
    });
    let locale = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .find_map(|var| std::env::var(var).ok().filter(|value| !value.is_empty()))
        .unwrap_or_else(|| "C.UTF-8".to_owned());
    loop {
        let (connection, mut messages, owner, authority, subject) = tokio::select! {
            _ = &mut stop => return Ok(()),
            registration = register(&locale) => registration?,
        };
        let mut agent = Agent::new(owner);
        let stopped = tokio::select! {
            biased;
            _ = &mut stop => true,
            result = agent.serve(&connection, &mut messages) => { result?; false }
        };
        drop(agent);
        drop(messages);
        if stopped {
            let _ = tokio::time::timeout(
                IO_TIMEOUT,
                authority.unregister_authentication_agent(&subject, AGENT_PATH),
            )
            .await;
            return Ok(());
        }
        // The registration is bound to the old authority connection. Drop it before re-registering.
        drop(authority);
        connection.close().await?;
    }
}

async fn register(
    locale: &str,
) -> Result<(
    Connection,
    MessageStream,
    OwnedUniqueName,
    AuthorityProxy<'static>,
    Identity,
)> {
    let connection = zbus::connection::Builder::system()?
        .method_timeout(IO_TIMEOUT)
        .build()
        .await?;
    let subject = session_subject(&connection)
        .await
        .context("resolve the graphical logind session (check XDG_SESSION_ID)")?;
    register_on(connection, subject, locale).await
}

async fn register_on(
    connection: Connection,
    subject: Identity,
    locale: &str,
) -> Result<(
    Connection,
    MessageStream,
    OwnedUniqueName,
    AuthorityProxy<'static>,
    Identity,
)> {
    let bus = DBusProxy::new(&connection).await?;
    let name = BusName::try_from(AUTHORITY)?;
    if !bus.name_has_owner(name.clone()).await? {
        bus.start_service_by_name(WellKnownName::try_from(AUTHORITY)?, 0)
            .await?;
    }
    // Listen on one stream so Begin, Cancel, and owner changes are handled in wire order.
    let mut messages = MessageStream::from(&connection);
    messages.set_max_queued(128);
    bus.add_match_rule(
        MatchRule::builder()
            .msg_type(Type::Signal)
            .sender(BUS)?
            .path(BUS_PATH)?
            .interface(BUS)?
            .member("NameOwnerChanged")?
            .add_arg(AUTHORITY)?
            .build(),
    )
    .await?;
    let owner = bus
        .get_name_owner(name)
        .await
        .context("find the polkit authority")?;
    let authority = AuthorityProxy::builder(&connection)
        .destination(owner.clone())?
        .build()
        .await?;
    authority
        .register_authentication_agent(&subject, locale, AGENT_PATH)
        .await
        .context("register the polkit authentication agent")?;
    Ok((connection, messages, owner, authority, subject))
}

#[cfg(test)]
#[derive(Clone)]
struct HelperOverride {
    socket: std::path::PathBuf,
    expected_uid: u32,
}

struct Pending {
    id: Uuid,
    cookie: Zeroizing<String>,
    abort: AbortHandle,
}

struct Agent {
    owner: OwnedUniqueName,
    pending: Vec<Pending>,
    jobs: FuturesUnordered<BoxFuture<'static, (Uuid, Message)>>,
    #[cfg(test)]
    helper: Option<HelperOverride>,
}

impl Agent {
    fn new(owner: OwnedUniqueName) -> Self {
        Self {
            owner,
            pending: Vec::new(),
            jobs: FuturesUnordered::new(),
            #[cfg(test)]
            helper: None,
        }
    }

    #[cfg(test)]
    fn with_socket_helper(
        owner: OwnedUniqueName,
        socket: std::path::PathBuf,
        expected_uid: u32,
    ) -> Self {
        Self {
            owner,
            pending: Vec::new(),
            jobs: FuturesUnordered::new(),
            helper: Some(HelperOverride {
                socket,
                expected_uid,
            }),
        }
    }

    async fn serve(&mut self, connection: &Connection, messages: &mut MessageStream) -> Result<()> {
        loop {
            tokio::select! {
                biased;
                message = messages.try_next() => {
                    let message = message?.context("polkit system bus disconnected")?;
                    if self.authority_left(&message) {
                        return Ok(());
                    }
                    if let Some(reply) = self.handle(&message)? {
                        connection.send(&reply).await?;
                    }
                }
                Some((id, reply)) = self.jobs.next(), if !self.jobs.is_empty() => {
                    self.pending.retain(|pending| pending.id != id);
                    connection.send(&reply).await?;
                }
            }
        }
    }

    fn authority_left(&self, message: &Message) -> bool {
        let header = message.header();
        if header.message_type() != Type::Signal
            || header.sender().map(|sender| sender.as_str()) != Some(BUS)
            || header.path().map(|path| path.as_str()) != Some(BUS_PATH)
            || header.interface().map(|name| name.as_str()) != Some(BUS)
            || header.member().map(|member| member.as_str()) != Some("NameOwnerChanged")
        {
            return false;
        }
        message
            .body()
            .deserialize::<(&str, &str, &str)>()
            .is_ok_and(|(name, old, new)| {
                name == AUTHORITY && old == self.owner.as_str() && new != old
            })
    }

    fn handle(&mut self, message: &Message) -> zbus::Result<Option<Message>> {
        let header = message.header();
        if header.message_type() != Type::MethodCall
            || header.path().map(|path| path.as_str()) != Some(AGENT_PATH)
        {
            return Ok(None);
        }
        let no_reply = header.primary().flags().contains(Flags::NoReplyExpected);
        let member = header.member().map(|name| name.as_str());
        let interface = header.interface().map(|name| name.as_str());
        if interface == Some("org.freedesktop.DBus.Introspectable") && member == Some("Introspect")
        {
            return (!no_reply)
                .then(|| Message::method_return(&header)?.build(&INTROSPECTION))
                .transpose();
        }
        if interface.is_some_and(|name| name != AGENT) {
            return if no_reply {
                Ok(None)
            } else {
                error(
                    &header,
                    "org.freedesktop.DBus.Error.UnknownInterface",
                    "unknown interface",
                )
            };
        }
        if header.sender().map(|sender| sender.as_str()) != Some(self.owner.as_str()) {
            return if no_reply {
                Ok(None)
            } else {
                error(
                    &header,
                    "org.freedesktop.DBus.Error.AccessDenied",
                    "caller is not the registered polkit authority",
                )
            };
        }
        let reply = match member {
            Some("BeginAuthentication") if no_reply => return Ok(None),
            Some("BeginAuthentication") => self.begin(message, &header),
            Some("CancelAuthentication") => self.cancel(message, &header),
            _ => error(
                &header,
                "org.freedesktop.DBus.Error.UnknownMethod",
                "unknown method",
            ),
        }?;
        Ok(if no_reply { None } else { reply })
    }

    fn begin(&mut self, message: &Message, header: &Header<'_>) -> zbus::Result<Option<Message>> {
        let body = message.body();
        let Ok((action, message, _icon, details, cookie, identities)) =
            body.deserialize::<BeginBody<'_>>()
        else {
            return error(header, INVALID_ARGS, "invalid authentication request");
        };
        if !valid_cookie(cookie) || action.is_empty() {
            return error(header, INVALID_ARGS, "invalid authentication request");
        }
        if self
            .pending
            .iter()
            .any(|pending| pending.cookie.as_str() == cookie)
        {
            return error(header, FAILED, "authentication already pending");
        }
        if self.pending.len() == MAX_PENDING {
            return error(header, FAILED, "too many pending polkit authentications");
        }
        let mut request = Submission::new(Kind::Secret, Source::Polkit, String::new());
        request.description = message;
        request.context.polkit_action = Some(action);
        request.context.polkit_details = details;
        if request.validate().is_err() {
            return error(header, INVALID_ARGS, "invalid authentication metadata");
        }
        let success = Message::method_return(header)?.build(&())?;
        let failure = Message::error(header, FAILED)?.build(&"polkit authentication failed")?;
        let cancelled =
            Message::error(header, CANCELLED)?.build(&"polkit authentication cancelled")?;
        let id = Uuid::new_v4();
        let cookie = Zeroizing::new(cookie.to_owned());
        let (abort, registration) = AbortHandle::new_pair();
        self.pending.push(Pending {
            id,
            cookie: cookie.clone(),
            abort,
        });
        #[cfg(test)]
        let helper_override = self.helper.clone();
        self.jobs.push(Box::pin(async move {
            let result = Abortable::new(
                tokio::time::timeout(
                    Duration::from_secs(DEFAULT_TIMEOUT_SECS),
                    authenticate(
                        identities,
                        cookie,
                        request,
                        #[cfg(test)]
                        helper_override,
                    ),
                ),
                registration,
            )
            .await;
            let reply = match result {
                Ok(Ok(Ok(helper::Conversation::Success))) => success,
                Err(_) | Ok(Err(_)) | Ok(Ok(Ok(helper::Conversation::Cancelled))) => cancelled,
                _ => failure,
            };
            (id, reply)
        }));
        Ok(None)
    }

    fn cancel(&mut self, message: &Message, header: &Header<'_>) -> zbus::Result<Option<Message>> {
        let body = message.body();
        let Ok(cookie) = body.deserialize::<&str>() else {
            return error(header, INVALID_ARGS, "invalid cancellation request");
        };
        let Some(pending) = self
            .pending
            .iter()
            .find(|pending| pending.cookie.as_str() == cookie)
        else {
            return error(header, FAILED, "no matching pending authentication");
        };
        pending.abort.abort();
        Ok(Some(Message::method_return(header)?.build(&())?))
    }
}

fn error(header: &Header<'_>, name: &str, description: &str) -> zbus::Result<Option<Message>> {
    Ok(Some(Message::error(header, name)?.build(&description)?))
}

fn valid_cookie(cookie: &str) -> bool {
    !cookie.is_empty()
        && cookie.len() <= 4096
        && !cookie.bytes().any(|byte| matches!(byte, b'\n' | b'\r' | 0))
}

fn select_user(identities: Vec<Identity>) -> Result<OsString> {
    let own_uid = getuid().as_raw();
    let mut candidates: Vec<u32> = identities
        .iter()
        .filter_map(|(kind, fields)| {
            (kind == "unix-user")
                .then(|| u32::try_from(fields.get("uid")?).ok())
                .flatten()
        })
        .collect();
    if let Some(index) = candidates.iter().position(|uid| *uid == own_uid) {
        candidates.swap(0, index);
    }
    for uid in candidates {
        if let Some(name) = helper::username(uid)? {
            return Ok(name);
        }
    }
    anyhow::bail!("polkit supplied no usable Unix user identity")
}

async fn authenticate(
    identities: Vec<Identity>,
    cookie: Zeroizing<String>,
    mut request: Submission,
    #[cfg(test)] helper_override: Option<HelperOverride>,
) -> Result<helper::Conversation> {
    let username = tokio::task::spawn_blocking(move || select_user(identities)).await??;
    request.title = format!("Authentication as {}", username.to_string_lossy());
    let prompt_fn = |prompt: String, notice: String, error: String| {
        let mut request = request.clone();
        request.prompt = prompt;
        if !notice.is_empty() && request.description.len() < 4096 {
            if !request.description.is_empty() {
                request.description.push('\n');
            }
            let end = helper::char_boundary(&notice, 4096 - request.description.len());
            request.description.push_str(&notice[..end]);
        }
        request.error = error;
        async move {
            let (status, secret) = client::submit(request).await?;
            match status {
                Status::Answered => Ok(Some(secret.context("uped returned no PAM response")?)),
                _ => Ok(None::<Secret>),
            }
        }
    };
    #[cfg(test)]
    if let Some(override_cfg) = helper_override {
        let socket = tokio::net::UnixStream::connect(&override_cfg.socket).await?;
        return helper::run_socket(
            socket,
            override_cfg.expected_uid,
            &username,
            &cookie,
            prompt_fn,
        )
        .await;
    }
    helper::run(&username, &cookie, prompt_fn).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon;
    use crate::protocol::Frontend;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};
    use zbus::zvariant::Endian;
    use zbus::zvariant::serialized::{Context, Data};

    async fn read_dbus_message(stream: &mut UnixStream) -> Result<Message> {
        let mut head = [0u8; 16];
        stream.read_exact(&mut head).await?;
        let endian = match head[0] {
            b'l' => Endian::Little,
            b'B' => Endian::Big,
            other => anyhow::bail!("unexpected D-Bus endian marker {other}"),
        };
        let (body_len, fields_len) = match endian {
            Endian::Little => (
                u32::from_le_bytes(head[4..8].try_into()?) as usize,
                u32::from_le_bytes(head[12..16].try_into()?) as usize,
            ),
            Endian::Big => (
                u32::from_be_bytes(head[4..8].try_into()?) as usize,
                u32::from_be_bytes(head[12..16].try_into()?) as usize,
            ),
        };
        let header_len = 16 + fields_len;
        let padded = (header_len + 7) & !7;
        let total = padded + body_len;
        let mut bytes = Vec::with_capacity(total);
        bytes.extend_from_slice(&head);
        bytes.resize(total, 0);
        stream.read_exact(&mut bytes[16..]).await?;
        let data = Data::new(bytes, Context::new_dbus(endian, 0));
        // SAFETY: bytes were framed directly from a valid D-Bus wire message.
        Ok(unsafe { Message::from_bytes(data)? })
    }

    async fn write_dbus_message(stream: &mut UnixStream, message: &Message) -> Result<()> {
        stream.write_all(message.data()).await?;
        stream.flush().await?;
        Ok(())
    }

    async fn accept_dbus_client(listener: &UnixListener) -> Result<UnixStream> {
        let (mut stream, _) = listener.accept().await?;
        let mut nul = [0u8; 1];
        stream.read_exact(&mut nul).await?;
        assert_eq!(nul[0], 0);
        let mut line = Vec::new();
        loop {
            line.clear();
            let mut byte = [0u8; 1];
            loop {
                stream.read_exact(&mut byte).await?;
                line.push(byte[0]);
                if line.ends_with(b"\r\n") {
                    break;
                }
            }
            if line.starts_with(b"AUTH ") {
                stream
                    .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                    .await?;
            } else if line.starts_with(b"NEGOTIATE_UNIX_FD") {
                stream.write_all(b"AGREE_UNIX_FD\r\n").await?;
            } else if line.starts_with(b"BEGIN") {
                break;
            }
        }
        stream.flush().await?;
        Ok(stream)
    }

    async fn complete_registration(
        bus: &mut UnixStream,
        authority_owner: &str,
        expected_session: &str,
    ) -> Result<()> {
        loop {
            let msg = read_dbus_message(bus).await?;
            let header = msg.header();
            if header.message_type() != Type::MethodCall {
                continue;
            }
            let member = header.member().map(|m| m.as_str()).unwrap_or("");
            let reply = match member {
                "Hello" => Message::method_return(&header)?
                    .sender(BUS)?
                    .build(&":1.1")?,
                "NameHasOwner" => Message::method_return(&header)?.sender(BUS)?.build(&true)?,
                "AddMatch" => Message::method_return(&header)?.sender(BUS)?.build(&())?,
                "GetNameOwner" => Message::method_return(&header)?
                    .sender(BUS)?
                    .build(&authority_owner)?,
                "RegisterAuthenticationAgent" => {
                    let (subject, locale, path): (Identity, String, String) =
                        msg.body().deserialize()?;
                    assert_eq!(subject.0, "unix-session");
                    assert_eq!(
                        String::try_from(subject.1.get("session-id").unwrap().clone()).unwrap(),
                        expected_session
                    );
                    assert_eq!(locale, "C.UTF-8");
                    assert_eq!(path, AGENT_PATH);
                    let reply = Message::method_return(&header)?
                        .sender(authority_owner)?
                        .build(&())?;
                    write_dbus_message(bus, &reply).await?;
                    return Ok(());
                }
                other => anyhow::bail!("unexpected registration call: {other}"),
            };
            write_dbus_message(bus, &reply).await?;
        }
    }

    fn begin_call(sender: &str, action: &str, cookie: &str, uid: u32) -> Message {
        let details = BTreeMap::from([("unit".to_owned(), "sshd.service".to_owned())]);
        let identities = vec![(
            "unix-user".to_owned(),
            HashMap::from([("uid".to_owned(), OwnedValue::from(uid))]),
        )];
        Message::method_call(AGENT_PATH, "BeginAuthentication")
            .unwrap()
            .interface(AGENT)
            .unwrap()
            .sender(sender)
            .unwrap()
            .destination(":1.1")
            .unwrap()
            .build(&(
                action,
                "Authenticate to manage unit",
                "",
                details,
                cookie,
                identities,
            ))
            .unwrap()
    }

    fn cancel_call(sender: &str, cookie: &str) -> Message {
        Message::method_call(AGENT_PATH, "CancelAuthentication")
            .unwrap()
            .interface(AGENT)
            .unwrap()
            .sender(sender)
            .unwrap()
            .destination(":1.1")
            .unwrap()
            .build(&cookie)
            .unwrap()
    }

    async fn wait_for_pending(prompt: &str) -> crate::protocol::Request {
        for _ in 0..100 {
            if let Ok(snapshot) = client::snapshot().await
                && let Some(req) = snapshot
                    .pending
                    .iter()
                    .find(|item| item.submission.prompt == prompt)
            {
                return req.clone();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("timed out waiting for pending request {prompt:?}");
    }

    async fn wait_for_no_pending() {
        for _ in 0..100 {
            if let Ok(snapshot) = client::snapshot().await
                && snapshot.pending.is_empty()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("timed out waiting for pending requests to clear");
    }

    #[tokio::test]
    async fn agent_enforces_sender_exchanges_pam_with_uped_and_cancels_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().join("runtime");
        std::fs::create_dir(&runtime).unwrap();
        // SAFETY: Only this unit test in the binary mutates XDG_RUNTIME_DIR.
        unsafe { std::env::set_var("XDG_RUNTIME_DIR", &runtime) };

        let daemon_task = tokio::spawn(async {
            let _ = daemon::run(60).await;
        });
        for _ in 0..100 {
            if runtime.join("upe/frontend.sock").exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(runtime.join("upe/frontend.sock").exists());

        let uid = getuid().as_raw();
        let expected_user = helper::username(uid)
            .unwrap()
            .unwrap()
            .to_string_lossy()
            .into_owned();

        // Start a mock socket helper that serves 4 sequential sessions:
        // 1) multi-turn SUCCESS
        // 2) user-denied (EOF after prompt)
        // 3) helper FAILURE
        // 4) cancelled mid-prompt via CancelAuthentication (must observe EOF)
        let helper_path = dir.path().join("helper.socket");
        let helper_listener = UnixListener::bind(&helper_path).unwrap();
        let helper_user = expected_user.clone();
        let (cancel_eof_tx, cancel_eof_rx) = tokio::sync::oneshot::channel::<()>();
        let helper_task = tokio::spawn(async move {
            let mut cancel_eof_tx = Some(cancel_eof_tx);
            for round in 0..4 {
                let (stream, _) = helper_listener.accept().await.unwrap();
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut user = String::new();
                let mut cookie = String::new();
                reader.read_line(&mut user).await.unwrap();
                reader.read_line(&mut cookie).await.unwrap();
                assert_eq!(user.trim_end_matches('\n'), helper_user);
                match round {
                    0 => {
                        assert_eq!(cookie, "cookie-success\n");
                        w.write_all(
                            b"PAM_TEXT_INFO Notice text\nPAM_PROMPT_ECHO_OFF Password 1:\n",
                        )
                        .await
                        .unwrap();
                        let mut p1 = String::new();
                        reader.read_line(&mut p1).await.unwrap();
                        assert_eq!(p1, "first-secret\n");
                        w.write_all(b"PAM_ERROR_MSG Try code\nPAM_PROMPT_ECHO_ON Code 2:\n")
                            .await
                            .unwrap();
                        let mut p2 = String::new();
                        reader.read_line(&mut p2).await.unwrap();
                        assert_eq!(p2, "second-code\n");
                        w.write_all(b"SUCCESS\n").await.unwrap();
                    }
                    1 => {
                        assert_eq!(cookie, "cookie-deny\n");
                        w.write_all(b"PAM_PROMPT_ECHO_OFF Deny prompt:\n")
                            .await
                            .unwrap();
                        let mut buf = String::new();
                        let n = reader.read_line(&mut buf).await.unwrap();
                        assert_eq!(n, 0, "denied prompt must close helper stream");
                    }
                    2 => {
                        assert_eq!(cookie, "cookie-fail\n");
                        w.write_all(b"PAM_PROMPT_ECHO_OFF Fail prompt:\n")
                            .await
                            .unwrap();
                        let mut p = String::new();
                        reader.read_line(&mut p).await.unwrap();
                        assert_eq!(p, "wrong-pass\n");
                        w.write_all(b"FAILURE\n").await.unwrap();
                    }
                    3 => {
                        assert_eq!(cookie, "cookie-cancel\n");
                        w.write_all(b"PAM_PROMPT_ECHO_OFF Cancel prompt:\n")
                            .await
                            .unwrap();
                        let mut buf = String::new();
                        let n = reader.read_line(&mut buf).await.unwrap();
                        assert_eq!(n, 0, "CancelAuthentication must close helper stream");
                        if let Some(tx) = cancel_eof_tx.take() {
                            let _ = tx.send(());
                        }
                    }
                    _ => unreachable!(),
                }
            }
        });

        let bus_path = dir.path().join("bus");
        let bus_listener = UnixListener::bind(&bus_path).unwrap();
        let addr = format!("unix:path={}", bus_path.display());

        let server_accept = tokio::spawn(async move {
            let mut bus = accept_dbus_client(&bus_listener).await.unwrap();
            complete_registration(&mut bus, ":1.10", "3").await.unwrap();
            bus
        });

        let conn = zbus::connection::Builder::address(addr.as_str())
            .unwrap()
            .method_timeout(IO_TIMEOUT)
            .build()
            .await
            .unwrap();
        let subject = (
            "unix-session".into(),
            HashMap::from([("session-id".into(), OwnedValue::from(Str::from("3")))]),
        );
        let (conn, mut messages, owner, _authority, _subject) =
            register_on(conn, subject, "C.UTF-8").await.unwrap();
        let mut bus = server_accept.await.unwrap();

        let mut agent = Agent::with_socket_helper(owner, helper_path, uid);
        let serve_task = tokio::spawn(async move { agent.serve(&conn, &mut messages).await });

        // 1. Forged sender must be rejected with AccessDenied.
        let forged = begin_call(":1.99", "org.example.test", "cookie-forged", uid);
        let forged_serial = forged.primary_header().serial_num();
        write_dbus_message(&mut bus, &forged).await.unwrap();
        let reply = read_dbus_message(&mut bus).await.unwrap();
        assert_eq!(reply.message_type(), Type::Error);
        assert_eq!(reply.header().reply_serial(), Some(forged_serial));
        assert_eq!(
            reply.header().error_name().map(|n| n.as_str()),
            Some("org.freedesktop.DBus.Error.AccessDenied")
        );

        // 2. Legitimate multi-turn BeginAuthentication -> uped -> SUCCESS.
        let ok_call = begin_call(
            ":1.10",
            "org.freedesktop.systemd1.manage-units",
            "cookie-success",
            uid,
        );
        let ok_serial = ok_call.primary_header().serial_num();
        write_dbus_message(&mut bus, &ok_call).await.unwrap();

        let req1 = wait_for_pending("Password 1:").await;
        assert_eq!(req1.submission.source, Source::Polkit);
        assert_eq!(
            req1.submission.context.polkit_action.as_deref(),
            Some("org.freedesktop.systemd1.manage-units")
        );
        assert_eq!(
            req1.submission
                .context
                .polkit_details
                .get("unit")
                .map(String::as_str),
            Some("sshd.service")
        );
        assert!(req1.submission.description.contains("Notice text"));
        assert!(req1.submission.title.contains(&expected_user));
        client::change(Frontend::Answer {
            id: req1.id.to_string(),
            secret: Some(Secret::new(Zeroizing::new(b"first-secret".to_vec())).unwrap()),
        })
        .await
        .unwrap();

        let req2 = wait_for_pending("Code 2:").await;
        assert_eq!(req2.submission.error, "Try code");
        client::change(Frontend::Answer {
            id: req2.id.to_string(),
            secret: Some(Secret::new(Zeroizing::new(b"second-code".to_vec())).unwrap()),
        })
        .await
        .unwrap();

        let reply = read_dbus_message(&mut bus).await.unwrap();
        assert_eq!(reply.message_type(), Type::MethodReturn);
        assert_eq!(reply.header().reply_serial(), Some(ok_serial));

        // 3. Denied prompt in uped returns PolicyKit1.Error.Cancelled.
        let deny_call = begin_call(":1.10", "org.example.deny", "cookie-deny", uid);
        let deny_serial = deny_call.primary_header().serial_num();
        write_dbus_message(&mut bus, &deny_call).await.unwrap();
        let req = wait_for_pending("Deny prompt:").await;
        client::change(Frontend::Deny {
            id: req.id.to_string(),
        })
        .await
        .unwrap();
        let reply = read_dbus_message(&mut bus).await.unwrap();
        assert_eq!(reply.message_type(), Type::Error);
        assert_eq!(reply.header().reply_serial(), Some(deny_serial));
        assert_eq!(
            reply.header().error_name().map(|n| n.as_str()),
            Some(CANCELLED)
        );

        // 4. Helper FAILURE returns PolicyKit1.Error.Failed.
        let fail_call = begin_call(":1.10", "org.example.fail", "cookie-fail", uid);
        let fail_serial = fail_call.primary_header().serial_num();
        write_dbus_message(&mut bus, &fail_call).await.unwrap();
        let req = wait_for_pending("Fail prompt:").await;
        client::change(Frontend::Answer {
            id: req.id.to_string(),
            secret: Some(Secret::new(Zeroizing::new(b"wrong-pass".to_vec())).unwrap()),
        })
        .await
        .unwrap();
        let reply = read_dbus_message(&mut bus).await.unwrap();
        assert_eq!(reply.message_type(), Type::Error);
        assert_eq!(reply.header().reply_serial(), Some(fail_serial));
        assert_eq!(
            reply.header().error_name().map(|n| n.as_str()),
            Some(FAILED)
        );

        // 5. Forged CancelAuthentication is rejected while legitimate CancelAuthentication
        //    removes the pending uped request and closes the helper socket.
        let cancel_begin = begin_call(":1.10", "org.example.cancel", "cookie-cancel", uid);
        let cancel_begin_serial = cancel_begin.primary_header().serial_num();
        write_dbus_message(&mut bus, &cancel_begin).await.unwrap();
        let _req = wait_for_pending("Cancel prompt:").await;

        let forged_cancel = cancel_call(":1.99", "cookie-cancel");
        let forged_cancel_serial = forged_cancel.primary_header().serial_num();
        write_dbus_message(&mut bus, &forged_cancel).await.unwrap();
        let reply = read_dbus_message(&mut bus).await.unwrap();
        assert_eq!(reply.message_type(), Type::Error);
        assert_eq!(reply.header().reply_serial(), Some(forged_cancel_serial));
        assert_eq!(
            reply.header().error_name().map(|n| n.as_str()),
            Some("org.freedesktop.DBus.Error.AccessDenied")
        );
        assert_eq!(client::snapshot().await.unwrap().pending.len(), 1);

        let legit_cancel = cancel_call(":1.10", "cookie-cancel");
        let legit_cancel_serial = legit_cancel.primary_header().serial_num();
        write_dbus_message(&mut bus, &legit_cancel).await.unwrap();
        let r1 = read_dbus_message(&mut bus).await.unwrap();
        let r2 = read_dbus_message(&mut bus).await.unwrap();
        let replies = [r1, r2];
        let cancel_reply = replies
            .iter()
            .find(|m| m.header().reply_serial() == Some(legit_cancel_serial))
            .unwrap();
        assert_eq!(cancel_reply.message_type(), Type::MethodReturn);
        let begin_reply = replies
            .iter()
            .find(|m| m.header().reply_serial() == Some(cancel_begin_serial))
            .unwrap();
        assert_eq!(begin_reply.message_type(), Type::Error);
        assert_eq!(
            begin_reply.header().error_name().map(|n| n.as_str()),
            Some(CANCELLED)
        );
        wait_for_no_pending().await;
        tokio::time::timeout(Duration::from_secs(2), cancel_eof_rx)
            .await
            .unwrap()
            .unwrap();

        // 6. Race-safe back-to-back BeginAuthentication + CancelAuthentication queued together.
        let race_begin = begin_call(":1.10", "org.example.race", "cookie-race", uid);
        let race_begin_serial = race_begin.primary_header().serial_num();
        let race_cancel = cancel_call(":1.10", "cookie-race");
        let race_cancel_serial = race_cancel.primary_header().serial_num();
        write_dbus_message(&mut bus, &race_begin).await.unwrap();
        write_dbus_message(&mut bus, &race_cancel).await.unwrap();
        let r1 = read_dbus_message(&mut bus).await.unwrap();
        let r2 = read_dbus_message(&mut bus).await.unwrap();
        let replies = [r1, r2];
        let cancel_reply = replies
            .iter()
            .find(|m| m.header().reply_serial() == Some(race_cancel_serial))
            .unwrap();
        assert_eq!(cancel_reply.message_type(), Type::MethodReturn);
        let begin_reply = replies
            .iter()
            .find(|m| m.header().reply_serial() == Some(race_begin_serial))
            .unwrap();
        assert_eq!(begin_reply.message_type(), Type::Error);
        assert_eq!(
            begin_reply.header().error_name().map(|n| n.as_str()),
            Some(CANCELLED)
        );
        wait_for_no_pending().await;

        // 7. Authority leaving triggers clean exit from Agent::serve.
        let owner_changed = Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
            .unwrap()
            .sender(BUS)
            .unwrap()
            .build(&(AUTHORITY, ":1.10", ""))
            .unwrap();
        write_dbus_message(&mut bus, &owner_changed).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), serve_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        helper_task.await.unwrap();
        daemon_task.abort();
    }
}
