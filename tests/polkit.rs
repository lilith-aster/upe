use rustix::process::{Signal, getuid, kill_process};
use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::symlink;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use zbus::message::{Message, Type};
use zbus::zvariant::serialized::{Context, Data};
use zbus::zvariant::{Endian, ObjectPath, OwnedObjectPath, OwnedValue, Str, Value};

const AUTHORITY: &str = "org.freedesktop.PolicyKit1";
const AGENT: &str = "org.freedesktop.PolicyKit1.AuthenticationAgent";
const AGENT_PATH: &str = "/org/freedesktop/PolicyKit1/AuthenticationAgent";
const BUS: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";

type Identity = (String, HashMap<String, OwnedValue>);

async fn read_dbus_message(stream: &mut UnixStream) -> Message {
    let mut head = [0u8; 16];
    stream.read_exact(&mut head).await.unwrap();
    let endian = match head[0] {
        b'l' => Endian::Little,
        b'B' => Endian::Big,
        other => panic!("unexpected D-Bus endian marker {other}"),
    };
    let (body_len, fields_len) = match endian {
        Endian::Little => (
            u32::from_le_bytes(head[4..8].try_into().unwrap()) as usize,
            u32::from_le_bytes(head[12..16].try_into().unwrap()) as usize,
        ),
        Endian::Big => (
            u32::from_be_bytes(head[4..8].try_into().unwrap()) as usize,
            u32::from_be_bytes(head[12..16].try_into().unwrap()) as usize,
        ),
    };
    let header_len = 16 + fields_len;
    let padded = (header_len + 7) & !7;
    let total = padded + body_len;
    let mut bytes = Vec::with_capacity(total);
    bytes.extend_from_slice(&head);
    bytes.resize(total, 0);
    stream.read_exact(&mut bytes[16..]).await.unwrap();
    let data = Data::new(bytes, Context::new_dbus(endian, 0));
    // SAFETY: bytes were framed directly from a valid D-Bus wire message.
    unsafe { Message::from_bytes(data).unwrap() }
}

async fn write_dbus_message(stream: &mut UnixStream, message: &Message) {
    stream.write_all(message.data()).await.unwrap();
    stream.flush().await.unwrap();
}

async fn accept_dbus_client(listener: &UnixListener) -> UnixStream {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut nul = [0u8; 1];
    stream.read_exact(&mut nul).await.unwrap();
    assert_eq!(nul[0], 0);
    let mut line = Vec::new();
    loop {
        line.clear();
        let mut byte = [0u8; 1];
        loop {
            stream.read_exact(&mut byte).await.unwrap();
            line.push(byte[0]);
            if line.ends_with(b"\r\n") {
                break;
            }
        }
        if line.starts_with(b"AUTH ") {
            stream
                .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .await
                .unwrap();
        } else if line.starts_with(b"NEGOTIATE_UNIX_FD") {
            stream.write_all(b"AGREE_UNIX_FD\r\n").await.unwrap();
        } else if line.starts_with(b"BEGIN") {
            break;
        }
    }
    stream.flush().await.unwrap();
    stream
}

async fn serve_registration(bus: &mut UnixStream, authority_owner: &str, uid: u32, remote: bool) {
    let session_path = ObjectPath::try_from("/org/freedesktop/login1/session/_3").unwrap();
    let user_path = OwnedObjectPath::try_from("/org/freedesktop/login1/user/_1000").unwrap();
    loop {
        let msg = read_dbus_message(bus).await;
        let header = msg.header();
        if header.message_type() != Type::MethodCall {
            continue;
        }
        let member = header.member().map(|m| m.as_str()).unwrap_or("");
        match member {
            "Hello" => {
                let reply = Message::method_return(&header)
                    .unwrap()
                    .sender(BUS)
                    .unwrap()
                    .build(&":1.1")
                    .unwrap();
                write_dbus_message(bus, &reply).await;
            }
            "GetSession" => {
                let id: String = msg.body().deserialize().unwrap();
                assert_eq!(id, "3");
                let reply = Message::method_return(&header)
                    .unwrap()
                    .sender(":1.2")
                    .unwrap()
                    .build(&session_path)
                    .unwrap();
                write_dbus_message(bus, &reply).await;
            }
            "Get" => {
                let (iface, prop): (String, String) = msg.body().deserialize().unwrap();
                assert_eq!(iface, "org.freedesktop.login1.Session");
                let value: OwnedValue = match prop.as_str() {
                    "Id" => OwnedValue::from(Str::from("3")),
                    "User" => OwnedValue::try_from(Value::from((uid, user_path.clone()))).unwrap(),
                    "Type" => OwnedValue::from(Str::from("wayland")),
                    "Remote" => OwnedValue::from(remote),
                    other => panic!("unexpected session property {other}"),
                };
                let reply = Message::method_return(&header)
                    .unwrap()
                    .sender(":1.2")
                    .unwrap()
                    .build(&value)
                    .unwrap();
                write_dbus_message(bus, &reply).await;
            }
            "GetAll" => {
                let iface: String = msg.body().deserialize().unwrap();
                assert_eq!(iface, "org.freedesktop.login1.Session");
                let props: HashMap<&str, OwnedValue> = HashMap::from([
                    ("Id", OwnedValue::from(Str::from("3"))),
                    (
                        "User",
                        OwnedValue::try_from(Value::from((uid, user_path.clone()))).unwrap(),
                    ),
                    ("Type", OwnedValue::from(Str::from("wayland"))),
                    ("Remote", OwnedValue::from(remote)),
                ]);
                let reply = Message::method_return(&header)
                    .unwrap()
                    .sender(":1.2")
                    .unwrap()
                    .build(&props)
                    .unwrap();
                write_dbus_message(bus, &reply).await;
            }
            "NameHasOwner" => {
                let reply = Message::method_return(&header)
                    .unwrap()
                    .sender(BUS)
                    .unwrap()
                    .build(&true)
                    .unwrap();
                write_dbus_message(bus, &reply).await;
            }
            "AddMatch" | "RemoveMatch" => {
                let reply = Message::method_return(&header)
                    .unwrap()
                    .sender(BUS)
                    .unwrap()
                    .build(&())
                    .unwrap();
                write_dbus_message(bus, &reply).await;
            }
            "GetNameOwner" => {
                let reply = Message::method_return(&header)
                    .unwrap()
                    .sender(BUS)
                    .unwrap()
                    .build(&authority_owner)
                    .unwrap();
                write_dbus_message(bus, &reply).await;
            }
            "RegisterAuthenticationAgent" => {
                assert_eq!(header.signature().to_string(), "((sa{sv})ss)");
                let (subject, locale, path): (Identity, String, String) =
                    msg.body().deserialize().unwrap();
                assert_eq!(subject.0, "unix-session");
                assert_eq!(
                    String::try_from(subject.1.get("session-id").unwrap().clone()).unwrap(),
                    "3"
                );
                assert_eq!(locale, "C.UTF-8");
                assert_eq!(path, AGENT_PATH);
                let reply = Message::method_return(&header)
                    .unwrap()
                    .sender(authority_owner)
                    .unwrap()
                    .build(&())
                    .unwrap();
                write_dbus_message(bus, &reply).await;
                return;
            }
            other => panic!("unexpected method during registration: {other}"),
        }
    }
}

#[test]
fn polkit_agent_dispatches_by_subcommand_and_symlink() {
    let binary = env!("CARGO_BIN_EXE_upe");
    let dir = tempfile::tempdir().unwrap();
    let link = dir.path().join("upe-polkit-agent");
    symlink(binary, &link).unwrap();
    for output in [
        Command::new(binary)
            .args(["polkit-agent", "--help"])
            .output()
            .unwrap(),
        Command::new(binary)
            .args(["upe-polkit-agent", "--help"])
            .output()
            .unwrap(),
        Command::new(&link).arg("--help").output().unwrap(),
    ] {
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("upe-polkit-agent"));
    }
}

#[tokio::test]
async fn polkit_agent_registers_verifies_caller_reregisters_and_unregisters_on_sigterm() {
    let binary = env!("CARGO_BIN_EXE_upe");
    let dir = tempfile::tempdir().unwrap();
    let bus_path = dir.path().join("bus");
    let listener = UnixListener::bind(&bus_path).unwrap();
    let address = format!("unix:path={}", bus_path.display());
    let uid = getuid().as_raw();

    let child = Command::new(binary)
        .arg("upe-polkit-agent")
        .env("DBUS_SYSTEM_BUS_ADDRESS", &address)
        .env("XDG_SESSION_ID", "3")
        .env("LC_ALL", "C.UTF-8")
        .env("XDG_RUNTIME_DIR", dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut bus = tokio::time::timeout(Duration::from_secs(5), accept_dbus_client(&listener))
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        serve_registration(&mut bus, ":1.10", uid, false),
    )
    .await
    .unwrap();

    // Introspect must report the exact polkit AuthenticationAgent interface.
    let introspect = Message::method_call(AGENT_PATH, "Introspect")
        .unwrap()
        .interface("org.freedesktop.DBus.Introspectable")
        .unwrap()
        .sender(":1.99")
        .unwrap()
        .destination(":1.1")
        .unwrap()
        .build(&())
        .unwrap();
    write_dbus_message(&mut bus, &introspect).await;
    let reply = tokio::time::timeout(Duration::from_secs(5), read_dbus_message(&mut bus))
        .await
        .unwrap();
    assert_eq!(reply.message_type(), Type::MethodReturn);
    let xml: String = reply.body().deserialize().unwrap();
    assert!(xml.contains("BeginAuthentication"));
    assert!(xml.contains("CancelAuthentication"));
    assert!(xml.contains("a(sa{sv})"));

    // Spoofed sender calling BeginAuthentication and CancelAuthentication must be denied.
    let identities = vec![(
        "unix-user".to_owned(),
        HashMap::from([("uid".to_owned(), OwnedValue::from(uid))]),
    )];
    let forged_begin = Message::method_call(AGENT_PATH, "BeginAuthentication")
        .unwrap()
        .interface(AGENT)
        .unwrap()
        .sender(":1.99")
        .unwrap()
        .destination(":1.1")
        .unwrap()
        .build(&(
            "org.example.test",
            "Forged",
            "",
            BTreeMap::<String, String>::new(),
            "cookie-1",
            identities.clone(),
        ))
        .unwrap();
    write_dbus_message(&mut bus, &forged_begin).await;
    let reply = tokio::time::timeout(Duration::from_secs(5), read_dbus_message(&mut bus))
        .await
        .unwrap();
    assert_eq!(reply.message_type(), Type::Error);
    assert_eq!(
        reply.header().error_name().map(|n| n.as_str()),
        Some("org.freedesktop.DBus.Error.AccessDenied")
    );

    let forged_cancel = Message::method_call(AGENT_PATH, "CancelAuthentication")
        .unwrap()
        .interface(AGENT)
        .unwrap()
        .sender(":1.99")
        .unwrap()
        .destination(":1.1")
        .unwrap()
        .build(&"cookie-1")
        .unwrap();
    write_dbus_message(&mut bus, &forged_cancel).await;
    let reply = tokio::time::timeout(Duration::from_secs(5), read_dbus_message(&mut bus))
        .await
        .unwrap();
    assert_eq!(reply.message_type(), Type::Error);
    assert_eq!(
        reply.header().error_name().map(|n| n.as_str()),
        Some("org.freedesktop.DBus.Error.AccessDenied")
    );

    // Invalid cookie from the real authority must fail with InvalidArgs.
    let bad_cookie = Message::method_call(AGENT_PATH, "BeginAuthentication")
        .unwrap()
        .interface(AGENT)
        .unwrap()
        .sender(":1.10")
        .unwrap()
        .destination(":1.1")
        .unwrap()
        .build(&(
            "org.example.test",
            "Bad cookie",
            "",
            BTreeMap::<String, String>::new(),
            "line1\nline2",
            identities,
        ))
        .unwrap();
    write_dbus_message(&mut bus, &bad_cookie).await;
    let reply = tokio::time::timeout(Duration::from_secs(5), read_dbus_message(&mut bus))
        .await
        .unwrap();
    assert_eq!(reply.message_type(), Type::Error);
    assert_eq!(
        reply.header().error_name().map(|n| n.as_str()),
        Some("org.freedesktop.DBus.Error.InvalidArgs")
    );

    // Unknown cookie CancelAuthentication from the real authority returns PolicyKit1.Error.Failed.
    let unknown_cancel = Message::method_call(AGENT_PATH, "CancelAuthentication")
        .unwrap()
        .interface(AGENT)
        .unwrap()
        .sender(":1.10")
        .unwrap()
        .destination(":1.1")
        .unwrap()
        .build(&"no-such-cookie")
        .unwrap();
    write_dbus_message(&mut bus, &unknown_cancel).await;
    let reply = tokio::time::timeout(Duration::from_secs(5), read_dbus_message(&mut bus))
        .await
        .unwrap();
    assert_eq!(reply.message_type(), Type::Error);
    assert_eq!(
        reply.header().error_name().map(|n| n.as_str()),
        Some("org.freedesktop.PolicyKit1.Error.Failed")
    );

    // Stopping polkitd (empty new owner) must wait passively without reconnecting or calling
    // StartServiceByName until a new owner appears on NameOwnerChanged.
    let authority_stopped = Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
        .unwrap()
        .sender(BUS)
        .unwrap()
        .build(&(AUTHORITY, ":1.10", ""))
        .unwrap();
    write_dbus_message(&mut bus, &authority_stopped).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(150), listener.accept())
            .await
            .is_err(),
        "agent should not immediately reconnect/reactivate stopped polkitd"
    );

    // Once polkitd returns with a new owner, the agent reconnects and re-registers.
    let authority_returned = Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
        .unwrap()
        .sender(BUS)
        .unwrap()
        .build(&(AUTHORITY, "", ":1.11"))
        .unwrap();
    write_dbus_message(&mut bus, &authority_returned).await;
    drop(bus);

    let mut bus2 = tokio::time::timeout(Duration::from_secs(5), accept_dbus_client(&listener))
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        serve_registration(&mut bus2, ":1.11", uid, false),
    )
    .await
    .unwrap();

    // Synchronize via Introspect so the agent has entered its serve loop before SIGTERM.
    let ready = Message::method_call(AGENT_PATH, "Introspect")
        .unwrap()
        .interface("org.freedesktop.DBus.Introspectable")
        .unwrap()
        .sender(":1.99")
        .unwrap()
        .destination(":1.1")
        .unwrap()
        .build(&())
        .unwrap();
    write_dbus_message(&mut bus2, &ready).await;
    let ready_reply = tokio::time::timeout(Duration::from_secs(5), read_dbus_message(&mut bus2))
        .await
        .unwrap();
    assert_eq!(ready_reply.message_type(), Type::MethodReturn);

    // SIGTERM must unregister cleanly with exact signature and exit 0.
    kill_process(
        rustix::process::Pid::from_raw(child.id() as i32).unwrap(),
        Signal::TERM,
    )
    .unwrap();
    let unreg = tokio::time::timeout(Duration::from_secs(5), read_dbus_message(&mut bus2))
        .await
        .unwrap();
    assert_eq!(
        unreg.header().member().map(|m| m.as_str()),
        Some("UnregisterAuthenticationAgent")
    );
    assert_eq!(unreg.header().signature().to_string(), "((sa{sv})s)");
    let (subject, path): (Identity, String) = unreg.body().deserialize().unwrap();
    assert_eq!(subject.0, "unix-session");
    assert_eq!(path, AGENT_PATH);
    let reply = Message::method_return(&unreg.header())
        .unwrap()
        .sender(":1.11")
        .unwrap()
        .build(&())
        .unwrap();
    write_dbus_message(&mut bus2, &reply).await;

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn assert_session_rejected(
    session_uid: u32,
    session_type: &'static str,
    remote: bool,
    expected_error: &str,
) {
    let binary = env!("CARGO_BIN_EXE_upe");
    let dir = tempfile::tempdir().unwrap();
    let bus_path = dir.path().join("bus");
    let listener = UnixListener::bind(&bus_path).unwrap();
    let address = format!("unix:path={}", bus_path.display());

    let child = Command::new(binary)
        .arg("upe-polkit-agent")
        .env("DBUS_SYSTEM_BUS_ADDRESS", &address)
        .env("XDG_SESSION_ID", "3")
        .env("XDG_RUNTIME_DIR", dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let server = tokio::spawn(async move {
        let mut bus = accept_dbus_client(&listener).await;
        let session_path = ObjectPath::try_from("/org/freedesktop/login1/session/_3").unwrap();
        let user_path = OwnedObjectPath::try_from("/org/freedesktop/login1/user/_1000").unwrap();
        loop {
            let mut head = [0u8; 16];
            if bus.read_exact(&mut head).await.is_err() {
                break;
            }
            let endian = if head[0] == b'l' {
                Endian::Little
            } else {
                Endian::Big
            };
            let (body_len, fields_len) = match endian {
                Endian::Little => (
                    u32::from_le_bytes(head[4..8].try_into().unwrap()) as usize,
                    u32::from_le_bytes(head[12..16].try_into().unwrap()) as usize,
                ),
                Endian::Big => (
                    u32::from_be_bytes(head[4..8].try_into().unwrap()) as usize,
                    u32::from_be_bytes(head[12..16].try_into().unwrap()) as usize,
                ),
            };
            let padded = (16 + fields_len + 7) & !7;
            let mut bytes = Vec::with_capacity(padded + body_len);
            bytes.extend_from_slice(&head);
            bytes.resize(padded + body_len, 0);
            if bus.read_exact(&mut bytes[16..]).await.is_err() {
                break;
            }
            let msg = unsafe {
                Message::from_bytes(Data::new(bytes, Context::new_dbus(endian, 0))).unwrap()
            };
            let header = msg.header();
            let member = header.member().map(|m| m.as_str()).unwrap_or("");
            let reply = match member {
                "Hello" => Message::method_return(&header)
                    .unwrap()
                    .sender(BUS)
                    .unwrap()
                    .build(&":1.1")
                    .unwrap(),
                "AddMatch" | "RemoveMatch" => Message::method_return(&header)
                    .unwrap()
                    .sender(BUS)
                    .unwrap()
                    .build(&())
                    .unwrap(),
                "GetNameOwner" => Message::method_return(&header)
                    .unwrap()
                    .sender(BUS)
                    .unwrap()
                    .build(&":1.2")
                    .unwrap(),
                "GetSession" => Message::method_return(&header)
                    .unwrap()
                    .sender(":1.2")
                    .unwrap()
                    .build(&session_path)
                    .unwrap(),
                "Get" => {
                    let (_, prop): (String, String) = msg.body().deserialize().unwrap();
                    let value: OwnedValue = match prop.as_str() {
                        "User" => {
                            OwnedValue::try_from(Value::from((session_uid, user_path.clone())))
                                .unwrap()
                        }
                        "Remote" => OwnedValue::from(remote),
                        "Type" => OwnedValue::from(Str::from(session_type)),
                        _ => OwnedValue::from(Str::from("3")),
                    };
                    Message::method_return(&header)
                        .unwrap()
                        .sender(":1.2")
                        .unwrap()
                        .build(&value)
                        .unwrap()
                }
                "GetAll" => {
                    let props: HashMap<&str, OwnedValue> = HashMap::from([
                        ("Id", OwnedValue::from(Str::from("3"))),
                        (
                            "User",
                            OwnedValue::try_from(Value::from((session_uid, user_path.clone())))
                                .unwrap(),
                        ),
                        ("Type", OwnedValue::from(Str::from(session_type))),
                        ("Remote", OwnedValue::from(remote)),
                    ]);
                    Message::method_return(&header)
                        .unwrap()
                        .sender(":1.2")
                        .unwrap()
                        .build(&props)
                        .unwrap()
                }
                _ => break,
            };
            write_dbus_message(&mut bus, &reply).await;
        }
    });

    let output = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap())
        .await
        .unwrap();
    let _ = server.await;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(expected_error),
        "unexpected stderr: {stderr}"
    );
}

#[tokio::test]
async fn polkit_agent_rejects_remote_tty_and_other_user_sessions() {
    let uid = getuid().as_raw();
    assert_session_rejected(uid, "wayland", true, "local Wayland or X11 session").await;
    assert_session_rejected(uid, "tty", false, "local Wayland or X11 session").await;
    assert_session_rejected(
        uid.wrapping_add(1),
        "wayland",
        false,
        "belongs to another user",
    )
    .await;
}
