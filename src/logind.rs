use crate::protocol::SessionState;
use rustix::process::geteuid;
use std::time::Duration;
use zbus::Connection;
use zbus::proxy::CacheProperties;
use zbus::zvariant::OwnedObjectPath;

const SERVICE: &str = "org.freedesktop.login1";
const QUERY_TIMEOUT: Duration = Duration::from_millis(750);
const QUERY_INTERVAL: Duration = Duration::from_secs(1);

pub type SessionEntry = (String, u32, String, String, OwnedObjectPath);

#[zbus::proxy(
    interface = "org.freedesktop.login1.Manager",
    default_service = "org.freedesktop.login1",
    default_path = "/org/freedesktop/login1",
    gen_blocking = false
)]
pub trait Manager {
    fn list_sessions(&self) -> zbus::Result<Vec<SessionEntry>>;
}

#[zbus::proxy(
    interface = "org.freedesktop.login1.Session",
    default_service = "org.freedesktop.login1",
    gen_blocking = false
)]
pub trait Session {
    #[zbus(property, name = "Type")]
    fn session_type(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn active(&self) -> zbus::Result<bool>;

    #[zbus(property)]
    fn locked_hint(&self) -> zbus::Result<bool>;

    #[zbus(property)]
    fn idle_hint(&self) -> zbus::Result<bool>;
}

pub async fn graphical_session<'a>(
    connection: &'a Connection,
    uid: u32,
    preferred: Option<&str>,
) -> zbus::Result<Option<SessionProxy<'a>>> {
    let manager = ManagerProxy::new(connection).await?;
    let mut best = None;
    for (id, user, _, seat, path) in manager.list_sessions().await? {
        if user != uid {
            continue;
        }
        let session = SessionProxy::builder(connection)
            .destination(SERVICE)?
            .path(path)?
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        let Ok((session_type, active)) = tokio::try_join!(session.session_type(), session.active())
        else {
            // A listed session can disappear between enumeration and inspection.
            continue;
        };
        if matches!(session_type.as_str(), "x11" | "wayland" | "mir") {
            let priority = (preferred == Some(id.as_str()), active, seat == "seat0");
            if best
                .as_ref()
                .is_none_or(|(previous, _)| priority > *previous)
            {
                best = Some((priority, session));
            }
        }
    }
    Ok(best.map(|(_, session)| session))
}

#[derive(Default)]
pub struct Desktop {
    connection: Option<Connection>,
}

impl Desktop {
    pub async fn read(&mut self) -> SessionState {
        let result = tokio::time::timeout(QUERY_TIMEOUT, self.query()).await;
        match result {
            Ok(Ok(state)) => state,
            _ => {
                self.connection = None;
                SessionState::default()
            }
        }
    }

    async fn query(&mut self) -> zbus::Result<SessionState> {
        if self.connection.is_none() {
            self.connection = Some(Connection::system().await?);
        }
        let connection = self.connection.as_ref().expect("system bus connected");
        let preferred = std::env::var("XDG_SESSION_ID").ok();
        let Some(session) =
            graphical_session(connection, geteuid().as_raw(), preferred.as_deref()).await?
        else {
            return Ok(SessionState::default());
        };
        let (active, locked, idle) =
            tokio::try_join!(session.active(), session.locked_hint(), session.idle_hint())?;
        Ok(SessionState {
            active,
            locked,
            idle,
        })
    }

    pub async fn monitor(mut self, state: tokio::sync::watch::Sender<SessionState>) {
        while !state.is_closed() {
            tokio::time::sleep(QUERY_INTERVAL).await;
            let next = self.read().await;
            state.send_if_modified(|current| {
                if *current == next {
                    return false;
                }
                *current = next;
                true
            });
        }
    }
}
