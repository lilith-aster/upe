//! Runs the tokio-based IPC client on a background thread and hands results
//! to the GLib main loop. Tokio `JoinHandle`s and `async_channel` receivers
//! are executor-agnostic, so GTK code simply awaits them.

use anyhow::Result;
use std::future::Future;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::runtime::Runtime;
use upe_ipc::client;
use upe_ipc::protocol::{Frontend, REPLY_FRAME, Reply, Snapshot, printable};

static RUNTIME: LazyLock<Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("upe-gui-io")
        .enable_all()
        .build()
        .expect("starting the IPC runtime")
});

const RECONNECT: Duration = Duration::from_secs(2);

pub enum Update {
    Snapshot(Arc<Snapshot>),
    Offline(String),
}

fn spawn<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    RUNTIME.spawn(future)
}

pub fn describe(error: &anyhow::Error) -> String {
    printable(&format!("{error:#}"))
}

/// Subscribes to `frontend.sock` and keeps reconnecting while the receiver lives.
pub fn subscribe() -> async_channel::Receiver<Update> {
    let (sender, receiver) = async_channel::bounded(4);
    spawn(async move {
        loop {
            let reason = match client::subscribe().await {
                Ok(mut reader) => loop {
                    match reader.receive::<Reply>(REPLY_FRAME).await {
                        Ok(Reply::Snapshot { snapshot }) => {
                            if sender.send(Update::Snapshot(snapshot)).await.is_err() {
                                return;
                            }
                        }
                        Ok(Reply::Error { message }) => break printable(&message),
                        Ok(_) => break "unexpected reply from uped".to_owned(),
                        Err(error) => break describe(&error),
                    }
                },
                Err(error) => describe(&error),
            };
            if sender.send(Update::Offline(reason)).await.is_err() {
                return;
            }
            tokio::time::sleep(RECONNECT).await;
        }
    });
    receiver
}

pub async fn change(command: Frontend) -> Result<()> {
    spawn(client::change(command)).await?
}
