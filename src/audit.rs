use crate::protocol::{Channel, History, Source, Status};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::fs::{DirBuilder, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::thread;
use std::time::Duration;
use tokio::sync::mpsc;
use uuid::Uuid;

const AUDIT_QUEUE: usize = 256;
const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// Minimal non-secret audit record written as one JSONL line per completed request.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct AuditEvent {
    pub id: Uuid,
    pub source: Source,
    pub result: Status,
    pub channel: Option<Channel>,
}

impl From<&History> for AuditEvent {
    fn from(history: &History) -> Self {
        Self {
            id: history.id,
            source: history.source,
            result: history.status,
            channel: history.channel,
        }
    }
}

/// Non-blocking bounded audit logger backed by a dedicated writer thread.
pub struct AuditLog {
    sender: Mutex<Option<mpsc::Sender<AuditEvent>>>,
    dropped: Arc<AtomicUsize>,
    done: Mutex<Option<std_mpsc::Receiver<()>>>,
}

impl AuditLog {
    /// Open `path` (creating private parent directories if absent) and start the writer thread.
    pub fn start(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .with_context(|| format!("creating audit log directory {}", parent.display()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("opening audit log {}", path.display()))?;
        ensure!(
            file.metadata()?.is_file(),
            "audit log {} must be a regular file",
            path.display()
        );
        Self::with_writer(file)
    }

    fn with_writer<W: Write + Send + 'static>(writer: W) -> Result<Self> {
        let (sender, mut receiver) = mpsc::channel::<AuditEvent>(AUDIT_QUEUE);
        let (done_tx, done_rx) = std_mpsc::sync_channel(1);
        let dropped = Arc::new(AtomicUsize::new(0));
        let dropped_worker = Arc::clone(&dropped);
        thread::Builder::new()
            .name("upe-audit-log".to_owned())
            .spawn(move || {
                let mut writer = BufWriter::new(writer);
                let mut line = Vec::with_capacity(160);
                let mut write_failed = false;
                while let Some(event) = receiver.blocking_recv() {
                    if !write_failed && write_event(&mut writer, &mut line, &event).is_err() {
                        write_failed = true;
                        eprintln!("upe: audit log write failed");
                    }
                    while let Ok(next) = receiver.try_recv() {
                        if !write_failed && write_event(&mut writer, &mut line, &next).is_err() {
                            write_failed = true;
                            eprintln!("upe: audit log write failed");
                        }
                    }
                    if !write_failed && writer.flush().is_err() {
                        write_failed = true;
                        eprintln!("upe: audit log flush failed");
                    }
                }
                if !write_failed {
                    let _ = writer.flush();
                }
                let lost = dropped_worker.load(Ordering::Relaxed);
                if lost > 0 {
                    eprintln!("upe: audit log dropped {lost} events because queue was full");
                }
                let _ = done_tx.try_send(());
            })?;
        Ok(Self {
            sender: Mutex::new(Some(sender)),
            dropped,
            done: Mutex::new(Some(done_rx)),
        })
    }

    /// Queue `event` without blocking the caller or holding daemon locks across I/O.
    pub fn record(&self, event: AuditEvent) {
        let guard = self.sender.lock().expect("audit sender lock poisoned");
        let Some(sender) = guard.as_ref() else {
            return;
        };
        if sender.try_send(event).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Close the queue and wait briefly for the writer thread to flush pending records.
    pub fn shutdown(&self) {
        let sender = self
            .sender
            .lock()
            .expect("audit sender lock poisoned")
            .take();
        drop(sender);
        let done = self.done.lock().expect("audit done lock poisoned").take();
        if let Some(done) = done {
            let _ = done.recv_timeout(SHUTDOWN_FLUSH_TIMEOUT);
        }
    }
}

impl Drop for AuditLog {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn write_event(writer: &mut impl Write, buffer: &mut Vec<u8>, event: &AuditEvent) -> Result<()> {
    buffer.clear();
    serde_json::to_writer(&mut *buffer, event)?;
    buffer.push(b'\n');
    writer.write_all(buffer)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::{Condvar, Mutex};

    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuffer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct BlockingWriter {
        gate: Arc<(Mutex<bool>, Condvar)>,
        output: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for BlockingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let (lock, cond) = &*self.gate;
            let mut open = lock.lock().unwrap();
            while !*open {
                open = cond.wait(open).unwrap();
            }
            self.output.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn audit_log_records_only_minimal_fields_and_flushes_on_shutdown() {
        let sink = Arc::new(Mutex::new(Vec::new()));
        let log = AuditLog::with_writer(SharedBuffer(Arc::clone(&sink))).unwrap();
        let id = Uuid::new_v4();
        log.record(AuditEvent {
            id,
            source: Source::Pinentry,
            result: Status::Answered,
            channel: Some(Channel::Cache),
        });
        log.shutdown();

        let text = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 1);
        let value: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        let obj = value.as_object().unwrap();
        assert_eq!(obj.len(), 4);
        assert_eq!(obj["id"], id.to_string());
        assert_eq!(obj["source"], "pinentry");
        assert_eq!(obj["result"], "answered");
        assert_eq!(obj["channel"], "cache");
    }

    #[test]
    fn audit_log_producer_never_blocks_and_bounds_queue_when_writer_stalls() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let output = Arc::new(Mutex::new(Vec::new()));
        let log = AuditLog::with_writer(BlockingWriter {
            gate: Arc::clone(&gate),
            output: Arc::clone(&output),
        })
        .unwrap();

        let total = AUDIT_QUEUE + 50;
        let started = std::time::Instant::now();
        for _ in 0..total {
            log.record(AuditEvent {
                id: Uuid::new_v4(),
                source: Source::Cli,
                result: Status::Denied,
                channel: Some(Channel::Cli),
            });
        }
        assert!(started.elapsed() < Duration::from_millis(200));

        {
            let (lock, cond) = &*gate;
            *lock.lock().unwrap() = true;
            cond.notify_all();
        }
        log.shutdown();

        let written = String::from_utf8(output.lock().unwrap().clone())
            .unwrap()
            .lines()
            .count();
        assert!(written >= AUDIT_QUEUE);
        assert!(written < total);
        assert!(log.dropped.load(Ordering::Relaxed) > 0);
    }

    #[test]
    fn audit_log_rejects_symlink_targets() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.jsonl");
        std::fs::write(&target, b"").unwrap();
        let link = dir.path().join("audit.jsonl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(AuditLog::start(&link).is_err());
    }
}
