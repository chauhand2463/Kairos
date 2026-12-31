//! File-only tracing subscriber. Never writes to stdout/stderr (the TUI owns them).

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone)]
struct SharedFile(Arc<Mutex<File>>);

struct FileWriter(Arc<Mutex<File>>);

impl Write for FileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.0.lock() {
            Ok(mut file) => file.write(buf),
            Err(_) => Ok(buf.len()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.0.lock() {
            Ok(mut file) => file.flush(),
            Err(_) => Ok(()),
        }
    }
}

impl<'a> MakeWriter<'a> for SharedFile {
    type Writer = FileWriter;

    fn make_writer(&'a self) -> Self::Writer {
        FileWriter(Arc::clone(&self.0))
    }
}

/// Best-effort file logger. Returns false when the log file cannot be opened
/// or a subscriber is already installed; the TUI still runs without logging.
pub fn init(log_file: &Path) -> bool {
    if let Some(parent) = log_file.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let Ok(file) = OpenOptions::new().create(true).append(true).open(log_file) else {
        return false;
    };
    let shared = SharedFile(Arc::new(Mutex::new(file)));
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(shared)
        .with_ansi(false)
        .with_target(false)
        .try_init()
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_file_writes_without_panicking() {
        let dir = std::env::temp_dir().join(format!("kairos-tui-log-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("tui.log");
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .unwrap();
        let shared = SharedFile(Arc::new(Mutex::new(file)));
        let mut writer = shared.make_writer();
        writer.write_all(b"line\n").unwrap();
        writer.flush().unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() > 0);
    }
}
