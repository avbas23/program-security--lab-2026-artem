use chrono::Utc;
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::sync::Mutex;

const LOG_DIR: &str = "logs";
const LOG_FILE: &str = "logs/security.jsonl";
const MAX_SIZE: u64 = 1_048_576;

static LOG_LOCK: Mutex<()> = Mutex::new(());

pub fn log(level: &str, event: &str, user: &str, action: &str, result: &str) {
    if let Err(e) = write_log(level, event, user, action, result) {
        eprintln!("Audit error: {}", e);
    }
}

fn write_log(level: &str, event: &str, user: &str, action: &str, result: &str) -> io::Result<()> {
    let _guard = LOG_LOCK
        .lock()
        .map_err(|_| io::Error::other("Audit lock error"))?;

    fs::create_dir_all(LOG_DIR)?;

    if let Ok(metadata) = fs::metadata(LOG_FILE) {
        if metadata.len() >= MAX_SIZE {
            let archive = format!(
                "logs/security_{}.jsonl",
                Utc::now().format("%Y%m%d_%H%M%S_%f")
            );

            fs::rename(LOG_FILE, archive)?;
        }
    }

    let entry = json!({
        "timestamp": Utc::now().to_rfc3339(),
        "level": level,
        "component": "SecureVault",
        "event": event,
        "user": user,
        "action": action,
        "result": result
    });

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(LOG_FILE)?;

    writeln!(file, "{}", entry)?;

    Ok(())
}

pub fn monitor_failed_attempts(attempts: u32) {
    if attempts >= 5 {
        log(
            "WARNING",
            "security_alert",
            "unknown",
            "authentication_monitoring",
            "Multiple failed login attempts",
        );

        println!("[SECURITY ALERT] Multiple failed login attempts");
    }
}
