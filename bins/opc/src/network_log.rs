//! Opt-in, foreground-only recorder. Keep the last two 8 MiB segments.
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::{fs, io::Write, path::Path, time::Duration};

const LIMIT: u64 = 8 * 1024 * 1024;

async fn snapshot() -> Result<Value> {
    let shell =
        std::path::PathBuf::from(std::env::var_os("SystemRoot").context("missing SystemRoot")?)
            .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let output = tokio::process::Command::new(shell)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("network_log.ps1"),
        ])
        .creation_flags(0x08000000)
        .kill_on_drop(true)
        .output()
        .await?;
    anyhow::ensure!(
        output.status.success(),
        "collector failed: {}",
        output.status
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn append(path: &Path, record: &Value, limit: u64) -> Result<()> {
    let mut line = serde_json::to_vec(record)?;
    line.push(b'\n');
    anyhow::ensure!(
        line.len() as u64 <= limit,
        "network sample exceeds segment size"
    );
    if path.try_exists()? && fs::metadata(path)?.len() + line.len() as u64 > limit {
        fs::rename(path, path.with_extension("previous.jsonl"))?;
    }
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(&line)?;
    Ok(())
}

pub(super) async fn run(interval: u64, count: Option<u64>) -> Result<()> {
    let dir =
        std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA").context("missing LOCALAPPDATA")?)
            .join("OpenProtect")
            .join("network");
    fs::create_dir_all(&dir)?;
    let path = dir.join("network.jsonl");
    eprintln!(
        "Recording local IPs, routes and DNS settings to {} (Ctrl+C to stop)",
        path.display()
    );
    let mut tick = tokio::time::interval(Duration::from_secs(interval));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut samples = 0;
    loop {
        let outcome = tokio::select! {
            stop = tokio::signal::ctrl_c() => return Ok(stop?),
            result = async {
                tick.tick().await;
                tokio::time::timeout(Duration::from_secs(15), snapshot()).await.context("collector timeout")?
            } => result,
        };
        let record = outcome.unwrap_or_else(|err| {
            eprintln!("Network snapshot failed: {err}");
            json!({"unix_seconds": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(), "error": err.to_string()})
        });
        append(&path, &record, LIMIT)?;
        samples += 1;
        if count == Some(samples) {
            anyhow::ensure!(
                record.get("error").is_none(),
                "last network snapshot failed"
            );
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_keeps_two_complete_segments() {
        let dir = std::env::temp_dir().join(format!("opc-log-test-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("network.jsonl");
        for n in 0..6 {
            append(&path, &json!(n), 4).unwrap();
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), "4\n5\n");
        let old = path.with_extension("previous.jsonl");
        assert_eq!(fs::read_to_string(&old).unwrap(), "2\n3\n");
        fs::remove_file(old).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
