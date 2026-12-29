//! Only the service operator supplies the destination and public recipient.
//! The panel can schedule a backup, never choose a file to read or write.
use super::*;
use std::{io::Read, process::Command};
use tokio_util::sync::CancellationToken;

const SCHEDULE: &str = "backup_schedule";
const RESULT: &str = "backup_result";
const DAY: i64 = 86_400_000;
static RUNNING: Mutex<()> = Mutex::new(());

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    pub minute_utc: Option<u16>,
}

#[derive(Default, Serialize, Deserialize)]
struct Outcome {
    attempted_ms: i64,
    scheduled_day: Option<i64>,
    file: Option<String>,
    error: Option<String>,
}

fn destination() -> Option<(PathBuf, PathBuf)> {
    let dir = PathBuf::from(std::env::var_os("RELAY_BACKUP_DIR")?);
    let key = PathBuf::from(std::env::var_os("RELAY_BACKUP_PUBLIC_KEY")?);
    (dir.is_absolute() && key.is_absolute()).then_some((dir, key))
}

impl Store {
    pub fn backup_settings(
        &self,
        actor: &Actor,
        update: Option<Schedule>,
    ) -> Result<serde_json::Value> {
        if actor.role != Role::SystemAdmin {
            return reject(403, "system administrator required");
        }
        let configured = destination().is_some();
        if let Some(settings) = update {
            if settings
                .minute_utc
                .is_some_and(|m| m >= 1440 || !configured)
            {
                return reject(
                    400,
                    "configure backup storage, public key and a valid UTC time",
                );
            }
            let mut conn = self.0.lock().unwrap();
            let tx = conn.transaction()?;
            let value = serde_json::to_string(&settings)?;
            tx.execute("INSERT INTO metadata(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",params![SCHEDULE,value])?;
            audit(&tx, &actor.id, "backup.schedule", "controller", &value)?;
            tx.commit()?;
        }
        let schedule: Schedule =
            serde_json::from_str(self.metadata(SCHEDULE)?.as_deref().unwrap_or("{}"))?;
        let result = self
            .metadata(RESULT)?
            .map(|s| serde_json::from_str::<Outcome>(&s))
            .transpose()?;
        Ok(
            serde_json::json!({"configured":configured,"minute_utc":schedule.minute_utc,"result":result,"running":RUNNING.try_lock().is_err()}),
        )
    }

    pub fn backup_now(&self, actor: &Actor) -> Result<()> {
        if actor.role != Role::SystemAdmin {
            return reject(403, "system administrator required");
        }
        if destination().is_none() {
            return reject(409, "backup destination not configured");
        }
        self.backup_tick(now_ms(), true)
    }

    fn backup_tick(&self, now: i64, manual: bool) -> Result<()> {
        let Ok(_guard) = RUNNING.try_lock() else {
            return reject(409, "backup running");
        };
        let day = now / DAY;
        let mut result = self
            .metadata(RESULT)?
            .map(|s| serde_json::from_str::<Outcome>(&s))
            .transpose()?
            .unwrap_or_default();
        if !manual {
            let Some(raw) = self.metadata(SCHEDULE)? else {
                return Ok(());
            };
            let Some(minute) = serde_json::from_str::<Schedule>(&raw)?.minute_utc else {
                return Ok(());
            };
            if now % DAY < i64::from(minute) * 60_000
                || result.scheduled_day.is_some_and(|last| last >= day)
            {
                return Ok(());
            }
            result.scheduled_day = Some(day);
        }
        result.attempted_ms = now;
        result.file = None;
        result.error = Some("interrupted".into());
        self.set_metadata(RESULT, &serde_json::to_string(&result)?)?;
        match destination()
            .context("configuration")
            .and_then(|(dir, key)| self.export_encrypted(&dir, &key, now))
        {
            Ok(name) => {
                result.file = Some(name);
                result.error = None;
            }
            Err(e) => result.error = Some(e.to_string()),
        }
        self.set_metadata(RESULT, &serde_json::to_string(&result)?)
    }

    fn export_encrypted(&self, dir: &Path, key: &Path, now: i64) -> Result<String> {
        ensure!(dir.join(".relay-backup").is_file(), "mount");
        ensure!(key.is_file(), "public_key");
        let tmp = tempfile::Builder::new()
            .prefix("relay-backup-")
            .tempdir_in(self.1.parent().context("state")?)
            .context("workspace")?;
        let root = tmp.path();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root, fs::Permissions::from_mode(0o700)).context("workspace")?;
        }
        self.backup(&root.join("controller.sqlite"))
            .context("snapshot")?;
        // The journal is append-only. Capture a committed prefix after the
        // snapshot, then release the database lock before copying that prefix.
        let (log, head) = self.0.lock().unwrap().backup_source().context("journal")?;
        let path = root.join("recovery.log");
        write_secret(&path, b"").context("journal")?;
        let mut copy = fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .context("journal")?;
        let n = std::io::copy(&mut log.take(head.committed_bytes), &mut copy).context("journal")?;
        ensure!(n == head.committed_bytes, "journal");
        write_secret(
            &crate::journal::head_path(&path),
            &serde_json::to_vec(&head)?,
        )
        .context("journal")?;
        let tar = Command::new("tar")
            .current_dir(root)
            .env_remove("TAR_OPTIONS")
            .args([
                "-cf",
                "bundle.tar",
                "controller.sqlite",
                "recovery.log",
                "recovery.log.head.json",
            ])
            .output()
            .context("archive")?;
        ensure!(tar.status.success(), "archive");
        let cipher = root.join("bundle.gpg");
        let gpg = Command::new("gpg")
            .args(["--no-options", "--batch", "--no-tty", "--homedir"])
            .arg(root)
            .arg("--recipient-file")
            .arg(key)
            .arg("--output")
            .arg(&cipher)
            .arg("--encrypt")
            .arg(root.join("bundle.tar"))
            .output()
            .context("encryption")?;
        ensure!(gpg.status.success(), "encryption");
        let name = format!("relay-{now}-{}.tar.gpg", Uuid::new_v4());
        let mut upload = tempfile::NamedTempFile::new_in(dir).context("storage")?;
        let mut input = fs::File::open(cipher).context("encryption")?;
        ensure!(
            std::io::copy(&mut input, &mut upload).context("storage")? > 0,
            "encryption"
        );
        upload.as_file().sync_all().context("storage")?;
        upload.persist(dir.join(&name)).context("storage")?;
        #[cfg(unix)]
        fs::File::open(dir)
            .and_then(|f| f.sync_all())
            .context("storage")?;
        Ok(name)
    }
}

pub async fn run(store: Store, stop: CancellationToken) {
    loop {
        let db = store.clone();
        if !matches!(
            tokio::task::spawn_blocking(move || db.backup_tick(now_ms(), false)).await,
            Ok(Ok(()))
        ) {
            tracing::warn!("backup scheduler could not complete tick");
        }
        tokio::select! { _=stop.cancelled()=>return, _=tokio::time::sleep(Duration::from_secs(30))=>{} }
    }
}
