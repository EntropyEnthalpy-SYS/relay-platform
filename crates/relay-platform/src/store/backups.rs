//! Only the service operator supplies the destination and public recipient.
//! The panel can schedule a backup, never choose a file to read or write.
use super::*;
use std::{io::Read, process::Command};
use tokio_util::sync::CancellationToken;

const SCHEDULE: &str = "backup_schedule";
const RESULT: &str = "backup_result";
const DAY: i64 = 86_400_000;
static RUNNING: Mutex<()> = Mutex::new(());

fn migration_root() -> Option<PathBuf> {
    let dir = PathBuf::from(std::env::var_os("RELAY_MIGRATION_DIR")?);
    let metadata = dir.symlink_metadata().ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return None;
        }
    }
    (dir.is_absolute() && metadata.is_dir()).then_some(dir)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Migration {
    pub isolated: bool,
    pub offline: bool,
    pub fingerprint: String,
}

fn approval(root: &Path) -> Option<(String, bool)> {
    let path = root.join("isolated.sha256");
    let meta = path.symlink_metadata().ok()?;
    if !meta.is_file() || meta.len() > 128 {
        return None;
    }
    let digest = fs::read_to_string(path).ok()?;
    let digest = digest.trim();
    let final_copy = digest.starts_with("final:");
    let digest = digest.strip_prefix("final:").unwrap_or(digest);
    (digest.len() == 64 && digest.bytes().all(|c| c.is_ascii_hexdigit()))
        .then(|| (digest.to_ascii_lowercase(), final_copy))
}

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
        let migration = migration_root().map(|root| {
            let approved = approval(&root);
            serde_json::json!({
            "fingerprint": approved.as_ref().map(|a|&a.0), "final_copy":approved.is_some_and(|a|a.1), "package":root.join("backup.tar.gpg").is_file(),
            "keyring":root.join("keyring").is_dir(), "occupied":root.join("restored").symlink_metadata().is_ok()
        })});
        Ok(
            serde_json::json!({"migration":migration,"configured":configured,"minute_utc":schedule.minute_utc,"result":result,"running":RUNNING.try_lock().is_err()}),
        )
    }

    pub fn migrate_backup(&self, actor: &Actor, request: Migration) -> Result<serde_json::Value> {
        if actor.role != Role::SystemAdmin {
            return reject(403, "system administrator required");
        }
        let Some(root) = migration_root() else {
            return reject(409, "migration disabled");
        };
        let Ok(_guard) = RUNNING.try_lock() else {
            return reject(409, "backup running");
        };
        let approved = || {
            request.isolated
                && approval(&root).is_some_and(|(digest, final_copy)| {
                    digest == request.fingerprint && (request.offline || final_copy)
                })
        };
        if !approved() || root.join("restored").symlink_metadata().is_ok() {
            return reject(409, "migration not approved or destination occupied");
        }
        if !root
            .join("backup.tar.gpg")
            .symlink_metadata()
            .is_ok_and(|m| m.is_file())
            || !root.join("keyring").is_dir()
        {
            return reject(409, "backup or keyring missing");
        }
        let tmp = tempfile::Builder::new()
            .prefix(".migration-")
            .tempdir_in(&root)?;
        let dir = tmp.path();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        // Hash the private copy, never a pathname that can change before decryption.
        let package = dir.join("input.gpg");
        fs::copy(root.join("backup.tar.gpg"), &package)?;
        let mut hash = Sha256::new();
        std::io::copy(&mut fs::File::open(&package)?, &mut hash)?;
        if format!("{:x}", hash.finalize()) != request.fingerprint {
            return reject(422, "backup fingerprint mismatch");
        }
        let decrypted = Command::new("gpg")
            .current_dir(dir)
            .args([
                "--no-options",
                "--batch",
                "--no-tty",
                "--pinentry-mode",
                "error",
                "--homedir",
            ])
            .arg(root.join("keyring"))
            .args(["--output", "bundle.tar", "--decrypt", "input.gpg"])
            .output()?;
        if !decrypted.status.success() {
            return reject(422, "backup decryption failed");
        }
        // Extract to pre-created private files via stdout. No archive-controlled
        // paths, links, permissions or special files reach the filesystem.
        for name in [
            "controller.sqlite",
            "recovery.log",
            "recovery.log.head.json",
        ] {
            let path = dir.join(name);
            write_secret(&path, b"")?;
            let unpacked = Command::new("tar")
                .current_dir(dir)
                .env_remove("TAR_OPTIONS")
                .args(["-xOf", "bundle.tar", name])
                .stdout(fs::OpenOptions::new().write(true).open(path)?)
                .output()?;
            if !unpacked.status.success() {
                return reject(422, "invalid backup archive");
            }
        }
        let output = root.join("restored");
        let Ok(mut report) = crate::journal::restore_controller(
            &dir.join("controller.sqlite"),
            &dir.join("recovery.log"),
            &output,
        ) else {
            return reject(422, "restore failed: check journal, disk and destination");
        };
        // An internally consistent package cannot prove that no grants were
        // issued later. Journal the quarantine in the new copy only.
        let restored = Store::open(&output.join("controller.sqlite"))?;
        restored.enable_recovery_log(&output.join("recovery.log"))?;
        if request.offline {
            restored.set_metadata("budget_allocation_paused", "true")?;
            report.budget_allocation_paused = true;
        }
        let db = restored.0.lock().unwrap();
        let counts = db.query_row(
            "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM nodes),
            (SELECT count(*) FROM metadata WHERE key GLOB 'subscription_pool:*'),
            (SELECT count(*) FROM metadata WHERE key GLOB 'forwarding_chain:*'),
            (SELECT count(*) FROM rule_bindings), (SELECT count(*) FROM usage),
            (SELECT count(*) FROM metadata WHERE key GLOB 'subscription:*')",
            [],
            |row| {
                (0..7)
                    .map(|i| row.get::<_, u64>(i))
                    .collect::<rusqlite::Result<Vec<_>>>()
            },
        )?;
        let admins: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM users WHERE role='system_admin' AND disabled=0)",
            [],
            |r| r.get(0),
        )?;
        ensure!(admins, "no system administrator in backup");
        ensure!(approved(), "migration approval withdrawn");
        let receipt =
            serde_json::json!({"counts":counts,"report":report,"fingerprint":request.fingerprint});
        write_secret(
            &output.join("accepted.json"),
            &serde_json::to_vec(&receipt)?,
        )?;
        Ok(receipt)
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
