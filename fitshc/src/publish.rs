//! Transactional artifact publishing (BUILD-TEST-PLAN WP3): write only when
//! compilation succeeds, roll back to the original artifacts on failure. All
//! writes of one command are first staged in memory as
//! `(target dir, file name, bytes)`; only `commit()` touches the disk — the
//! whole command is one transaction:
//!
//! 1. Stage: recorded in memory only — no directory creation, no file writes
//!    (compile failure → zero change to the artifact dirs, including no new
//!    directories).
//! 2. `commit()`: each target dir gets `.fitshc-txn-<pid>-<nanos>/` (same
//!    filesystem as the target dir, so rename is atomic); new files are
//!    written under `<txn>/new/` first.
//! 3. Publish one by one: if the target already exists, first rename it into
//!    `<txn>/backup/`, then rename the new file from `<txn>/new` onto the
//!    target.
//! 4. Any failure rolls the journal back in reverse: for published targets,
//!    with a backup move the target back into `<txn>/new` and the backup back
//!    onto the target, without a backup delete it; for moved-but-not-yet-
//!    replaced targets, move the backup back onto the target. Remove all txn
//!    directories and return the original error. Dropping without `commit()`
//!    rolls back the same way (staging is memory-only; dropping it rolls
//!    back — zero change on disk).
//! 5. Success: remove the txn directories, backups vanish with them. The
//!    removal itself is best-effort: it happens after all artifacts are
//!    published, and returning Err on its failure would misreport an already
//!    committed state as failed (exit code 1 while the disk is committed), so
//!    it degrades to a stderr warning and the txn dir stays in place per this
//!    module's residue-tolerance design (audit A1 IA-BUILD-12).
//!
//! No crash recovery: a process dying mid-`commit` may leave `.fitshc-txn-*`
//! directories behind; by design they are not cleaned up (the next commit
//! uses a fresh pid+nanos name, so they never interfere).
//!
//! Cross-process concurrency (B8): `commit` takes a per-directory
//! `.fitshc-lock` (create_new + pid). A live foreign pid fails with
//! `target dir locked by another fitshc (pid=…)`; a dead pid is stolen with
//! a warning. Same-input concurrent commits remain acceptable (identical
//! bytes). No distributed lock.
//!
//! Why per-file backup + rename rollback (instead of swapping whole
//! directories): `<target>/<flavor>/` is shared by all units under that root,
//! and replacing the whole directory would wipe other units' artifacts;
//! `--target` may also point at a directory shared with other tools, where
//! deleting the directory would destroy foreign content.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// One in-memory staged write: `(target dir, file name, bytes)`.
struct Staged {
    dir: PathBuf,
    name: String,
    bytes: Vec<u8>,
}

/// Rollback journal of one `commit()`: every rename that already happened,
/// in order; walking it in reverse restores the original state.
enum Op {
    /// Target already moved into `<txn>/backup/`, not yet replaced (moved without replacement).
    BackedUp {
        dir: PathBuf,
        txn: PathBuf,
        name: String,
    },
    /// New file published onto the target. `backup: true` = the original sits in `<txn>/backup/`.
    Published {
        dir: PathBuf,
        txn: PathBuf,
        name: String,
        backup: bool,
    },
}

struct TargetDirLock {
    path: PathBuf,
}

impl TargetDirLock {
    fn acquire(dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let path = dir.join(".fitshc-lock");
        loop {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut f) => {
                    use std::io::Write;
                    write!(f, "{}", std::process::id())
                        .map_err(|e| format!("write {}: {e}", path.display()))?;
                    return Ok(Self { path });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let raw = fs::read_to_string(&path).unwrap_or_default();
                    let pid: u32 = raw.trim().parse().unwrap_or(0);
                    if pid != 0 && process_alive(pid) {
                        return Err(format!("target dir locked by another fitshc (pid={pid})"));
                    }
                    eprintln!(
                        "Warning: stealing stale .fitshc-lock in {} (pid={} not running)",
                        dir.display(),
                        pid
                    );
                    let _ = fs::remove_file(&path);
                }
                Err(e) => return Err(format!("create {}: {e}", path.display())),
            }
        }
    }
}

impl Drop for TargetDirLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn process_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// A pending transaction of file writes across one or more target
/// directories. Stage everything, then `commit()` — or drop it and nothing
/// was ever written.
pub struct Publish {
    staged: Vec<Staged>,
    /// Target dirs in first-appearance order (commit builds txn dirs by it).
    dirs: Vec<PathBuf>,
    committed: bool,
    /// Test injection: the Nth rename (1-based; backup and publish both
    /// count) simulates an OS failure; `None` = normal behavior.
    #[cfg(test)]
    fail_at_rename: Option<usize>,
    #[cfg(test)]
    renames_done: usize,
    /// Test injection: simulates `remove_dir_all(txn)` failing on the success path (IA-BUILD-12).
    #[cfg(test)]
    fail_remove_txn: bool,
}

impl Default for Publish {
    fn default() -> Self {
        Self::new()
    }
}

impl Publish {
    pub fn new() -> Publish {
        Publish {
            staged: Vec::new(),
            dirs: Vec::new(),
            committed: false,
            #[cfg(test)]
            fail_at_rename: None,
            #[cfg(test)]
            renames_done: 0,
            #[cfg(test)]
            fail_remove_txn: false,
        }
    }

    /// Stage one write: recorded in memory only — no directory creation, no file writes.
    pub fn stage(&mut self, dir: &Path, name: &str, bytes: Vec<u8>) {
        if !self.dirs.iter().any(|d| d == dir) {
            self.dirs.push(dir.to_path_buf());
        }
        self.staged.push(Staged {
            dir: dir.to_path_buf(),
            name: name.to_string(),
            bytes,
        });
    }

    /// Commit: write everything to disk. Any failure rolls the journal back
    /// in reverse and returns the original error; on success the txn dirs
    /// are already removed and the backups gone with them.
    pub fn commit(mut self) -> Result<(), String> {
        let txn_name = format!(".fitshc-txn-{}-{}", std::process::id(), unix_nanos());
        let mut ops: Vec<Op> = Vec::new();
        let result = self.commit_inner(&txn_name, &mut ops);
        if let Err(err) = result {
            rollback(&ops);
            for dir in &self.dirs {
                let _ = fs::remove_dir_all(dir.join(&txn_name));
            }
            return Err(err);
        }
        for dir in &self.dirs {
            // Post-publish cleanup is best-effort: everything is already on
            // disk, so an error here must not turn a completed commit into a
            // reported failure. The inert `.fitshc-txn-*` residue is
            // tolerated by design (see the module docs).
            if let Err(e) = self.remove_txn_dir(&dir.join(&txn_name)) {
                eprintln!(
                    "Warning: artifacts published, but removing {} failed: {e} \
                     (the directory is inert and can be deleted manually)",
                    dir.join(&txn_name).display()
                );
            }
        }
        self.committed = true;
        Ok(())
    }

    /// Txn dir cleanup; tests may inject failure.
    fn remove_txn_dir(&self, txn: &Path) -> Result<(), String> {
        #[cfg(test)]
        if self.fail_remove_txn {
            return Err(format!("injected txn cleanup failure ({txn:?})"));
        }
        fs::remove_dir_all(txn).map_err(|e| format!("remove {}: {e}", txn.display()))
    }

    fn commit_inner(&mut self, txn_name: &str, ops: &mut Vec<Op>) -> Result<(), String> {
        // B8: exclusive per target dir for the duration of commit.
        let mut _locks = Vec::new();
        for dir in &self.dirs {
            _locks.push(TargetDirLock::acquire(dir)?);
        }
        // Step 2: per target dir, create the txn dirs and write the new
        // files into `<txn>/new/`.
        for dir in &self.dirs {
            fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
            let txn = dir.join(txn_name);
            fs::create_dir_all(txn.join("new"))
                .map_err(|e| format!("create {}: {e}", txn.join("new").display()))?;
            fs::create_dir_all(txn.join("backup"))
                .map_err(|e| format!("create {}: {e}", txn.join("backup").display()))?;
        }
        let staged = std::mem::take(&mut self.staged);
        for f in &staged {
            let new_path = f.dir.join(txn_name).join("new").join(&f.name);
            fs::write(&new_path, &f.bytes)
                .map_err(|e| format!("write {}: {e}", new_path.display()))?;
        }
        // Step 3: publish one by one (backup the old, move the new in).
        for f in &staged {
            let txn = f.dir.join(txn_name);
            let target = f.dir.join(&f.name);
            let backup = txn.join("backup").join(&f.name);
            let mut had_backup = false;
            if target.symlink_metadata().is_ok() {
                self.txn_rename(&target, &backup)?;
                ops.push(Op::BackedUp {
                    dir: f.dir.clone(),
                    txn: txn.clone(),
                    name: f.name.clone(),
                });
                had_backup = true;
            }
            let new_path = txn.join("new").join(&f.name);
            self.txn_rename(&new_path, &target)?;
            ops.push(Op::Published {
                dir: f.dir.clone(),
                txn: txn.clone(),
                name: f.name.clone(),
                backup: had_backup,
            });
        }
        Ok(())
    }

    /// rename with the `#[cfg(test)]` failure-injection counter (backup and
    /// publish renames both count).
    fn txn_rename(&mut self, from: &Path, to: &Path) -> Result<(), String> {
        #[cfg(test)]
        {
            self.renames_done += 1;
            if self.fail_at_rename == Some(self.renames_done) {
                return Err(format!("injected failure at rename #{}", self.renames_done));
            }
        }
        fs::rename(from, to)
            .map_err(|e| format!("rename {} -> {}: {e}", from.display(), to.display()))
    }
}

/// Step 4: roll back every rename in the journal, in reverse.
fn rollback(ops: &[Op]) {
    for op in ops.iter().rev() {
        match op {
            Op::BackedUp { dir, txn, name } => {
                // Moved without replacement: the backup IS the original; move it back onto the target.
                let _ = fs::rename(txn.join("backup").join(name), dir.join(name));
            }
            Op::Published {
                dir,
                txn,
                name,
                backup,
            } => {
                let target = dir.join(name);
                if *backup {
                    // Published: move the target back into `<txn>/new`, then the backup back onto the target.
                    let _ = fs::rename(&target, txn.join("new").join(name));
                    let _ = fs::rename(txn.join("backup").join(name), &target);
                } else {
                    let _ = fs::remove_file(&target);
                }
            }
        }
    }
}

impl Drop for Publish {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        // Dropped without commit: staging is memory-only; discarding it rolls back (zero change on disk).
        self.staged.clear();
        self.dirs.clear();
    }
}

fn unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Self-deleting temp directory (no tempfile dev-dependency).
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let base = std::env::temp_dir().join(format!(
                "fitshc-publish-{}-{}-{}",
                tag,
                std::process::id(),
                unix_nanos()
            ));
            fs::create_dir_all(&base).unwrap();
            TempDir(base)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn read(&self, name: &str) -> Option<Vec<u8>> {
            fs::read(self.0.join(name)).ok()
        }

        fn has_txn_dir(&self) -> bool {
            fs::read_dir(&self.0)
                .unwrap()
                .filter_map(|e| e.ok())
                .any(|e| e.file_name().to_string_lossy().starts_with(".fitshc-txn-"))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// All writes succeed.
    #[test]
    fn commit_publishes_all_staged_files() {
        let d = TempDir::new("all-ok");
        fs::write(d.path().join("keep.txt"), b"OLD").unwrap();
        let mut t = Publish::new();
        t.stage(d.path(), "fresh.txt", b"FRESH".to_vec());
        t.stage(d.path(), "keep.txt", b"NEW".to_vec());
        t.commit().unwrap();
        assert_eq!(d.read("fresh.txt").unwrap(), b"FRESH");
        assert_eq!(d.read("keep.txt").unwrap(), b"NEW");
    }

    /// Mid-commit failure in one dir: the old file's bytes restored as-is, the new file deleted.
    #[test]
    fn rollback_restores_old_bytes_and_removes_new_file() {
        let d = TempDir::new("mid-fail");
        fs::write(d.path().join("old1.txt"), b"OLD1").unwrap();
        fs::write(d.path().join("old2.txt"), b"OLD2").unwrap();
        let mut t = Publish::new();
        t.stage(d.path(), "new.txt", b"NEWFILE".to_vec());
        t.stage(d.path(), "old1.txt", b"NEW1".to_vec());
        t.stage(d.path(), "old2.txt", b"NEW2".to_vec());
        // renames: 1 = publish new.txt; 2 = backup old1; 3 = publish old1;
        // 4 = backup old2; 5 = publish old2 → fail here.
        t.fail_at_rename = Some(5);
        let err = t.commit().unwrap_err();
        assert!(err.contains("injected failure"));
        // Published old1 (had backup): new bytes deleted, old bytes restored.
        assert_eq!(d.read("old1.txt").unwrap(), b"OLD1");
        // Moved-without-replacement old2: backup moved back onto the target.
        assert_eq!(d.read("old2.txt").unwrap(), b"OLD2");
        // New file without backup: deleted.
        assert_eq!(d.read("new.txt"), None);
        assert!(!d.has_txn_dir());
    }

    /// Failure in the later dir of several: the earlier dir's published files roll back.
    #[test]
    fn rollback_spans_directories() {
        let d1 = TempDir::new("multi-a");
        let d2 = TempDir::new("multi-b");
        fs::write(d1.path().join("x.txt"), b"XOLD").unwrap();
        let mut t = Publish::new();
        t.stage(d1.path(), "x.txt", b"XNEW".to_vec());
        t.stage(d2.path(), "y.txt", b"Y".to_vec());
        // renames: 1 = backup d1/x.txt; 2 = publish d1/x.txt; 3 = publish
        // d2/y.txt (no target) → fail here, after d1 already published.
        t.fail_at_rename = Some(3);
        assert!(t.commit().is_err());
        // The earlier dir's published file rolled back to the original bytes.
        assert_eq!(d1.read("x.txt").unwrap(), b"XOLD");
        // The later dir has zero residue.
        assert_eq!(d2.read("y.txt"), None);
        assert!(!d1.has_txn_dir());
        assert!(!d2.has_txn_dir());
    }

    /// Drop without commit: rolled back (staging memory-only, zero disk change, no new dirs).
    #[test]
    fn drop_without_commit_writes_nothing() {
        let d = TempDir::new("drop");
        fs::write(d.path().join("keep.txt"), b"K").unwrap();
        let mut t = Publish::new();
        t.stage(d.path(), "keep.txt", b"NEW".to_vec());
        t.stage(d.path(), "a.txt", b"A".to_vec());
        drop(t);
        assert_eq!(d.read("keep.txt").unwrap(), b"K");
        assert_eq!(d.read("a.txt"), None);
        assert!(!d.has_txn_dir());
    }

    /// No residual txn dirs after success (multi-dir, covering overrides and additions).
    #[test]
    fn commit_success_removes_txn_dirs() {
        let d1 = TempDir::new("txn-a");
        let d2 = TempDir::new("txn-b");
        fs::write(d1.path().join("over.txt"), b"O").unwrap();
        let mut t = Publish::new();
        t.stage(d1.path(), "over.txt", b"OVER-NEW".to_vec());
        t.stage(d1.path(), "add.txt", b"ADD".to_vec());
        t.stage(d2.path(), "other.txt", b"OTHER".to_vec());
        t.commit().unwrap();
        assert_eq!(d1.read("over.txt").unwrap(), b"OVER-NEW");
        assert_eq!(d1.read("add.txt").unwrap(), b"ADD");
        assert_eq!(d2.read("other.txt").unwrap(), b"OTHER");
        assert!(!d1.has_txn_dir());
        assert!(!d2.has_txn_dir());
    }

    /// IA-BUILD-12: a txn-dir cleanup failure must not report an already
    /// completed publish as failed — the artifacts are fully on disk, and an
    /// Err exit code would make the caller think the disk never changed.
    /// Degrades to a stderr warning and Ok; residual txn dirs are tolerated
    /// by the module's design.
    #[test]
    fn commit_succeeds_when_txn_cleanup_fails() {
        let d = TempDir::new("cleanup-fail");
        let mut t = Publish::new();
        t.stage(d.path(), "a.txt", b"A".to_vec());
        t.fail_remove_txn = true;
        t.commit()
            .expect("cleanup failure must not fail the commit");
        assert_eq!(d.read("a.txt").unwrap(), b"A");
        assert!(d.has_txn_dir());
    }

    /// B8: the commit-phase `.fitshc-lock` gate. A held lock (live pid)
    /// blocks the second acquirer with a directed error naming the pid; a
    /// stale lock (dead pid / unparsable content) is stolen with a warning;
    /// dropping the guard removes the lock file.
    #[test]
    fn target_dir_lock_blocks_live_pid_and_steals_stale() {
        let d = TempDir::new("lock-b8");
        let lock_path = d.path().join(".fitshc-lock");

        // Fresh acquire: the lock file is created carrying our pid.
        let guard = match TargetDirLock::acquire(d.path()) {
            Ok(g) => g,
            Err(e) => panic!("fresh acquire must succeed: {e}"),
        };
        assert!(lock_path.is_file());
        assert_eq!(
            fs::read_to_string(&lock_path).unwrap(),
            std::process::id().to_string(),
            "the lock file records the holding pid"
        );
        // A second acquire in this process (our pid is alive) is refused.
        let err = match TargetDirLock::acquire(d.path()) {
            Err(e) => e,
            Ok(_) => panic!("a held lock must refuse the second acquirer"),
        };
        assert!(
            err.contains("locked by another fitshc")
                && err.contains(&std::process::id().to_string()),
            "{err}"
        );
        // Release: the lock file is gone, the next acquire succeeds.
        drop(guard);
        assert!(!lock_path.exists(), "drop removes the lock file");
        let re = match TargetDirLock::acquire(d.path()) {
            Ok(g) => g,
            Err(e) => panic!("re-acquire after release must succeed: {e}"),
        };
        drop(re);

        // Stale faces: a dead pid (u32 max — no such process) and an
        // unparsable/empty file both steal with the warning, not refuse.
        for stale in ["4294967295", "not-a-pid", ""] {
            fs::write(&lock_path, stale).unwrap();
            let stolen = match TargetDirLock::acquire(d.path()) {
                Ok(g) => g,
                Err(e) => panic!("a stale lock ({stale:?}) is stolen, not refused: {e}"),
            };
            drop(stolen);
        }
    }
}
