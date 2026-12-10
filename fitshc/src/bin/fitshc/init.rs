//! `fitshc init`: scaffold a minimal buildable / testable project.

use super::*;
use std::fs;
use std::io::Write;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Contract,
    Lockscript,
}

pub(super) fn cmd_init(args: &[String]) -> Result<(), String> {
    let mut dir: Option<PathBuf> = None;
    let mut kind = Kind::Contract;
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--kind" => {
                i += 1;
                let v = args.get(i).ok_or("missing value for --kind")?;
                kind = match v.as_str() {
                    "contract" => Kind::Contract,
                    "lockscript" => Kind::Lockscript,
                    other => {
                        return Err(format!("--kind expects contract|lockscript, got '{other}'"));
                    }
                };
            }
            "--force" => force = true,
            "--help" | "-h" => {
                print_help();
                return Ok(());
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown flag '{other}' for `fitshc init`"));
            }
            other => {
                if dir.is_some() {
                    return Err(format!("unexpected argument '{other}'"));
                }
                dir = Some(PathBuf::from(other));
            }
        }
        i += 1;
    }
    let dir = dir.unwrap_or_else(|| PathBuf::from("."));
    let cwd = env::current_dir().map_err(|e| format!("current dir: {e}"))?;
    let root = if dir.is_absolute() {
        dir
    } else {
        cwd.join(dir)
    };
    if root.exists() {
        let is_empty = fs::read_dir(&root)
            .map_err(|e| format!("read {}: {e}", root.display()))?
            .next()
            .is_none();
        if !is_empty && !force {
            return Err(format!(
                "directory {} is not empty — pass --force to overwrite scaffold files",
                root.display()
            ));
        }
    } else {
        fs::create_dir_all(&root).map_err(|e| format!("mkdir {}: {e}", root.display()))?;
    }
    let test_entry = match kind {
        Kind::Contract => {
            write_contract_scaffold(&root, force)?;
            "App.test.fitsh"
        }
        Kind::Lockscript => {
            write_lockscript_scaffold(&root, force)?;
            "Mini.test.fitsh"
        }
    };
    // U1 acceptance: `init && build && test` exits 0 — the scaffold blesses a
    // smoke-test lock right after writing, so the first `test` never exits
    // non-zero over a missing `.lock`.
    bless_smoke(&root, test_entry)?;
    println!("Initialized {} ({})", root.display(), kind_label(kind));
    println!("Next: cd {} && fitshc build && fitshc test", root.display());
    Ok(())
}

fn bless_smoke(root: &Path, test_entry: &str) -> Result<(), String> {
    let entry = root.join(test_entry);
    let state = root.join("state.json");
    let report = fitshc::testrt::run_test_file(
        &entry,
        fitshc::testrt::TestRtOptions {
            state: Some(state),
            bless: true,
            locked: false,
            ignore_lock_height: false,
            debug_mode: true, // aligned with the default `fitshc test` (debug)
            guards: fitshc::testrt::GuardConfig::default(),
            selectors: Vec::new(),
            json: false,
            prune: false,
            assert_lines: false,
            require_as_assert: false,
            guard_level: vm::lang::syntax::GuardLevel::L2,
            verbose: false,
            cli: Default::default(),
        },
    );
    if let Some(err) = report.error {
        return Err(format!("init smoke bless failed: {err}"));
    }
    if report.failed > 0 || !report.lock_mismatches.is_empty() {
        return Err(format!(
            "init smoke bless failed: {} failed, {} lock mismatch(es)",
            report.failed,
            report.lock_mismatches.len()
        ));
    }
    Ok(())
}

fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Contract => "contract",
        Kind::Lockscript => "lockscript",
    }
}

fn print_help() {
    println!(
        "fitshc init [dir] [--kind contract|lockscript] [--force]\n\
         \n\
         Create a minimal FitSH project (fitsh.toml, entry, smoke test, state.json).\n\
         Default kind=contract, dir=.\n\
         Product boundary: fitshc stops at unsigned transaction packages;\n\
         signing and broadcast are external."
    );
}

fn write_contract_scaffold(root: &Path, force: bool) -> Result<(), String> {
    write_file(
        root,
        "fitsh.toml",
        force,
        r#"[project]
main = "App.fitsh"

[build]
target = "target"

[test]
state = "state.json"

[addr]
# LibName = "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9"

# [node]
# api = "http://127.0.0.1:8081"

# Deploy (`fitshc deploy`) needs a protocol cost source: uncomment [deploy]
# below (at least `protocol_cost`), or set [node] api to quote the fee.
# [deploy]
# fee = "1hac"
# protocol_cost = "1h244"
# by = "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9"
"#,
    )?;
    write_file(
        root,
        "App.fitsh",
        force,
        r#"pragma fitsh 1.0.0

contract App {
    function external ping() -> u64 {
        return 1
    }
}
"#,
    )?;
    write_file(
        root,
        "App.test.fitsh",
        force,
        r#"pragma fitsh 1.0.0

debug TestApp {
    lib main = 255
    lib test = 254
    account alice = "init-alice"

    deploy App = { by: alice }

    function smoke() {
        test.set_hac(alice, 100hac)
        test.by(alice)
        var r = main.check()
        assert r["ok"]
    }

    function check() {
        assert App.ping() == 1
    }
}
"#,
    )?;
    write_file(
        root,
        "state.json",
        force,
        r#"{
  "height": 1,
  "addr": {
    "alice": { "pass": "init-alice" }
  },
  "balances": {
    "alice": { "hac": "100:248" }
  },
  "storage": {}
}
"#,
    )?;
    write_file(
        root,
        "README.md",
        force,
        "# App\n\n```bash\nfitshc build\nfitshc test\nfitshc check\n\n# deploy needs a protocol cost source: uncomment [deploy]\n# (at least `protocol_cost`) in fitsh.toml, or set [node] api.\nfitshc deploy --unit App --by <addr>\n```\n",
    )?;
    Ok(())
}

fn write_lockscript_scaffold(root: &Path, force: bool) -> Result<(), String> {
    write_file(
        root,
        "fitsh.toml",
        force,
        r#"[project]
main = "Mini.fitsh"

[build]
target = "target"

[test]
state = "state.json"

[addr]

# [node]
# api = "http://127.0.0.1:8081"

# [unlock]
# fee = "1hac"
# by = "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9"
"#,
    )?;
    write_file(
        root,
        "Mini.fitsh",
        force,
        r#"pragma fitsh 1.0.0

lockscript Mini {
    const OWNER : address = 1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9

    function inline signed(a: address) -> u32 {
        if check_signature(a) { return 1 }
        return 0
    }

    function accept() {
        require 1, signed(OWNER) == 1
    }
}
"#,
    )?;
    write_file(
        root,
        "Mini.test.fitsh",
        force,
        r#"pragma fitsh 1.0.0

debug TestMini {
    lib main = 255
    lib test = 254
    account alice = "init-alice"
    account bob = "init-bob"

    account script = Mini {
        OWNER: alice
    }

    function smoke() {
        test.set_hac(alice, 100hac)
        test.set_hac(script, 10hac)
        test.by(alice)
        test.unlock(script, "accept")
        test.attach_transfer(script, bob, 1hac)
        assert test.submit()["ok"]
    }
}
"#,
    )?;
    write_file(
        root,
        "state.json",
        force,
        r#"{
  "height": 1,
  "addr": {
    "alice": { "pass": "init-alice" },
    "bob": { "pass": "init-bob" }
  },
  "balances": {
    "alice": { "hac": "100:248" }
  },
  "storage": {}
}
"#,
    )?;
    write_file(
        root,
        "README.md",
        force,
        "# Mini\n\n```bash\nfitshc build\nfitshc test\nfitshc unlock --unit Mini --leaf accept --by <addr>\n```\n",
    )?;
    Ok(())
}

fn write_file(root: &Path, name: &str, force: bool, contents: &str) -> Result<(), String> {
    let path = root.join(name);
    if path.exists() && !force {
        return Err(format!(
            "{} already exists — pass --force to overwrite",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let mut f = fs::File::create(&path).map_err(|e| format!("write {}: {e}", path.display()))?;
    f.write_all(contents.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod init_tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("fitshc-init-tests-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// U1: `init` scaffolds a buildable/testable contract project and
    /// blesses the smoke test's DEBUG lock (the default `fitshc test`
    /// flavor — no `.release.lock` is written). A re-run over a non-empty
    /// directory is a directed error without `--force` and green with it.
    #[test]
    fn init_contract_scaffold_blesses_the_debug_lock() {
        let root = scratch("contract");
        cmd_init(&args(&["--kind", "contract", &root.display().to_string()]))
            .unwrap_or_else(|e| panic!("contract init must succeed: {e}"));
        for name in [
            "fitsh.toml",
            "App.fitsh",
            "App.test.fitsh",
            "state.json",
            "README.md",
        ] {
            assert!(root.join(name).is_file(), "{name} must exist");
        }
        // The smoke bless aligns with the default `fitshc test` (debug).
        assert!(
            root.join("App.test.fitsh.lock").is_file(),
            "the smoke bless writes the debug lock"
        );
        assert!(
            !root.join("App.test.fitsh.release.lock").exists(),
            "no release lock is written"
        );
        // Non-empty directory: directed error naming --force; then green.
        let err = match cmd_init(&args(&[&root.display().to_string()])) {
            Err(e) => e,
            Ok(_) => panic!("a second init over a non-empty dir must fail"),
        };
        assert!(err.contains("--force"), "{err}");
        cmd_init(&args(&["--force", &root.display().to_string()]))
            .unwrap_or_else(|e| panic!("--force re-init must succeed: {e}"));
    }

    /// U1/U5: the lockscript scaffold serves `unlock --simulate` flows —
    /// the smoke test carries a `test.unlock` and blesses its debug lock.
    #[test]
    fn init_lockscript_scaffold_blesses_its_debug_lock() {
        let root = scratch("lockscript");
        cmd_init(&args(&[
            "--kind",
            "lockscript",
            &root.display().to_string(),
        ]))
        .unwrap_or_else(|e| panic!("lockscript init must succeed: {e}"));
        for name in [
            "fitsh.toml",
            "Mini.fitsh",
            "Mini.test.fitsh",
            "state.json",
            "README.md",
        ] {
            assert!(root.join(name).is_file(), "{name} must exist");
        }
        assert!(root.join("Mini.test.fitsh.lock").is_file());
        assert!(
            !root.join("Mini.test.fitsh.release.lock").exists(),
            "no release lock is written"
        );
        // The scaffold's smoke test exercises test.unlock + test.submit().
        let smoke = fs::read_to_string(root.join("Mini.test.fitsh")).unwrap();
        assert!(
            smoke.contains("test.unlock"),
            "the smoke test drives an unlock"
        );
        assert!(
            smoke.contains("test.submit()"),
            "the smoke test submits the envelope"
        );
    }

    /// Parse faces: unknown `--kind`, unknown flags and double positionals
    /// are all directed errors.
    #[test]
    fn init_parse_faces_are_directed() {
        let root = scratch("parse");
        let err = cmd_init(&args(&["--kind", "both", &root.display().to_string()])).unwrap_err();
        assert!(err.contains("--kind expects contract|lockscript"), "{err}");
        let err = cmd_init(&args(&["--wat", &root.display().to_string()])).unwrap_err();
        assert!(err.contains("unknown flag '--wat'"), "{err}");
        let err = cmd_init(&args(&[&root.display().to_string(), "extra"])).unwrap_err();
        assert!(err.contains("unexpected argument 'extra'"), "{err}");
    }
}
