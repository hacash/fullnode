use std::time::{SystemTime, UNIX_EPOCH};
fn main() {
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let seconds = std::env::var("SOURCE_DATE_EPOCH")
        .map(|s| {
            s.parse::<u64>()
                .expect("SOURCE_DATE_EPOCH must be Unix seconds")
        })
        .unwrap_or_else(|_| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
        });
    // Use UTC on the release host. The epoch alone remains portable without GNU date.
    let stamp = std::process::Command::new("date")
        .args(["-u", "-d", &format!("@{seconds}"), "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .unwrap_or_else(|| format!("unix:{seconds}"));
    println!("cargo:rustc-env=HACASH_BUILD_TIME={}", stamp.trim());
}
