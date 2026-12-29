use std::{env, fs, path::PathBuf};

// Embed the source tree so deployed workers never load code from the working directory.
fn expand(name: &str, out: &mut String) {
    let path = format!("opencl/{name}");
    println!("cargo:rerun-if-changed={path}");
    for line in fs::read_to_string(path).unwrap().lines() {
        if let Some(dep) = line
            .trim()
            .strip_prefix("#include \"")
            .and_then(|s| s.strip_suffix('"'))
        {
            expand(dep, out);
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
}

fn main() {
    if env::var_os("CARGO_FEATURE_RUNTIME").is_none() {
        return;
    }
    let dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let mut source = String::new();
    expand("search.cl", &mut source);
    fs::write(dir.join("worker.cl"), source).unwrap();
    // Some Linux distributions install only the versioned ICD loader.
    if env::var("CARGO_CFG_TARGET_OS").unwrap() == "linux" {
        fs::write(dir.join("libOpenCL.so"), "INPUT ( libOpenCL.so.1 )\n").unwrap();
        println!("cargo:rustc-link-search=native={}", dir.display());
    }
}
