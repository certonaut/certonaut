use std::fs;

fn main() {
    // reqwest version extraction
    let cargo_lock = fs::read_to_string("Cargo.lock").expect("Failed to read Cargo.lock");
    let lockfile: toml::Value = toml::from_str(&cargo_lock).expect("Failed to parse Cargo.lock");
    let reqwest_version = lockfile["package"]
        .as_array()
        .expect("Expected package array")
        .iter()
        .find(|pkg| pkg["name"].as_str() == Some("reqwest"))
        .and_then(|pkg| pkg["version"].as_str())
        .expect("Failed to find reqwest version");
    println!("cargo:rustc-env=REQWEST_VERSION={reqwest_version}");
    println!("cargo::rerun-if-changed=testdata");
    println!("cargo::rerun-if-changed=.sqlx");
    println!("cargo::rerun-if-changed=db/migrations");

    emit_version();

    #[cfg(all(target_os = "linux", feature = "magic-solver"))]
    build_bpf_skeleton();
}

#[allow(dead_code)]
const SRC: &str = "src/bpf/port_mapper.bpf.c";

#[cfg(all(target_os = "linux", feature = "magic-solver"))]
fn build_bpf_skeleton() {
    let out = std::path::PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR")
            .expect("CARGO_MANIFEST_DIR must be set in build script"),
    )
    .join("src")
    .join("bpf")
    .join("port_mapper.skel.rs");

    let arch = std::env::var("CARGO_CFG_TARGET_ARCH")
        .expect("CARGO_CFG_TARGET_ARCH must be set in build script");

    libbpf_cargo::SkeletonBuilder::new()
        .source(SRC)
        .clang_args([
            std::ffi::OsStr::new("-I"),
            vmlinux::include_path_root().join(arch).as_os_str(),
        ])
        .build_and_generate(&out)
        .unwrap();
    println!("cargo:rerun-if-changed={SRC}");
}

/// Emit the version string used by the CLI. In addition to the crate version, it contains the
/// git commit the binary was built from, so that development builds (which all share the same
/// crate version) can be told apart. The commit is attached as semver build metadata
/// (`0.2.0+abcdef1234`), which keeps the version a valid semver and keeps the commit out of
/// version precedence comparisons.
fn emit_version() {
    let pkg_version = env!("CARGO_PKG_VERSION");
    let version = match git_version() {
        Some(git_version) => format!("{pkg_version}+{git_version}"),
        // Not a git checkout (e.g. source tarball), or no git available: crate version only.
        None => pkg_version.to_owned(),
    };
    println!("cargo::rustc-env=CERTONAUT_VERSION={version}");
}

fn git(args: &[&str]) -> Option<String> {
    let output = std::process::Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8(output.stdout).ok()?.trim().to_owned())
}

fn git_version() -> Option<String> {
    let commit = git(&["rev-parse", "--short=10", "HEAD"])?;
    // Without these, cargo would not re-run this build script when HEAD moves, baking a stale
    // commit hash into the binary.
    let mut rerun_if_changed = vec!["HEAD".to_owned(), "index".to_owned()];
    if let Some(head_ref) = git(&["symbolic-ref", "--quiet", "HEAD"]) {
        rerun_if_changed.push(head_ref);
    }
    for path in rerun_if_changed {
        if let Some(path) = git(&["rev-parse", "--git-path", &path])
            && fs::exists(&path).unwrap_or(false)
        {
            println!("cargo::rerun-if-changed={path}");
        }
    }
    // Best-effort only: a source file edited since the last build script run is not detected.
    // A dot-separated build metadata identifier, not a `-dirty` suffix: the latter would be a
    // semver pre-release marker, sorting the build below the release it was actually built from.
    let dirty =
        git(&["status", "--porcelain", "--untracked-files=no"]).is_some_and(|s| !s.is_empty());
    Some(if dirty {
        format!("{commit}.dirty")
    } else {
        commit
    })
}
