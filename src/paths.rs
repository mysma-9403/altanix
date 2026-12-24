//! Filesystem locations used by the CLI.
//!
//! The CLI never writes into the user's repository unless they ask for a report
//! at a specific path. Caches (semantic graphs, learned rules) live in the
//! platform cache directory and can be relocated with `ALTANIX_CACHE_DIR`.

use std::path::PathBuf;

fn non_empty_env(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Root cache directory.
///
/// Resolution order: `ALTANIX_CACHE_DIR`, `XDG_CACHE_HOME/altanix`,
/// `%LOCALAPPDATA%\altanix\cache` on Windows, `~/Library/Caches/altanix` on
/// macOS, `~/.cache/altanix` elsewhere, and finally the system temp directory.
pub fn cache_dir() -> PathBuf {
    if let Some(dir) = non_empty_env("ALTANIX_CACHE_DIR") {
        return dir;
    }
    if let Some(xdg) = non_empty_env("XDG_CACHE_HOME") {
        return xdg.join("altanix");
    }
    if cfg!(windows) {
        if let Some(local) = non_empty_env("LOCALAPPDATA") {
            return local.join("altanix").join("cache");
        }
    }
    if let Some(home) = non_empty_env("HOME").or_else(|| non_empty_env("USERPROFILE")) {
        if cfg!(target_os = "macos") {
            return home.join("Library").join("Caches").join("altanix");
        }
        return home.join(".cache").join("altanix");
    }
    std::env::temp_dir().join("altanix")
}

/// Where whole-repository semantic graph snapshots are persisted between runs.
pub fn repo_graphs_dir() -> PathBuf {
    cache_dir().join("repo_graphs")
}

/// Where locally learned repository rules are persisted between runs.
pub fn repo_memory_file() -> PathBuf {
    cache_dir().join("repo_memory.json")
}

/// Data directory for the optional self-hosted server (`ALTANIX_DATA_DIR`, default `data`).
#[allow(dead_code)]
pub fn data_dir() -> PathBuf {
    non_empty_env("ALTANIX_DATA_DIR").unwrap_or_else(|| PathBuf::from("data"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_cache_dir_wins() {
        // SAFETY: tests in this module are the only readers of this variable.
        unsafe { std::env::set_var("ALTANIX_CACHE_DIR", "/tmp/altanix-test-cache") };
        assert_eq!(cache_dir(), PathBuf::from("/tmp/altanix-test-cache"));
        assert!(repo_graphs_dir().ends_with("repo_graphs"));
        unsafe { std::env::remove_var("ALTANIX_CACHE_DIR") };
    }
}
