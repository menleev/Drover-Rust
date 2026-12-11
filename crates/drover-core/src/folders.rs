//! Discord installation discovery used by the DLL: sibling `app-*`
//! folders of the running executable (parent of `app-<ver>`), so files
//! follow Squirrel updates into fresh folders.

use std::path::{Path, PathBuf};

pub const DISCORD_FILENAMES: [&str; 3] = ["Discord.exe", "DiscordCanary.exe", "DiscordPTB.exe"];
pub const DISCORD_APP_DIR_PREFIX: &str = "app-";
/// Phoenix (Rust client) install folders: `<base>\phoenix-<version>\`.
pub const DISCORD_PHOENIX_DIR_PREFIX: &str = "phoenix-";

pub fn is_discord_executable(filename: &str) -> bool {
    // Compare on the bare file name, case-insensitively.
    let base = filename.rsplit(['\\', '/']).next().unwrap_or(filename);
    DISCORD_FILENAMES
        .iter()
        .any(|n| n.eq_ignore_ascii_case(base))
}

pub fn dir_has_discord_executable(dir: &Path) -> bool {
    DISCORD_FILENAMES.iter().any(|n| dir.join(n).is_file())
}

/// All `app-*` subdirectories of `base` that contain a Discord executable.
pub fn app_dirs_in_base(base: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(base) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(DISCORD_APP_DIR_PREFIX) || name.starts_with(DISCORD_PHOENIX_DIR_PREFIX)
        {
            let path = entry.path();
            if path.is_dir() && dir_has_discord_executable(&path) {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

/// Newest install dir by numeric version suffix (`app-1.0.9273`,
/// `phoenix-2.0.101321`); shorter versions pad with zeros.
pub fn newest_install_dir(dirs: &[PathBuf]) -> Option<PathBuf> {
    fn version_of(path: &Path) -> Vec<u64> {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return Vec::new();
        };
        let Some((_, ver)) = name.split_once('-') else {
            return Vec::new();
        };
        ver.split('.')
            .map(|part| part.parse().unwrap_or(0))
            .collect()
    }
    dirs.iter()
        .max_by(|a, b| {
            let va = version_of(a);
            let vb = version_of(b);
            let n = va.len().max(vb.len());
            for i in 0..n {
                let x = va.get(i).copied().unwrap_or(0);
                let y = vb.get(i).copied().unwrap_or(0);
                match x.cmp(&y) {
                    std::cmp::Ordering::Equal => continue,
                    other => return other,
                }
            }
            std::cmp::Ordering::Equal
        })
        .cloned()
}

/// Sibling `app-*` dirs: the running exe lives in `<base>\app-<ver>\Discord.exe`.
pub fn sibling_app_dirs(exe_path: &Path) -> Vec<PathBuf> {
    match exe_path.parent().and_then(|p| p.parent()) {
        Some(base) => app_dirs_in_base(base),
        None => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exe_name_matching() {
        assert!(is_discord_executable("Discord.exe"));
        assert!(is_discord_executable("discordcanary.EXE"));
        assert!(is_discord_executable(r"C:\x\app-1\DiscordPTB.exe"));
        assert!(!is_discord_executable("Update.exe"));
        assert!(!is_discord_executable("DiscordHelper.exe"));
        assert!(!is_discord_executable(""));
    }
}
