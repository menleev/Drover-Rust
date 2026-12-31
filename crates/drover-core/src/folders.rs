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

fn dir_lower_name(dir: &Path) -> String {
    dir.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// `app-*` or `phoenix-*` version folder under the Discord base dir.
pub fn is_client_host_dir(dir: &Path) -> bool {
    let name = dir_lower_name(dir);
    name.starts_with(DISCORD_APP_DIR_PREFIX) || name.starts_with(DISCORD_PHOENIX_DIR_PREFIX)
}

/// True for a Phoenix client folder. Layout markers are checked first so a
/// custom/renamed install directory is still classified correctly; the
/// `phoenix-*` name is only a fallback.
pub fn is_phoenix_dir(dir: &Path) -> bool {
    if dir.join("discord-packaging.json").is_file() || dir.join("discord_media_core.dll").is_file()
    {
        return true;
    }
    if dir.join("resources").join("app.asar").is_file() {
        return false;
    }
    dir_lower_name(dir).starts_with(DISCORD_PHOENIX_DIR_PREFIX)
}

/// True for a classic Electron client folder (`app-*`).
pub fn is_electron_dir(dir: &Path) -> bool {
    if is_phoenix_dir(dir) {
        return false;
    }
    dir_lower_name(dir).starts_with(DISCORD_APP_DIR_PREFIX)
}

/// Discord base directory (`%LOCALAPPDATA%\Discord`) for either a client
/// folder (`...\app-1.0.9275`, `...\phoenix-2.0.101989`) or the base itself.
pub fn discord_root_of(dir: &Path) -> PathBuf {
    if is_client_host_dir(dir) {
        dir.parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| dir.to_path_buf())
    } else {
        dir.to_path_buf()
    }
}

/// All `app-*` / `phoenix-*` subdirectories of `base` that contain a Discord executable.
pub fn app_dirs_in_base(base: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(base) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy().to_ascii_lowercase();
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
    fn version_of(path: &Path) -> (Vec<u64>, bool) {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return (Vec::new(), false);
        };
        let Some((_, ver)) = name.split_once('-') else {
            return (Vec::new(), false);
        };
        let mut pure = true;
        let parts = ver
            .split('.')
            .map(|part| match part.parse::<u64>() {
                Ok(n) => n,
                Err(_) => {
                    pure = false;
                    let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
                    digits.parse().unwrap_or(0)
                }
            })
            .collect();
        (parts, pure)
    }
    dirs.iter()
        .max_by(|a, b| {
            let (va, pure_a) = version_of(a);
            let (vb, pure_b) = version_of(b);
            let n = va.len().max(vb.len());
            for i in 0..n {
                let x = va.get(i).copied().unwrap_or(0);
                let y = vb.get(i).copied().unwrap_or(0);
                match x.cmp(&y) {
                    std::cmp::Ordering::Equal => continue,
                    other => return other,
                }
            }
            pure_a.cmp(&pure_b)
        })
        .cloned()
}

/// Client `app-*` / `phoenix-*` dirs sharing the base of `exe_path`.
/// Works for the normal `<base>\app-1\Discord.exe` and for root helpers
/// like `<base>\updater_bootstrap.exe`.
pub fn sibling_app_dirs(exe_path: &Path) -> Vec<PathBuf> {
    match exe_path.parent() {
        Some(dir) => {
            let base = discord_root_of(dir);
            app_dirs_in_base(&base)
        }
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

    #[test]
    fn client_host_root_and_layout() {
        let app = Path::new(r"C:\Users\u\AppData\Local\Discord\app-1.0.9275");
        let phoenix = Path::new(r"C:\Users\u\AppData\Local\Discord\phoenix-2.0.101989");
        let root = Path::new(r"C:\Users\u\AppData\Local\Discord");
        assert!(is_client_host_dir(app));
        assert!(is_client_host_dir(phoenix));
        assert!(!is_client_host_dir(root));
        assert_eq!(discord_root_of(app), root);
        assert_eq!(discord_root_of(root), root);
        assert!(is_electron_dir(app));
        // Name fallback for phoenix; layout markers are checked first.
        assert!(is_phoenix_dir(phoenix));
        assert!(!is_electron_dir(phoenix));
        assert_eq!(
            sibling_app_dirs(Path::new(
                r"C:\Users\u\AppData\Local\Discord\updater_bootstrap.exe"
            )),
            Vec::<PathBuf>::new()
        );
    }

    #[test]
    fn newest_install_dir_prefers_pure_version_over_bak() {
        let a = PathBuf::from(r"C:\Discord\app-1.0.9275");
        let b = PathBuf::from(r"C:\Discord\app-1.0.9275-bak");
        let c = PathBuf::from(r"C:\Discord\app-1.0.9274");
        assert_eq!(
            newest_install_dir(&[b.clone(), c.clone(), a.clone()]),
            Some(a)
        );
    }
}
