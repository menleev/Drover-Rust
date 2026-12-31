//! `drover.ini` handling. Format (unchanged from the Delphi version):
//!
//! ```ini
//! [drover]
//! proxy = http://127.0.0.1:1080
//! ```

use std::fs;
use std::path::Path;

pub const DLL_FILENAME: &str = "version.dll";
pub const OPTIONS_FILENAME: &str = "drover.ini";
pub const PACKET_FILENAME: &str = "drover-packet.bin";
/// Phoenix carrier (system-DLL name, not in Discord's package
/// manifest — the updater never overwrites it).
pub const COREMSG_FILENAME: &str = "CoreMessaging.dll";

/// Default voice-bypass packet written when no packet file is found in the
/// active folder, temp backup, or sibling folders. Byte-identical to
/// `dist/drover-packet.bin`.
pub const DEFAULT_PACKET_TEMPLATE: &[u8] = &[
    0x00, 0x01, 0x00, 0x50, 0x21, 0x12, 0xA4, 0x42, 0x5A, 0x4B, 0x4B, 0x75, 0x68, 0x47, 0x78, 0x65,
    0x70, 0x6E, 0x64, 0x30, 0x00, 0x06, 0x00, 0x09, 0x51, 0x42, 0x7A, 0x50, 0x3A, 0x74, 0x6E, 0x57,
    0x6B, 0x00, 0x00, 0x00, 0xC0, 0x57, 0x00, 0x04, 0x00, 0x00, 0x03, 0xE7, 0x80, 0x2A, 0x00, 0x08,
    0xB6, 0xBC, 0xEF, 0x7B, 0xB3, 0xF7, 0x28, 0x98, 0x00, 0x25, 0x00, 0x00, 0x00, 0x24, 0x00, 0x04,
    0x6E, 0x00, 0x1E, 0xFF, 0x00, 0x08, 0x00, 0x14, 0xAA, 0x4F, 0x94, 0xF9, 0x1F, 0xF5, 0xCE, 0xBE,
    0xDF, 0xEC, 0x9E, 0x66, 0xAD, 0xD3, 0xDD, 0x9B, 0xB7, 0x95, 0xED, 0x6E, 0x80, 0x28, 0x00, 0x04,
    0x2B, 0x1F, 0xB6, 0x35,
];

/// Default `drover.ini` written when no config exists in the carrier folder,
/// host folder, per-client temp backup or sibling client folders.
/// Mirrors `dist/drover.ini`.
pub const DEFAULT_INI_TEMPLATE: &str = "[drover]\n\
; Proxy server for Discord TCP traffic: http://host:port or socks5://host:port\n\
; Empty value = Direct mode (UDP voice trick only, no proxy)\n\
proxy =\n\
; Uncomment to enable drover-<pid>.log next to Discord.exe (truncated every launch):\n\
; logs = true\n\
; If the proxy host cannot be resolved: block (default) or direct (fail-open):\n\
; on_proxy_error = block\n\
; Optional voice tuning for future Discord versions (defaults shown):\n\
; voice_packet_len = 74\n\
; voice_prefix_delay_ms = 50\n\
; voice_port_min = 19250\n\
; voice_port_max = 19600\n\
; Tip: wrap a value in double quotes to keep it literal (e.g. a password containing \" ;\").\n";

#[derive(Debug, Clone, Default)]
pub struct DroverOptions {
    pub proxy: String,
    /// Raw `logs` value: empty/absent or "false" = logging fully off;
    /// "true"/"1"/"yes"/"on" = default `drover-<pid>.log` next to the exe;
    /// a path-like value (contains `\` or `/`, or ends in `.log`) = that
    /// file (relative paths are resolved against the exe directory).
    /// The log file is truncated on every launch when enabled.
    pub logs: String,
    /// Optional first-voice-packet length that triggers the UDP prefix
    /// injection. Discord-version-dependent; unset = 74 (current client).
    pub voice_packet_len: Option<usize>,
    /// Optional delay (ms) after injecting the UDP prefix bytes.
    /// Unset = 50.
    pub voice_prefix_delay_ms: Option<u64>,
    /// Optional destination-port range that triggers the UDP prefix
    /// injection (Discord voice servers). Unset = 19250..=19600.
    pub voice_port_min: Option<u16>,
    pub voice_port_max: Option<u16>,
    /// Policy when `proxy` is set but the proxy host cannot be resolved:
    /// "block" (default) fails affected connections instead of leaking
    /// traffic direct; the literal value "direct" keeps fail-open.
    pub on_proxy_error: String,
}

impl DroverOptions {
    pub fn voice_packet_len(&self) -> usize {
        self.voice_packet_len.unwrap_or(DEFAULT_VOICE_PACKET_LEN)
    }

    pub fn voice_prefix_delay_ms(&self) -> u64 {
        self.voice_prefix_delay_ms
            .unwrap_or(DEFAULT_VOICE_PREFIX_DELAY_MS)
    }

    /// Inclusive UDP destination-port range for the voice trigger.
    /// Inverted/invalid config falls back to the defaults per-end.
    pub fn voice_port_range(&self) -> (u16, u16) {
        let lo = self.voice_port_min.unwrap_or(DEFAULT_VOICE_PORT_MIN);
        let hi = self.voice_port_max.unwrap_or(DEFAULT_VOICE_PORT_MAX);
        if lo <= hi {
            (lo, hi)
        } else {
            (DEFAULT_VOICE_PORT_MIN, DEFAULT_VOICE_PORT_MAX)
        }
    }

    /// True when an unresolvable proxy must fail connections instead of
    /// falling back to a direct connection (default, privacy-preserving).
    /// Only the literal value "direct" opts into fail-open.
    pub fn proxy_error_blocks(&self) -> bool {
        !self.on_proxy_error.eq_ignore_ascii_case("direct")
    }
}

pub const DEFAULT_VOICE_PACKET_LEN: usize = 74;
pub const DEFAULT_VOICE_PREFIX_DELAY_MS: u64 = 50;
pub const DEFAULT_VOICE_PORT_MIN: u16 = 19250;
pub const DEFAULT_VOICE_PORT_MAX: u16 = 19600;

/// Strip a trailing inline comment (`value ; comment`) from an ini value.
/// Only a ';' preceded by whitespace starts a comment, so values that
/// legitimately contain ';' stay intact.
fn strip_inline_comment(value: &str) -> &str {
    let bytes = value.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b';' && i > 0 && (bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') {
            return value[..i].trim_end();
        }
    }
    value
}

pub fn load_options(path: &Path) -> DroverOptions {
    use std::io::Read as _;
    const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
    let mut result = DroverOptions::default();
    // Lossy decode: a stray non-UTF-8 byte (e.g. a CP1251 comment saved
    // by Russian Windows Notepad) must not discard the whole config.
    // A UTF-8 BOM is stripped so the [drover] header is recognised.
    // Bounded read prevents an accidental huge file from exhausting memory.
    let Ok(file) = fs::File::open(path) else {
        return result;
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_CONFIG_BYTES
    {
        return result;
    }
    let decoded = String::from_utf8_lossy(&bytes);
    let text: &str = decoded.strip_prefix('\u{feff}').unwrap_or(&decoded);
    let mut in_section = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line[1..line.len() - 1]
                .trim()
                .eq_ignore_ascii_case("drover");
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some(eq) = line.find('=') {
            let key = line[..eq].trim();
            // Double-quoted values are literal (no comment stripping):
            // protects passwords containing " ;" from truncation.
            let raw_value = line[eq + 1..].trim();
            let unquoted;
            let value: &str = match raw_value.strip_prefix('"') {
                Some(rest) => match rest.find('"') {
                    Some(end) => {
                        unquoted = &rest[..end];
                        unquoted
                    }
                    None => strip_inline_comment(raw_value),
                },
                None => strip_inline_comment(raw_value),
            };
            if key.eq_ignore_ascii_case("proxy") {
                result.proxy = value.to_string();
            } else if key.eq_ignore_ascii_case("logs") {
                result.logs = value.to_string();
            } else if key.eq_ignore_ascii_case("voice_packet_len") {
                // 0 or junk = leave unset (compiled-in default applies).
                if let Ok(n) = value.parse::<usize>() {
                    if (1..=65535).contains(&n) {
                        result.voice_packet_len = Some(n);
                    }
                }
            } else if key.eq_ignore_ascii_case("voice_prefix_delay_ms") {
                if let Ok(n) = value.parse::<u64>() {
                    if n <= 10_000 {
                        result.voice_prefix_delay_ms = Some(n);
                    }
                }
            } else if key.eq_ignore_ascii_case("voice_port_min") {
                if let Ok(n) = value.parse::<u16>() {
                    if n >= 1 {
                        result.voice_port_min = Some(n);
                    }
                }
            } else if key.eq_ignore_ascii_case("voice_port_max") {
                if let Ok(n) = value.parse::<u16>() {
                    if n >= 1 {
                        result.voice_port_max = Some(n);
                    }
                }
            } else if key.eq_ignore_ascii_case("on_proxy_error") {
                result.on_proxy_error = value.to_string();
            }
        }
    }
    result
}

/// Extra files that travel with the DLL (optional voice-bypass packet).
pub fn extra_filenames() -> [&'static str; 1] {
    [PACKET_FILENAME]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_value_and_port_range() {
        let dir = std::env::temp_dir().join(format!("drover-test-q-{}.ini", std::process::id()));
        fs::write(
            &dir,
            "[drover]\nproxy = \"http://user:p%40ss@127.0.0.1:1080\" ; trailing\nvoice_port_min = 19000\nvoice_port_max = 19500\n",
        )
        .unwrap();
        let opt = load_options(&dir);
        assert_eq!(opt.proxy, "http://user:p%40ss@127.0.0.1:1080");
        assert_eq!(opt.voice_port_range(), (19000, 19500));
        // Inverted range falls back to defaults.
        fs::write(
            &dir,
            "[drover]\nvoice_port_min = 20000\nvoice_port_max = 19000\n",
        )
        .unwrap();
        let opt = load_options(&dir);
        assert_eq!(
            opt.voice_port_range(),
            (DEFAULT_VOICE_PORT_MIN, DEFAULT_VOICE_PORT_MAX)
        );
        let _ = fs::remove_file(&dir);
    }

    #[test]
    fn parse_sample_ini() {
        let dir = std::env::temp_dir().join(format!("drover-test-{}.ini", std::process::id()));
        fs::write(
            &dir,
            "[drover]\n; comment\nproxy = http://127.0.0.1:1080\nlogs = true\n",
        )
        .unwrap();
        let opt = load_options(&dir);
        assert_eq!(opt.proxy, "http://127.0.0.1:1080");
        assert_eq!(opt.logs, "true");
        let _ = fs::remove_file(dir);
    }

    #[test]
    fn inline_comment_stripped() {
        let dir = std::env::temp_dir().join(format!("drover-test2-{}.ini", std::process::id()));
        fs::write(
            &dir,
            "[drover]\nproxy = http://127.0.0.1:1080 ; local proxy\n",
        )
        .unwrap();
        let opt = load_options(&dir);
        assert_eq!(opt.proxy, "http://127.0.0.1:1080");
        let _ = fs::remove_file(dir);
    }

    #[test]
    fn bom_and_non_utf8_comment_survive() {
        let dir = std::env::temp_dir().join(format!("drover-test3-{}.ini", std::process::id()));
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(b"[drover]\n; \xC0\xFF comment\nproxy = http://127.0.0.1:1080\n");
        fs::write(&dir, &bytes).unwrap();
        let opt = load_options(&dir);
        assert_eq!(opt.proxy, "http://127.0.0.1:1080");
        let _ = fs::remove_file(dir);
    }

    #[test]
    fn voice_tuning_defaults_and_overrides() {
        let dir = std::env::temp_dir().join(format!("drover-test4-{}.ini", std::process::id()));
        fs::write(&dir, "[drover]\nproxy = http://127.0.0.1:1080\n").unwrap();
        let opt = load_options(&dir);
        assert_eq!(opt.voice_packet_len(), DEFAULT_VOICE_PACKET_LEN);
        assert_eq!(opt.voice_prefix_delay_ms(), DEFAULT_VOICE_PREFIX_DELAY_MS);

        fs::write(
            &dir,
            "[drover]\nvoice_packet_len = 96\nvoice_prefix_delay_ms = 0\n",
        )
        .unwrap();
        let opt = load_options(&dir);
        assert_eq!(opt.voice_packet_len(), 96);
        assert_eq!(opt.voice_prefix_delay_ms(), 0);

        fs::write(
            &dir,
            "[drover]\nvoice_packet_len = junk\nvoice_prefix_delay_ms = 999999\n",
        )
        .unwrap();
        let opt = load_options(&dir);
        assert_eq!(opt.voice_packet_len(), DEFAULT_VOICE_PACKET_LEN);
        assert_eq!(opt.voice_prefix_delay_ms(), DEFAULT_VOICE_PREFIX_DELAY_MS);
        let _ = fs::remove_file(dir);
    }

    #[test]
    fn missing_file_is_empty() {
        let opt = load_options(Path::new("Z:\\definitely\\missing\\drover.ini"));
        assert_eq!(opt.proxy, "");
    }

    #[test]
    fn proxy_error_policy_defaults_to_block() {
        let dir = std::env::temp_dir().join(format!("drover-test-pe-{}.ini", std::process::id()));
        fs::write(&dir, "[drover]\nproxy = http://127.0.0.1:1080\n").unwrap();
        assert!(load_options(&dir).proxy_error_blocks());
        fs::write(&dir, "[drover]\non_proxy_error = direct\n").unwrap();
        assert!(!load_options(&dir).proxy_error_blocks());
        fs::write(&dir, "[drover]\non_proxy_error = DIRECT\n").unwrap();
        assert!(!load_options(&dir).proxy_error_blocks());
        fs::write(&dir, "[drover]\non_proxy_error = block\n").unwrap();
        assert!(load_options(&dir).proxy_error_blocks());
        let _ = fs::remove_file(dir);
    }
}
