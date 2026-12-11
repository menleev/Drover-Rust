# Discord Drover

Makes the Windows Discord app use your HTTP/SOCKS5 proxy, and unblocks voice chat UDP on restrictive networks. No drivers, no system-wide changes, works per-process. Rust rewrite, verified live against Electron Discord 1.0.9273 and Phoenix 2.0.101321 (x64).

## Quick start (the dumb-user edition)

**Ordinary Discord (Stable):**

1. Quit Discord.
2. Copy `version.dll`, `drover.ini` and `drover-packet.bin` into `%LOCALAPPDATA%\Discord\app-<version>\` (the folder containing `Discord.exe`).
3. Open `drover.ini`, set your proxy in the `proxy =` line.
4. Launch Discord as usual. Done.

**Phoenix:**

1. Quit Discord.
2. Copy `CoreMessaging.dll`, `drover.ini` and `drover-packet.bin` into `%LOCALAPPDATA%\Discord\phoenix-<version>\`. Set your proxy in `drover.ini`. (The `CoreMessaging.dll` carrier loads in the Phoenix main process at startup; Discord updates never overwrite it because Discord does not ship that file name.)
4. Launch `Discord.exe` as usual. Done.

No launchers or injectors needed. `drover-packet.bin` is the voice-unlock packet: without it, voice may not connect on restrictive networks (if the file gets lost, the app recreates the default one at startup).

## Install

1. Quit Discord completely.
2. Find the folder with `Discord.exe` in it: `%LOCALAPPDATA%\Discord\app-<version>\` (not the root `Update.exe` stub).
3. Copy `version.dll` and `drover.ini` there (optional: `drover-packet.bin` too).
4. Launch Discord as usual.

After a Discord update creates a new `app-<version>` folder, the DLL copies itself there automatically on next launch.

### Phoenix (Rust client)

In the `phoenix-<version>` folder place `CoreMessaging.dll`, `drover.ini` and (optionally) `drover-packet.bin`, then launch `Discord.exe` as usual. The CoreMessaging carrier loads in the Phoenix main process at startup (dynamic load for DispatcherQueue, plus as a dcomp dependency), forwards every export to the genuine System32 CoreMessaging and installs the hooks — no launcher or injection needed, and Discord updates never overwrite the carrier because Discord does not ship that file name.

```ini
; drover.ini
[drover]
proxy = socks5://127.0.0.1:2080
```

`proxy` formats: `http://[login:pass@]host:port`, `socks5://host:port`, `socks4://[login@]host:port`, or empty = Direct mode (no proxy, voice trick still on). HTTP auth works; SOCKS auth works for tunnelled/bridge traffic (Chromium's own socks5 flag cannot carry credentials). Wrap a value in double quotes to keep it literal (e.g. a password containing ` ;`).

Uninstall: quit Discord, delete `version.dll`, `drover.ini`, `drover-packet.bin` from the `app-*` folder(s). For Phoenix delete `CoreMessaging.dll`, `drover.ini`, `drover-packet.bin` from the `phoenix-*` folder.

## Options in drover.ini

- `logs = true` — write `drover-<pid>.log` next to `Discord.exe` (one per Discord process), truncated on every launch. Absent/`false` (default) = logging fully off: nothing written or counted. A path value (`logs = C:\path\file.log`) logs there instead.
- `voice_packet_len = 74`, `voice_prefix_delay_ms = 50`, `voice_port_min = 19250`, `voice_port_max = 19600` — optional tuning for the voice UDP prefix (first-packet size / delay ms / trigger port range); only needed if a Discord update changes its first voice packet or voice-server ports.

## How it works

- Drover is a proxy `version.dll`: Discord loads it instead of the system one; all 17 real exports are forwarded untouched to `System32\version.dll`.
- Hooks (MinHook) then:
  - append `--proxy-server=...` to the command line — Chromium uses it natively;
  - answer `http_proxy`/`https_proxy` env queries — for SOCKS5 upstreams this returns a local token-protected HTTP→SOCKS bridge URL instead of the raw endpoint;
  - inject `Proxy-Authorization: Basic ...` into HTTP CONNECT requests for auth proxies (header overwritten in place, same packet length);
  - redirect direct TCP connections that bypass Chromium (e.g. the updater in the main process) to the proxy and tunnel them (SOCKS5 handshake or HTTP CONNECT on first send/recv);
  - plant copies of itself into new version folders of the same client after Discord updates (Electron and Phoenix never write into each other's folders);
  - pass proxy env vars to `updater_bootstrap.exe` children, so Discord update downloads also go through the proxy (env inheritance — no separate updater carrier needed).
- Voice is UDP and stays direct (Discord has no UDP proxy), but before the first voice packet of each socket Drover sends the optional packet file plus the bytes `0x00`, `0x01` — this prefix is what gets voice through on filtered networks.

## Build

Needs Rust (MSVC target) and Visual Studio 2022 Build Tools.

```powershell
.\build.ps1 test -p drover-core           # unit tests
.\build.ps1 build --release -p drover-dll # -> target\release\version.dll
.\build.ps1 build --release -p drover-coremsg    # Phoenix CoreMessaging.dll carrier
```

CI (`.github/workflows/build.yml`) runs format check + tests + builds on every push/PR and publishes `version.dll`, `CoreMessaging.dll`, `drover.ini`, `drover-packet.bin` plus a `drover-<tag>.zip` archive containing all four, as a release on `v*` tags.

## Limits

- Phoenix (Rust client): the main process skips app-directory *static* DLL imports (System32-only flag), so the carrier attaches via a dynamic load — `CoreMessaging.dll` in the main process. Gateway traffic is tunnelled at socket level (no proxy env; Phoenix's HTTP-proxy gateway path returns 400s). Electron keeps using `version.dll` loaded normally.
- SOCKS5 authentication works for tunnelled and env-bridge traffic; Chromium's own `--proxy-server=socks5://` cannot carry credentials — use an HTTP proxy with auth if Chromium-tab traffic must authenticate.
- `drover.ini` stores credentials in plain text.

## Layout

`crates/drover-core` (proxy/config/folder discovery) · `crates/drover-hooks` (shared interception core: socket tunnels, env/cmdline hooks, voice UDP trigger, same-client deployment planting, updater env inheritance) · carriers: `crates/drover-dll` (`version.dll`, Electron), `crates/drover-coremsg` (`CoreMessaging.dll`, Phoenix main) · `third_party/minhook` (vendored hooking library, built via cc) · `dist/` (release payloads: sample ini + packet)
