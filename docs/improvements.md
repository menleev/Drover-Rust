# Discord Drover - review and improvement plan

Date: 2026-12-16. Basis: full read of `crates/*`, `build.ps1`, CI, `dist/`, carrier
exports, plus local build and export inspection. Findings are ordered by impact; every
line reference was read in the review session.

Fix pass (2026-12-16, later): all P0 items below were implemented; each heading is
marked FIXED and the finding text is kept as history. Automated checks after the fixes:
`cargo fmt --all --check` clean, 22 core tests pass, release build of both carriers,
export checks pass (`version.dll` 17/17 vs System32, `CoreMessaging.dll` 31 snapshot
names + own DllMain). Live Discord verification is still pending.

| Item | Status | What changed |
| --- | --- | --- |
| P0-1 | FIXED | `classify_dest` returns 3 states; `SocketInfo::to_proxy` gates `inject_proxy_auth`; proxy match checked before loopback |
| P0-2 | FIXED | `exports.rs` forwarders/prototype widened to 8 args |
| P0-3 | FIXED | `bridge.rs` uses `read_line_limited` with `MAX_HEADER_LINE_BYTES` before any auth/allocation |
| P0-4 | FIXED | both carriers call `pin_self_module` (`GetModuleHandleExW ... PIN`) in DllMain |
| P0-5 | FIXED | `PROXY_SOCKADDR_V4`/`_V6`, `proxy_addr_for(family)` picks by destination family, fallback logged once |
| P0-6 | FIXED | updater env rewrite skipped when `CREATE_UNICODE_ENVIRONMENT` is absent; `Option<Vec<u16>>` storage |
| P0-7 | FIXED | `on_proxy_error = block` default (fails connect with `WSAENETUNREACH`), `direct` optional; one-shot log line |
| P1-1 | FIXED | `DEFAULT_INI_TEMPLATE`/`dist/drover.ini` self-heal writes empty `proxy =`; example moved to comment |
| P1-2 | FIXED | `install()` gated by `is_supported_host` (Discord exes, media, updater, crash handler) |
| P1-3 | FIXED | Phoenix detection by layout markers (`folders::is_phoenix_dir`); `current_client_kind` also checks carrier/host folder layout |
| P1-5 | FIXED | `copy_atomic` uses per-pid/per-call temp sibling + atomic `MoveFileExW` replace |
| P1-6 | FIXED | `my_send` injects `Proxy-Authorization` (gated by `to_proxy`) for HTTP proxies with auth |
| Audit 2026-12-23 | FIXED | family-separated plant sources (`find_plant_source`); strict same-family `carrier_for_injection`; `current_client_kind` layout fallback; backup refresh before planting; overlapped `WSARecv` synthetic-200 completion (writes `OVERLAPPED.Internal/InternalHigh`); failed CONNECT->SOCKS5 returns `WSAECONNABORTED`; bridge relay thread shutdown+join |
| Audit follow-up 2026-12-23 | FIXED | config resolution for current process prefers active same-family folder; seed/plant/backup pick newest mtime file across same-family folders (staged older copy no longer masks edited active config); tests for overlapped result, CONNECT failure, family/mtime selection |
| Full audit 2026-12-23 | FIXED | CI runs workspace tests and verifies exports; `ReplaceFileW` hook resolves client dir from `lp_existing`; `active_family_dirs` prefers exe folder over carrier folder; APC completion-routine test added |

WinHTTP/IE proxy hooks (`WinHttpGetIEProxyConfigForCurrentUser`, `RegQueryValueExW`
for `Internet Settings`) and `MoveFileExW`/`ReplaceFileW` update hooks were added in the
0.2 update pass; per-client temp backups live in `%TEMP%\DroverBackup\<app|phoenix>\`
and are refreshed from the newest-mtime same-family file.

Verification performed: `cargo fmt --all --check` (clean), `cargo test -p drover-core`
(22 passed), release build of both carriers (`version.dll` 458240 bytes,
`CoreMessaging.dll` 461312 bytes), `dumpbin /exports` comparison against System32.
Live Discord behaviour was not re-tested here; claims about live behaviour come from
the README and `_local_archive/docs/`.

## Verdict

The design is sound: two thin carrier DLLs over one hook core, no driver, no system
changes, update survival by planting. The code is defensive (no `unwrap` on detour
paths, panic fences, ABA guard, token-gated loopback bridge, atomic file planting).

The main real risks were not "architecture": one credential leak on non-proxied
sockets, one ABI bug in the `version.dll` forwarders, one unbounded read in the bridge,
one family-selection bug that could break all tunnelling, and a carrier that could be
unloaded while its detours live on. Those P0 items are now fixed; P1/P2 remain open.

## P0 - fix first (security / correctness) - ALL FIXED 2026-12-16

### P0-1 Proxy credentials could leak to non-proxied destinations (FIXED)

`crates/drover-hooks/src/hooks/detours.rs:130` calls `inject_proxy_auth` on the first
`WSASend` of **every** TCP socket; the function (`:56-113`) only checks that the proxy is
HTTP with credentials, never that this socket is heading to the proxy. Two leak cases:

- Destinations that are deliberately not redirected: loopback (`tunnels.rs:63`) and
  everything when the proxy hostname failed to resolve (`tunnels.rs:164-166`). The first
  HTTP request on such a socket gets its `User-Agent` header overwritten with
  `Proxy-Authorization: Basic <login:password>` plus an `X:` filler line.
- Tunnelled plain HTTP: with an HTTP proxy, `perform_tunnel` CONNECTs to every
  destination, so the first payload is the origin request, which then carries the proxy
  credentials to the origin server (headers are often logged there).

Only one case needs the header: the socket whose peer *is* the proxy (Chromium's own
CONNECT, which is not redirected because `should_redirect_dest` matches the proxy).

Fix: make `should_redirect_dest` return three states (`Redirect`, `Direct`,
`ProxyItself`), store `to_proxy` in `SocketInfo`, and inject only when `to_proxy`.
Refactor `inject_proxy_auth(&mut buffers, &ProxyValue, to_proxy: bool)` so it can be
unit-tested. Do the same in the `send` path (see P1-6).

### P0-2 `version.dll` forwarders pass 7 arguments; two exports take 8 (FIXED)

`crates/drover-dll/src/exports.rs:14` defines a uniform 7x`usize` prototype. Windows SDK
`winver.h` (10.0.26100) shows `VerFindFileW` and `VerInstallFileW` take 8 parameters; the
8th (`puDestDirLen`, `puTmpFileLen`) is an out pointer. Our stub never writes that stack
slot, so a caller reaches the real function with a garbage pointer and it writes through
it. Discord imports only three version APIs (`GetFileVersionInfoSizeW`,
`GetFileVersionInfoW`, `VerQueryValueW`), so this is latent, not live.

Fix: widen the prototype and every forwarder to 8 slots (9 for headroom). The uniform
signature trick still holds; only the shim changes.

### P0-3 Bridge reads headers without a size limit before auth (FIXED)

`crates/drover-core/src/bridge.rs:229` uses `BufRead::read_line`, which grows the string
until CRLF; the 8 KiB / 100-header checks at `:239` run after the allocation, and the
token check at `:252` runs after all headers are read. Any local process that finds the
ephemeral loopback port can make the Discord process allocate unbounded memory before
authentication.

Fix: bounded read (`take(limit)` or `fill_buf`/`consume` with a fixed cap), reject
oversized lines with 502/431 immediately. Keep the constant-time token compare.

### P0-4 The Phoenix carrier can be unloaded, leaving detours behind (FIXED)

`crates/drover-coremsg/src/lib.rs:90-105` installs hooks from `DllMain` of a module that
Phoenix loads dynamically (`LoadLibraryW("coremessaging.dll")`). If the owner frees it,
the MinHook detours in `ws2_32`/`kernel32` stay and jump into unmapped memory. The
Electron carrier is a static import and cannot be unloaded.

Fix: pin the module once in `DllMain`:
`GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, ...)`.
No leak, one call, removes the whole class of failures. Whether Phoenix frees the module
was not verified live, but the pin costs nothing.

### P0-5 Proxy address family is chosen without looking at the socket (FIXED)

`crates/drover-hooks/src/hooks/tunnels.rs:116-150` stores the **first** resolved proxy
address and `:542-551` uses it for every redirected socket. If the proxy host has an
AAAA record and resolves IPv6 first, every IPv4 socket connect fails (typically
`WSAEAFNOSUPPORT`), i.e. all tunnelled traffic breaks while loopback and Chromium's own
path still work. The destination family is already known (`PendingTunnel::family`).

Fix: keep one sockaddr per family and pick by `pending.family`; if no address of that
family exists, fall back to the other one and log once.

### P0-6 Updater env injection assumes a UTF-16 environment block (FIXED)

`crates/drover-hooks/src/hooks/process.rs:44-56` always parses the caller's
`environment` as UTF-16 and then forces `CREATE_UNICODE_ENVIRONMENT` (`:52`). If the
parent created the child without that flag, the block is ANSI: it is parsed as garbage,
rebuilt, and handed to `updater_bootstrap.exe` with a corrupted environment.

Fix: if `(creation_flags & CREATE_UNICODE_ENVIRONMENT) == 0`, do not rewrite the block
(leave `environment` as passed) and log once; only rebuild Unicode blocks.

### P0-7 Silent fail-open when the proxy host does not resolve (FIXED)

`tunnels.rs:158-166`: if `build_proxy_sockaddr` produced nothing, redirection is skipped
and traffic goes direct with no user-visible signal. A user on a filtered network sees
Discord "connect" while nothing is proxied, and the ini says otherwise. Resolution is
retried on later connects, so a transient DNS failure heals, but a persistent one looks
like success.

Fix: `on_proxy_error = block|direct` (default `block` when `proxy` is non-empty); at
minimum log a `[proxy] resolve failed, traffic is DIRECT` line on the first failure and
rate-limit repeats.

## P1 - robustness and product behaviour

### P1-1 Self-heal writes a live proxy into a recreated ini

`crates/drover-core/src/config.rs:42` (template) and `dist/drover.ini:4` ship
`proxy = http://127.0.0.1:1080` while the same template says "Empty value = Direct mode".
The carrier recreates a missing ini from that template (`install.rs:205-231`), so a lost
ini silently routes all TCP to a port that probably has no listener. Direct mode would
have worked.

Fix: keep the example in `dist/` as a comment, make the compile-time self-heal template
`proxy =` empty. If the user decides otherwise, at least log which proxy was applied.

### P1-2 Hooks install in any host process

`install.rs:235` has no host check; only the config write is gated to Discord-named
processes (`:210-220`). `version.dll` is a classic sideload target, so a stray copy in a
folder with another app proxies that app. The same applies to `CoreMessaging.dll`.

Fix: install only when `folders::is_discord_executable(exe_name)` is true (optionally
also require `drover.ini` next to the exe). Otherwise leave the process untouched.

### P1-3 Phoenix is detected by directory-name substring

`install.rs:272`, `install.rs:500-506`, `process.rs:224-226` treat a path containing
`\phoenix-` as Phoenix. A custom install (`D:\Apps\DiscordPhoenix\Discord.exe`) is
classified as Electron: the env hook starts advertising `http_proxy` to Phoenix, which
is the documented 400-loop failure, `--proxy-server` is appended (ignored), and no
carrier is planted after updates.

Fix: detect by layout, not name: presence of `discord_media_core.dll` /
`discord-packaging.json` / `discord_media.exe`, or absence of `resources\app.asar`.

### P1-4 Too much work runs under the loader lock

`install()` is called from `DllMain` in both carriers and performs file IO
(`read_dir`, `remove_file`, log open), `LoadLibraryW` of system DLLs, `CreateMutexW`,
config parsing and `MH_EnableHook(NULL)` (which suspends every other thread). This is
the classic source of startup stalls and deadlocks on antivirus-heavy machines.

Fix, incremental: keep only path capture and module pinning in `DllMain`; run the rest
from a short-lived init thread started there (allowed as long as it is not waited on) or
lazily on the first hooked call. Do not remove stale logs under the loader lock.

### P1-5 Shared temp name in atomic planting

`process.rs:173-185` copies to `"<dst>.tmp"`. Two Discord processes planting at the same
time write the same temp file and race the rename; the loser can rename a torn copy or
leave the temp behind. Use a per-process temp name (`<dst>.<pid>.tmp`) and clean up.

### P1-6 Auth injection exists only on `WSASend`

`detours.rs:425-448`: `send` handles UDP and the legacy CONNECT->SOCKS conversion but
never injects `Proxy-Authorization`; `WSASend` does. A client that sends CONNECT with
`send` gets 407 from an auth proxy. Add the same (gated, see P0-1) injection to the TCP
branch of `my_send`.

### P1-7 Stale design comments describe removed designs

- `crates/drover-hooks/src/lib.rs:3` and `crates/drover-hooks/Cargo.toml:5`: speak of a
  `bcrypt.dll` carrier that no longer exists.
- `crates/drover-core/src/lib.rs:3-4`: "installer GUI" and "raw Win32 FFI for registry
  and Toolhelp snapshots" do not exist in this crate.
- `process.rs:186-193`: a comment about rotating the genuine core into a `*_real.dll`
  slot is merged into `plant_coremsg_carrier`, which does something else now.
- `tools/drover-launch/src/main.rs:13-14`: still says the media engine is covered by the
  retired bcrypt carrier.

Fix: rewrite to the current CoreMessaging/Phoenix design; history is in `_local_archive`.

### P1-8 Logs are hard to correlate across processes

`core.rs:69-79` writes bare lines with no timestamp or process identity; several lines
(`[tunnel]`, `[udp]`) carry ids only sometimes. When a user reports a failure, three
`drover-<pid>.log` files must be matched by hand.

Fix: prefix `HH:MM:SS.mmm pid=<pid>` and one role marker derived from the exe path and
argv (`electron-main`, `electron-child`, `phoenix-main`).

## P2 - project hygiene

### P2-1 CI

`.github/workflows/build.yml:15-18` uses `dtolnay/rust-toolchain@stable`, which ignores
the pinned `rust-toolchain.toml` (1.97.1): local and CI builds use different compilers.
Also missing: `--locked`, clippy, `cargo test --workspace`, an export-drift check and
`permissions: contents: read` on the build job.

Suggested: `dtolnay/rust-toolchain@master` with `toolchain: 1.97.1` (or an action that
reads the toolchain file), `cargo test --workspace --locked`, and
`cargo clippy --workspace --all-targets -- -A clippy::not_unsafe_ptr_arg_deref`
(the four `not_unsafe_ptr_arg_deref` errors are inherent to safe raw-Win32 wrappers).

### P2-2 `build.ps1` is machine-specific and fails quietly

`build.ps1:4-9` hardcodes the VS2022 BuildTools path and merges vcvars output without
checking whether `vcvars64.bat` actually ran. Use `vswhere.exe` to locate `vcvars64.bat`
and `throw` when it is missing, so the failure is not a late linker error.

### P2-3 The launcher is untracked, unbuilt and can patch binaries

`tools/drover-launch` (916 lines) is gitignored, excluded from the workspace and CI, and
is no longer needed by the shipped design (README: "no launchers or injectors"). It also
contains `--patch-phoenix`, which clears `DependentLoadFlags` in a signed Phoenix binary,
and `main.rs:427` calls `GetExitCodeThread` on a process handle (should be
`GetExitCodeProcess`), so the reported exit code is always the fallback.

Fix: move it to `_local_archive/` (already ignored) and delete `tools/`, or commit it,
add it to CI, and keep only the read-only `--check-flags` / `--restore-phoenix` modes.

### P2-4 Release hygiene

Neither carrier has a `VERSIONINFO` resource, releases publish no SHA256, and no PDB is
kept. Add a version resource (generated `.res` via `rc.exe` in `build.rs`, or a version
string in the init log), publish `SHA256SUMS` with the zip, and keep PDBs for private
crash triage.

### P2-5 Test coverage

Only `drover-core` has tests (21): proxy parsing, ini parsing, one folder test. The hook
core has none. Cheap additions: move `parse_sockaddr` / `format_sockaddr` into
`drover-core` and test them (IPv4, IPv6, truncated buffers); test the status-line parser
extracted from `read_http_head_ok`; test `updater_proxy_env_block` (null block, ANSI
flag, duplicate keys); test `inject_proxy_auth` after it takes an explicit
`&ProxyValue` and a `via_proxy` flag; add a test that loads System32 `version.dll` and
asserts the 17 names/ordinals to catch export drift.

### P2-6 `include!` module layout

`crates/drover-hooks/src/hooks/mod.rs` concatenates 8 files into one namespace. It works,
but hides items from rustdoc/IDE navigation, forces global statics, and rustfmt coverage
of included files is not obvious. Convert to real modules (`mod registry; mod tunnels;`
...) with `pub(crate)` items while touching the files for the P0/P1 fixes.

## Patch file instead of a DLL - decision table

| Approach | Covers | Survives Discord update | Risk | Verdict |
| --- | --- | --- | --- | --- |
| `version.dll` sideload (current) | Electron processes, updater via env | yes, self-planting | unsigned DLL in app dir | keep |
| `CoreMessaging.dll` carrier (current) | Phoenix main | yes, name not in package manifest | dynamic load, pin it | keep |
| Patch `Discord.exe` (code/imports) | one build only | no, every update is a new folder | breaks signature, high effort per version | reject |
| Patch `DependentLoadFlags` (launcher `--patch-phoenix`) | enables `version.dll` sideload in Phoenix | no, re-apply per update | edits a signed binary | reject as a product path; dev diagnostic only |
| Patch `app.asar` / preload (`session.setProxy`) | Electron network only | no | asar integrity checks, no updater/voice coverage | reject |
| Kernel packet driver | everything | yes | kernel driver, admin, AV flags | reject (project goal: no driver) |
| System proxy / `netsh` | nothing for Chromium | n/a | affects other apps | reject |
| Shortcut `--proxy-server` | Chromium only | no | no updater coverage, lost on protocol launches | reject as incomplete |

Conclusion: a "patch file" cannot implement the interception this project needs; it can
only flip loader flags, which the CoreMessaging carrier already makes unnecessary. Keep
the DLL carriers. If a patch path is ever required, the only defensible one is the
`DependentLoadFlags` flip applied per update by a small, signed tool, and it should be
documented as a fallback, not the primary mechanism.

## Suggested order of work

1. Batch A (done 2026-12-16): P0-1, P0-2, P0-3, P0-4, P0-6.
2. Batch B (done 2026-12-16): P0-5, P0-7; P1-1, P1-2, P1-3, P1-5, P1-6 and the
   2026-12-23 audit fixes (family planting, injection, overlapped recv, bridge join,
   hook/backup tests) are done.
3. Batch C (next): P1-4 (move install off the loader lock), P1-8 (log timestamps/roles),
   refresh remaining stale comments (P1-7).
4. Batch D: P2-6, then P2-1/P2-2.
5. Batch E: P2-3, P2-4 before the next public release.

## Fix details (2026-12-16)

- P0-1: `crates/drover-hooks/src/hooks/tunnels.rs` now classifies destinations as
  `Redirect` / `Direct` / `ProxyItself` (`classify_dest`, proxy match checked before
  loopback) and stores `to_proxy` in `SocketInfo` (`registry.rs:set_socket_to_proxy`).
  `detours.rs` injects `Proxy-Authorization` only when `to_proxy` is set.
- P0-2: `crates/drover-dll/src/exports.rs` uses an 8x`usize` uniform prototype.
- P0-3: `crates/drover-core/src/bridge.rs` reads request line and headers through
  `read_line_limited` (cap `MAX_HEADER_LINE_BYTES`) before the token check.
- P0-4: `crates/drover-hooks/src/winapi.rs:pin_self_module` called from both carriers'
  `DllMain`.
- P0-5: `PROXY_SOCKADDR_V4`/`PROXY_SOCKADDR_V6` + `proxy_addr_for(family)`; the pending
  destination family picks the sockaddr, cross-family fallback is logged once.
- P0-6: `process.rs` rewrites the updater environment only for Unicode blocks; ANSI
  blocks are passed through unchanged (logged when logging is on).
- P0-7: new `drover.ini` key `on_proxy_error = block|direct` (default `block`), parsed
  in `drover-core/src/config.rs`; unresolvable proxy returns `Redirect::Block` and the
  connect hooks fail with `WSAENETUNREACH`; one-shot log line `[proxy] cannot resolve`. 

## Not verified in this pass

- Live Electron/Phoenix behaviour (no Discord launch was performed).
- Whether Phoenix frees `CoreMessaging.dll` (P0-4 is a preventive fix).
- Which process sends Phoenix voice UDP (`discord_media.exe` is the likely one; if the
  media engine never loads a carrier, the UDP prefix does not fire there).
- Chromium's exact SOCKS5 remote-DNS behaviour per client version.
