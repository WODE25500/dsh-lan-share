# Opt-in Rust core architecture

The TypeScript DSH plugin remains the control surface. It validates DSH settings and tool
arguments, resolves the workspace and share options, and starts or stops one child process.
HTTP traffic does not pass through Node in Rust mode.

The default backend remains `typescript`. Rust is selected only with `backend: rust` in the
`lan-share` settings or on one `lan_share_start` call. Existing installations therefore keep
their current runtime until the migration gates below are satisfied.

## Process boundary

```text
DSH tool call
   |
   v
TypeScript validation + adapter
   | stdin JSON line (start configuration)
   | stdout JSON events (started/status/shutdown/error)
   v
dsh-lan-share-core
   |
   +-- tiny_http listener
   +-- capability-relative filesystem core
```

The native process has no control port and does not depend on Node. Startup configuration,
including tokens and passwords, is written as one JSON line to stdin so secrets do not appear
in the command line or environment. The first line must be:

```json
{"command":"start","host":"127.0.0.1","port":0,"root":"/absolute/workspace", "...":"..."}
```

`ShareConfig` rejects unknown fields and validates types, ranges, the absolute root, paths,
roles, and expiry strings. A credential must carry an explicit `expiresIn`. The DSH adapter
maps an omitted legacy value to `long`, making permanent access explicit at the native trust
boundary.

The process returns one JSON event on stdout before entering its accept loop:

```json
{"event":"started","port":3980,"host":"0.0.0.0","root":"...","readOnly":false,"open":false,"token":"..."}
```

A bind/configuration failure returns an `error` event with `stage`, `code`, and a safe message,
then exits with status 2. Startup has a 10-second timeout in the TypeScript adapter.

After startup, the adapter writes newline-delimited control commands:

```json
{"command":"status","id":"uuid"}
{"command":"shutdown","id":"uuid"}
```

Status returns `event`, `id`, `fileCount`, and `dirCount`. Shutdown stops accepting connections,
allows active handlers up to two seconds to finish, emits a matching `shutdown` event, and
exits. Closing stdin also triggers shutdown. If a process does not exit within the adapter's
bounded timeout, the adapter sends a kill signal. Control commands have an 8 KiB line limit and
a bounded ID format; the startup line has a 1 MiB limit.

## Binary build and discovery

The release build is standalone and uses no Node runtime:

```sh
npm run build:rust
# cargo build --manifest-path rust-core/Cargo.toml --release
```

The default output is
`rust-core/target/release/dsh-lan-share-core` (`dsh-lan-share-core.exe` on Windows).
The adapter checks these locations in order:

1. `DSH_LAN_SHARE_RUST_BIN`, which must point to an existing file.
2. `rust-core/target/release/dsh-lan-share-core[.exe]` relative to the package.
3. `rust-core/target/debug/dsh-lan-share-core[.exe]` relative to the package.

The npm package includes the Rust source and lockfile, but not `target/`. An npm installation
that opts into Rust must therefore build locally with a Rust toolchain or receive a binary via
`DSH_LAN_SHARE_RUST_BIN`. Shipping signed, prebuilt per-platform binaries remains a migration
gate; it is intentionally not hidden inside the default TypeScript path.

## Native security model

- **Authentication:** The startup token is a permanent write credential. Additional credentials
  have `read` or `write` roles and explicit expiry. Passwords are stored as SHA-256 digests and
  compared with constant-time equality while scanning every credential. Expired, malformed,
  omitted, zero, fractional, or overflowing expiry values fail closed.
- **Path containment:** Every HTTP path is decoded into a platform-neutral relative path.
  Backslashes, drive prefixes, root paths, NUL bytes, and parent components are rejected.
  `cap-std` directory handles anchor all operations to the canonical share root. Existing
  symlinks and Windows junctions are rejected component by component, so even a link whose
  target is another workspace path is not followed.
- **Hidden policy:** Hidden directories (`node_modules`, `.git`, `.dsh`, caches, and virtual
  environments) are always omitted. API operations hide `.env`, credential files, private-key
  extensions, and `.dsh-mem.db` plus `-wal`, `-shm`, and `-journal` sidecars by default. Names
  are matched case-insensitively, and active `.dsh-upload-*.tmp` files are always unreachable.
- **Uploads:** Declared `Content-Length` is checked before temporary-file creation. The live
  body is independently limited while streaming. Data is written with create-new semantics to
  a random same-directory temp file, flushed and synced, then atomically renamed over the
  destination. A short body, disconnect, oversize error, filesystem error, or failed rename
  removes the temp file and preserves an existing destination.
- **Read-only and role checks:** Role and read-only checks run before every upload, delete, or
  move. Listing and download require any valid role. Failed writes return HTTP 400 for parity
  with the existing plugin.
- **HTTP errors:** `401` authentication, `400` validation/policy/role failures, `404` unknown
  routes, `413` upload limits, and `429` per-IP rate limits. Internal filesystem details are not
  returned to clients; a connection-capacity guard returns `503` after 64 simultaneously active
  requests.
- **Dependencies:** `tiny_http` supplies the low-level HTTP parser/streamer without a framework
  or async runtime; `cap-std` supplies capability-relative filesystem operations; `serde`/
  `serde_json` implement the narrow JSON protocol; `sha2`, `subtle`, and `getrandom` cover
  credential hashing/comparison and random tokens; `percent-encoding` handles query values.
  There is no Node runtime, database, or web framework dependency.

## TypeScript adapter boundary

`src/rust-share-process.ts` exposes one process-management interface:

```ts
interface RustShareProcess {
  start(options, onUnexpectedExit?): Promise<RunningRustShare>
}
```

The running handle exposes only startup metadata plus `status()` and `stop()`. The plugin still
performs DSH settings/tool validation, workspace subdirectory containment, backend selection,
LAN URL reporting, and error propagation to DSH. The existing `src/lan-share-core.ts` server is
kept unchanged as the default fallback. This is intentional: existing installations do not gain
a new upload limit or change their in-place upload behavior merely by upgrading the package.

## Migration and rollback

Opt in per installation:

```yaml
lan-share:
  backend: rust
  host: 0.0.0.0
  port: 3980
  maxUploadBytes: 104857600
```

or opt in for one tool call with `lan_share_start` and `backend: "rust"`. Build the release
binary first or set `DSH_LAN_SHARE_RUST_BIN`.

Rollback does not migrate data or persistent state:

1. Call `lan_share_stop`; this sends the graceful shutdown line and waits for exit.
2. Set `lan-share.backend` to `typescript` (or remove it and any per-call override).
3. Restart with `lan_share_start`. The next process uses the unchanged TypeScript fallback.

Removing `DSH_LAN_SHARE_RUST_BIN` is sufficient to stop accidental binary discovery while Rust
mode remains disabled.

## Gates before making Rust the default

1. Publish signed native binaries for supported OS/architecture pairs, define checksum/update
   policy, and test installation without a local Rust toolchain.
2. Run a Windows/macOS/Linux CI matrix over the Rust socket suite and JS process suite, including
   NTFS junction and Unix symlink cases.
3. Add binary/protocol version negotiation and reject incompatible adapter/core pairs.
4. Compare browser-visible HTML and network traces against the TypeScript fallback, including
   rate-limit boundaries, large concurrent downloads/uploads, graceful shutdown under load, and
   slow-client/header/idle timeouts. The current low-level server does not yet expose the same
   slow-client timeout controls as Node's HTTP server.
5. Resolve the intentional fallback differences before changing defaults: the TypeScript path has
   no per-upload byte limit, writes into the destination in place, and retains main's pre-Rust
   sensitive-name allowlist. Operators choosing Rust get the stricter contract documented above.
6. Decide whether the 64-request capacity guard and lifecycle control events belong in the
   shared contract; document and test them as user-visible behavior before switching defaults.
7. Keep the TypeScript fallback through at least one release after the native distribution and
   parity gates pass so rollback remains a configuration change.
