# Porting conventions (temporary, deleted at cutover)

`server/` is a from-scratch Rust port of the Go gateway at the repository root. The Go code is the source of truth and stays untouched until cutover, when it is deleted in one step: every Go test worth keeping, including the end-to-end tests in `pkg/gatewaytest`, must exist in Rust by then.

## What "ported" means

- Port package by package, file by file. Rust module paths mirror Go: `service/mailindex/store.go` → `server/src/service/mailindex/store.rs`, `pkg/imapc` → `server/src/pkg/imapc`. Names are the Go names in Rust case, so the next person can read both side by side.
- Behaviour is identical as seen from outside: HTTP routes, status codes, headers, cookies, JSON field names and order-insensitive content, numeric error codes and English identifiers, JMAP states and ids, log fields, environment variables, CLI.
- Data is identical: the Rust binary must open a data directory written by the Go binary and carry on. The cutover is one-way (Go is deleted afterwards), so Go reading Rust-written data is not a requirement. Same SQLite tables, column names, column types, indexes, value encodings (GORM time strings, booleans, JSON columns, sealed-secret envelopes with the same AAD), same file layout under the data dir.
- Port the package's Go tests too (same cases, same names in snake_case). A package is not done until its ported tests pass.
- Do not port Go quirks that only exist in error text of the Go standard library (e.g. `json: cannot unmarshal …`); keep the JMAP error `type` and give a plain description.
- Do not add features, limits, gates or "safety" fences Go does not have.

## Reference only

`C:/Users/wood/code/czlmail-gateway-rust-codex-ref/server` is an earlier sync, single-threaded Rust attempt. Read it for ideas; lift a piece only after checking it against Go (useful: `go_keyring.rs` sealed-secret format, `legacy_main.sql` / `legacy_index.sql` schema dumps, `mailindex/*` SQL, `protocol/{references,session,email_query,mailbox_query}.rs`). Never copy its rollout gates, journals, leases, size caps or its dense unformatted style.

## Stack

- tokio, axum 0.8 + tower / tower-http, `rust-web-utils` (resputil, iputil `TrustedProxies`, cookieutil, cronutil, nextstatic, bootutil) wherever Go uses `go-web-utils`.
- SQLite through `sqlx` (`sqlite`, runtime queries with `query` / `query_as` + `bind`; no compile-time `query!` macros, there are two schemas and many per-account files). Writers use `BEGIN IMMEDIATE`. WAL, busy timeout and foreign keys as Go sets them.
- HTTP client: `reqwest` with rustls. TLS: `tokio-rustls`. The rustls crypto provider is **ring** only; `aws-lc-rs` / `aws-lc-sys` must not appear in `Cargo.lock` (the image is cross-compiled for amd64 and arm64).
- Time: `chrono`, UTC inside. JSON: `serde` with explicit `rename` to the Go field names.
- Add dependencies with `cargo add` (current stable version, minimal features). One crate per capability.

## Code rules

- Edition 2024, `unsafe` forbidden, `cargo fmt`, `cargo clippy --all-targets -- -D warnings` clean.
- No `mod.rs`; `foo.rs` + `foo/`. Private by default, `pub(crate)` across modules, `pub` only for what other top-level modules or tests need.
- Errors: one `thiserror` enum per module; no `anyhow` outside `main`; no `unwrap` / `expect` / panicking index on request or background paths (tests may). Keep the cause when mapping errors; log an error once, where it is handled.
- Async: no blocking calls on the runtime (argon2 and other CPU work go to `spawn_blocking`); a std `Mutex` guard never crosses `.await`; every spawned task is owned by a `JoinHandle` or a `CancellationToken` and stops on shutdown; every outbound call has a timeout.
- Do not paper over borrow-checker errors with `clone`, `Arc<Mutex<_>>`, `'static` or `#[allow]`.
- Go interfaces become traits only where Go has more than one implementation or a test fake; otherwise use the concrete type.
- Comments say why, in English, like the Go code. No comments about the port itself.

## Working in parallel

- Work only inside your own git worktree and only in the files of your package. Shared files you may touch: `Cargo.toml` / `Cargo.lock` (dependencies only) and the `pub mod` line for your package in `src/pkg.rs` or `src/service.rs`.
- If you need something another package owns and it is not there yet, define the smallest local trait or stub you need and name it in your report. Do not implement the other package.
- Commit to your branch in logical commits, Conventional Commits with a Chinese subject (`feat(mailindex): 移植索引存储与变更日志`). Do not push.
- Public repository: no real mail addresses, domains, IPs or account ids anywhere; use `user@example.com`, `gw.example.com`.
- Before reporting: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` for your package, all actually run.
