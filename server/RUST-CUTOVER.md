# Rust Gateway candidate: owner, layout, admin and launcher

This is deliberately **not** a cutover. Go continues to be the default command
and its existing Web, Dockerfiles and CI are unchanged.

* The optional Rust executable is `gateway-rust-candidate` (feature `candidate-cli`).
  A launch requires an explicit loopback rollout (`closed-copy` or
  `new-loopback`) and an explicitly named separate `GATEWAY_RUST_DATA_COPY`.
  `rotate-key` requires the distinct `rotate-closed-copy` gate. Neither state
  authorizes network providers or switching the original Go service.
* Running Rust and Go against the same catalogue is not supported. The file
  lease only coordinates Rust processes; Go has to have stopped and released
  the owned copy before opening it. The startup gates use the original table
  layout and no schema update on existing files. A new candidate can use the
  checked-in primary/index schema, subject to a Go-open comparison.
* Legacy HKDF-SHA256, AES-256-GCM and the row/purpose binding of sealed columns
  are implemented via ring. The old key check is required before opening an
  existing copy. Rotation rewraps all known Go envelope columns and the
  version in one transaction. Current server/Cargo.lock was deliberately not
  regenerated: new optional packages ring, zeroize and ctrlc are pinned in
  Cargo.toml and must be resolved by Claude before locked builds. No toolchain,
  source builds, tests, or application runs were performed.
* Implemented admin candidate routes use the old account/session tables and
  sets Secure/SameSite/HttpOnly where expected. Setup token is handed only to
  the explicit local candidate's terminal. Not all admin user/device/OAuth
  mutations and audit log paths are ported. Original JMAP Basic credentials
  remain separate. Provider credential use, activated sync, advanced queue
  recovery, and supported deployment topology still require parity work.
* Claude: use only detached synthetic data to check GORM fresh-layout reopen,
  version/hash/envelope AAD and wrong-key rejection, atomic rotation rollback,
  HTTP framing/shutdown, signed-in cookie/CSRF/expiry and old UI contracts.
  Do not enable the Go default, bind public network or use existing secrets
  until independently verified and separately approved. Close all ports and
  both DB types before returning ownership to Go.


## Source-only continuation: ordinary IMAP, named OAuth accounts, and handoff gates

The old Go program remains the default. The Rust candidate still requires a closed-copy permit, a loopback bind, explicit named provider selections, and an old Go build stopped before custody. Do not run the candidate against a production catalogue or grant it a live credential for this review. The immutable exported Web files and the legacy database schemas are unchanged.

Current candidate source provides ordinary IMAP first/steady sync, old JMAP write/read scopes, durable per-account provider attempts, same-message UIDVALIDITY resets, added external physical folders with a confirmed directory superset, normal physical Mailbox/set, and bounded MIME/body readback. Remote deletion/rename that cannot be matched, mixed reset with addition/deletion, non-unique identity, duplicate/virtual memberships, and configured legacy proxies still block the corresponding native provider scope rather than discard old data. Workflows are not started by these changes.

Existing Microsoft/Google grants use the existing AAD and encrypted storage. Microsoft uses its original Exchange/Outlook IMAP and SMTP XOAUTH2. Existing Go-indexed Gmail messages can be read and separately enabled API sends use the original JSON/media routes; Gmail first/full label sync and draft/Sent identity takeover are not implemented. Normal configured gateway-owned Sent follows acknowledged moves/keywords; automatic/server-copied Sent adoption remains open. The Rust admin source can now list/configure/remove the app settings and create/revoke scoped device credentials; it does not perform a new OAuth consent, renewal of authorization by user redirect, admin-tenant consent, or a provider-backed test send.

Arrange isolated review and rollback in order:

1. Resolve and independently review Cargo.lock for candidate-cli/provider-source before running anything; earlier additive dependencies were intentionally not resolved here. Do not merge an intermediate phase lacking the later source repair.
2. Compare account login and per-credential SSE revocation using isolated Go-shaped data; preserve identity IDs and ensure one creation response is the only plaintext app-password disclosure.
3. Use local synthetic IMAP/SMTP fixtures and mock grants with isolated keys. Try folder hierarchy and LSUB edge cases, literal/section caps, duplicate identities, rollover, stale leases, and ambiguous delivery. Use Go to re-open each Rust-written copy and compare state/type sequences, drafts, paths, and deposited records.
4. Reconcile every durable intent before attempting rollback or activating a different writer. Keep the old Go and Rust processes mutually exclusive. An old Go process does not understand the Rust-only intent journal and cannot be used to blindly retry.
5. Treat native provider source, even with these routes, as incomplete. Require independent review, exact compatibility results, OEM-specific/runtime support and cutover approval before changing the existing start path.

No compilation, Cargo resolution, tests, network/sockets, client sign-in, actual data, provider credentials, or GitHub Actions validation occurred during these source-only stages.
