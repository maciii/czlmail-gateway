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

