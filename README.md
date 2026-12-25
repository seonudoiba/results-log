# Results Log

A public, append-only, tamper-evident log of issued documents (results, transcripts, certificates,
licences, permits), checkable offline from a QR code.

* [PRD.md](PRD.md): what we are building and why.
* [TECHNICAL_DOCUMENTATION.md](TECHNICAL_DOCUMENTATION.md): the design and formats.

## Status

| Milestone | State |
|---|---|
| M0 `rl-merkle`, `rl-note`, `rl-tiles` | Done |
| M1 Sequencer, storage backends, crash safety | Done |
| M2 Issuer registry log, key rotation and revocation, schemas | Done (no admin CLI yet; entries are built with the library) |
| M3 Witness binary and protocol; trust policy | Done |
| M4 QR format, `rl-verify`, web PWA, CLI, mobile binding | Done; the acceptance test (a printed document verified offline on a mid-range Android phone) needs a phone |
| M5–M6 | Not started |

## Crates

| Crate | What it does |
|---|---|
| `rl-merkle` | RFC 6962/9162 hashing, tree roots, inclusion and consistency proofs (`no_std`) |
| `rl-note` | C2SP signed notes, checkpoints, witness cosignatures, checkpoint policy; TOML trust policy files (`policy` feature) (`no_std` without `std`) |
| `rl-tiles` | C2SP `tlog-tiles` paths and encoding, tiles to write per growth step, proofs from tiles (`no_std`) |
| `rl-entry` | Strict deterministic CBOR, claims (NFC), commitments, `doc_ref`, signed entries (`no_std`) |
| `rl-registry` | Registry entries (issuers, keys, schemas, suspensions), the rules for applying them, key status at a time (`no_std`) |
| `rl-storage` | Filesystem (atomic writes), in-memory (fault injection) and S3/R2 (`object_store` feature) backends |
| `rl-sequencer` | Pending pool (SQLite), batching, tile writing, signed checkpoints, startup consistency checks, HTTP API; document and registry validators; registry follower; witness client |
| `rl-witness` | C2SP `tlog-witness` server: cosigns only checkpoints that extend what it already cosigned; keeps evidence of refused forks |
| `rl-qr` | QR payload (compact CBOR, Base45, `RL1:`), rebuilt checkpoint notes, QR drawing (`render` feature) (`no_std`) |
| `rl-verify` | The offline verifier: trust policy, registry snapshots, verdicts and reports; `demo` feature builds a complete example (`no_std` without `std`) |
| `rl-cli` | `rl`: verify (text, file or image), draw QR codes, download registry snapshots, write the demo |
| `rl-wasm` | The verifier and a QR decoder for the browser (`web/verifier`) |
| `rl-ffi` | The verifier for Android and iOS through uniffi |

## Build and test

```sh
cargo test --workspace --release
```

## Run a local log

```sh
mkdir -p data
cargo run -p rl-sequencer -- keygen results.example.org/log/1 data/log.key   # prints the public key
cargo run -p rl-sequencer -- hash-token my-secret-token                       # put this in [[api.tokens]]
cp config/rl-sequencer.example.toml rl-sequencer.toml                         # edit; role = "open" for a quick try
cargo run -p rl-sequencer -- serve rl-sequencer.toml

curl -H "Authorization: Bearer my-secret-token" --data-binary @entry.cbor \
     "http://127.0.0.1:8443/v1/add-entry?wait=true"
curl http://127.0.0.1:8443/checkpoint
```

For S3 or Cloudflare R2 storage, build with `--features s3` and set `storage.url = "s3://bucket/prefix"`
with `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION` and (for R2) `AWS_ENDPOINT`.

A document log (`role = "document"`) follows a registry log and accepts an entry only if:
the bearer token belongs to the entry's issuer; the issuer is registered and not suspended; the
key is registered and active; the signature verifies; the document type is registered; `issued_at`
is within `max_skew_secs` (unless the type is historic); and any `supersedes` points to an earlier
entry of the same issuer that is not already superseded or withdrawn. The registry and supersession
checks run again at integration, so a key revoked while an entry is pending, or two corrections of
the same document in one batch, are caught.

### Witnesses

```sh
cargo run -p rl-witness -- keygen witness.example.net/w1 witness.key   # prints the verifier key
cp config/rl-witness.example.toml rl-witness.toml                      # add the logs to witness
cargo run -p rl-witness -- serve rl-witness.toml
```

The sequencer sends each new checkpoint to its `[witnesses]` with a consistency proof from the
size each one last cosigned, and publishes only once `required` of them have cosigned. If too few
answer, the batch stays committed but unpublished, and submitters keep waiting, until enough are
back. A witness refuses any checkpoint that does not extend the last one it cosigned, so a log that
forks cannot get cosignatures for the fork. Verifiers check checkpoints against a trust policy
(`config/trust-policy.example.toml`).

## Verify documents

Try everything without running a log:

```sh
cargo run -p rl-cli -- demo demo/          # trust policy, registry snapshot, schemas, 5 documents
cargo run -p rl-cli -- verify --data demo demo/genuine.png     # VALID OFFLINE
cargo run -p rl-cli -- verify --data demo demo/altered.txt     # NOT VALID
```

`rl verify` reads the code's text, a text file or a PNG/JPEG of the code; exit status 0 valid,
1 not valid, 2 issuer key compromised, 3 needs an online check. A real verifier needs the trust
policy (`config/trust-policy.example.toml`, with its `[registry]` section) and a registry
snapshot: `rl registry-snapshot https://registry.example.org/log --trust trust.toml registry.snapshot`.

### Web verifier

```sh
rustup target add wasm32-unknown-unknown   # once; also the wasm-bindgen CLI at the Cargo.lock version
sh web/verifier/build.sh                   # builds pkg/; installs the demo data/ if there is none
cd web/verifier && python -m http.server 8000
```

An installable, offline page (service worker) that scans with the camera. It uses the browser's
`BarcodeDetector` where there is one (Chrome on Android) and otherwise the Rust decoder in a Web
Worker (slower: seconds per code). The camera and offline mode need https or `localhost`, so to
test on a phone, serve `web/verifier` from an https host (GitHub Pages works), then open
`demo/index.html` on another screen or print it and scan.

### Mobile

`rl-ffi` exposes `Verifier(trustToml, registrySnapshot, schemasJson).verify(text, now)`,
returning the same JSON report as the web page. Generate Kotlin bindings with
`cargo run -p rl-ffi --features bindgen --bin uniffi-bindgen -- generate --library <librl_ffi.so> --language kotlin --out-dir out`
after building the library for Android targets (for example with `cargo ndk`).

### Durability

`add-entry?wait=true` answers only after the entry is in a checkpoint, by which point it is
fsynced. With `wait=false`, a `202` means the entry is in the pending pool and survives a crash
of the sequencer process, but becomes durable against power loss only when its batch commits
(within about a second); look it up with `/v1/lookup` before relying on it.

Throughput (M1 target 1,000 entries/s) is measured by an opt-in test:
`cargo test --release -p rl-sequencer --test throughput -- --ignored --nocapture`
(about 3,500 entries/s on the development machine, writing tiles to local disk).
