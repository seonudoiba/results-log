# Results Log

A public, append-only, tamper-evident log of issued documents (results, transcripts, certificates,
licences, permits), checkable offline from a QR code.

* [TECHNICAL_DOCUMENTATION.md](TECHNICAL_DOCUMENTATION.md): the design and formats.

## Status

| Milestone | State |
|---|---|
| M0 `rl-merkle`, `rl-note`, `rl-tiles` | Done |
| M1 Sequencer, storage backends, crash safety | Done |
| M2 Issuer registry log, key rotation and revocation, schemas | Done (no admin CLI yet; entries are built with the library) |
| M3 Witness binary and protocol; trust policy | Done |
| M4 QR format, `rl-verify`, web PWA, CLI, mobile binding | Done; the acceptance test (a printed document verified offline on a mid-range Android phone) needs a phone |
| M5 Issuer SDK, sidecar, PDF embedding, issuer monitor | Done; the acceptance (a pilot issuer issuing from its own system) is covered end to end by `crates/rl-issuer/tests/pilot.rs`, and next needs a real institution |
| M6 Supersession index, public monitor, online verification | Done; the acceptance (a correction shown as superseding on the verifier) is covered end to end by `crates/rl-monitor/tests/m6.rs`, and works in the web verifier with the demo |

## Crates

| Crate | What it does |
|---|---|
| `rl-merkle` | RFC 6962/9162 hashing, tree roots, inclusion and consistency proofs (`no_std`) |
| `rl-note` | C2SP signed notes, checkpoints, witness cosignatures, checkpoint policy; TOML trust policy files (`policy` feature) (`no_std` without `std`) |
| `rl-tiles` | C2SP `tlog-tiles` paths and encoding, tiles to write per growth step, proofs from tiles (`no_std`) |
| `rl-entry` | Strict deterministic CBOR, claims (NFC), commitments, `doc_ref`, signed entries (`no_std`) |
| `rl-registry` | Registry entries (issuers, keys, schemas, suspensions), the rules for applying them, key status at a time (`no_std`) |
| `rl-storage` | Filesystem (atomic writes), in-memory (fault injection), S3/R2 (`object_store` feature) and read-only HTTP (`http` feature) backends |
| `rl-sequencer` | Pending pool (SQLite), batching, tile writing, signed checkpoints, startup consistency checks, HTTP API; document and registry validators; registry follower; witness client |
| `rl-witness` | C2SP `tlog-witness` server: cosigns only checkpoints that extend what it already cosigned; keeps evidence of refused forks |
| `rl-qr` | QR payload (compact CBOR, Base45, `RL1:`), rebuilt checkpoint notes, QR drawing (`render` feature) (`no_std`) |
| `rl-verify` | The verifier: offline checks, online checks against the log's answer (corrections, withdrawals), trust policy, registry snapshots, verdicts and reports; `demo` feature builds a complete example (`no_std` without `std`) |
| `rl-pdf` | Stamps the QR code into a PDF and attaches the payload as an incremental update; detects any later change to the file |
| `rl-issuer` | Issuer SDK, local ledger, `rl-issuer` CLI (keygen, issue, correct, withdraw, CSV batch, lookup, recover), sidecar HTTP API and issuer monitor |
| `rl-monitor` | `rl-monitor`: the public monitor; checks both logs from their public files, rebuilds the supersession index and compares it with the operator's |
| `rl-cli` | `rl`: verify offline or online (text, file, image or PDF), draw QR codes, download registry snapshots, write the demo |
| `rl-wasm` | The verifier and a QR decoder for the browser (`web/verifier`) |
| `rl-wasm-pdf` | The PDF reader for the browser: a separate module the web verifier loads only when a PDF is opened |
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
cargo run -p rl-cli -- demo demo/          # trust policy, registry snapshot, schemas, 6 documents
cargo run -p rl-cli -- verify --data demo demo/genuine.png     # VALID OFFLINE
cargo run -p rl-cli -- verify --data demo demo/altered.txt     # NOT VALID
cargo run -p rl-cli -- verify --data demo --online demo/genuine.png   # SUPERSEDED (corrected later)
cargo run -p rl-cli -- verify --data demo --online demo/withdrawn.pdf # WITHDRAWN
```

`rl verify` reads the code's text, a text file, a PNG/JPEG of the code or a PDF with the code
embedded (it then also checks the file was not changed after issue and, if the schema has a
`pdf_sha256` field, that it is the file the issuer logged); exit status 0 valid,
1 not valid, 2 issuer key compromised, 3 needs an online check, 5 superseded by a correction,
6 withdrawn.

Offline, a check holds as of the checkpoint in the code. `--online` also asks the log
(`GET <url>/v1/supersessions/<index>`, the `url` of the log in the trust policy) for its latest
checkpoint, a consistency proof from the code's checkpoint and the entries that supersede the
document, and checks all of it, so the service can leave a correction out but not invent one
(the public monitor catches the first). Only the document's index is sent. A real verifier needs the trust
policy (`config/trust-policy.example.toml`, with its `[registry]` section) and a registry
snapshot: `rl registry-snapshot https://registry.example.org/log --trust trust.toml registry.snapshot`.

## Issue documents

An issuer runs `rl-issuer` on its own machine; the signing key never leaves it.

```sh
rl-issuer keygen                     # writes issuer.key and ref.key, prints the public key
#   send the public key to the registration authority, which registers it with your schemas
cp config/issuer.example.toml issuer.toml    # then fill in your id, the log and your schemas
rl-issuer issue --set holder_name="Ada Obi" --set programme="BSc Physics" ... --out ada.pdf
rl-issuer batch --csv graduates.csv --out out/   # one PDF per row, plus out/report.csv
rl-issuer correct --index 412 --reason typo --set ... --out fixed.pdf
rl-issuer withdraw --index 412 --reason fraud
rl-issuer lookup --doc-number TR/2027/0042
rl-issuer monitor --from-now         # first run for a new key; then run it on a schedule
rl-issuer serve                      # local HTTP API for systems in other languages
```

Every entry is written to the local ledger (`ledger.db`, SQLite) *before* it is sent, so a crash
cannot make the monitor mistake your own entry for a stolen key's; `rl-issuer recover` settles
interrupted submissions. Back up the ledger and both keys: the ledger holds the salts needed to
reprint codes and issue corrections.

`rl-issuer monitor` reads only the log's public checkpoint and tiles, authenticates every entry
against the signed root, and exits with status 2 (printing `ALARM:`) if an entry carries your
issuer id but did not come from your ledger. Run it from cron or a scheduler and alert on it.

The sidecar (`rl-issuer serve`, default `127.0.0.1:7800`) takes JSON:

```sh
curl -s localhost:7800/v1/issue -H 'authorization: Bearer <serve.token>' -d '{
  "doc_type": 3,
  "claims": {"holder_name": "Ada Obi", "programme": "BSc Physics", "class": "First Class",
             "cgpa": "4.70", "date_awarded": "2027-07-14", "doc_number": "TR/2027/0100"},
  "outputs": ["text", "png", "pdf"]
}'
```

It also has `POST /v1/correct`, `POST /v1/withdraw`, `GET /v1/documents?doc_number=`,
`GET /v1/documents/{index}` (reprint with a fresh proof) and `POST /v1/monitor`. Binary outputs
are base64.

## Monitor the logs

Anyone can run the public monitor; it needs only the logs' public files.

```sh
cp config/rl-monitor.example.toml rl-monitor.toml   # the logs' URLs and the trust policy
rl-monitor run --once        # or without --once: every 5 minutes; exit status 2 on alarms
rl-monitor alarms            # everything it has raised
rl-monitor supersessions 412 # the corrections of entry 412, from its own index
```

Each run checks that both logs only grow (no rollback or fork, by extending its own copy of the
tree's edge and comparing the root with the cosigned checkpoint), that every new entry is one the
log should have accepted (well-formed, signed with a registered key valid when logged, not dated
after it was logged, superseding only the same issuer's newest version), and that the operator's
supersession index lists every correction and withdrawal it found. Registry changes for the
issuers under `[watch]` (keys added or revoked, suspensions) are reported as notices.

### Web verifier

```sh
rustup target add wasm32-unknown-unknown   # once; also the wasm-bindgen CLI at the Cargo.lock version
sh web/verifier/build.sh                   # builds pkg/ and pkg-pdf/; installs the demo data/ if there is none
cd web/verifier && python -m http.server 8000
```

An installable, offline page (service worker) that scans with the camera or reads a photo or a
PDF. When online it then checks for later corrections and withdrawals (a setting turns this off).
With the demo data the online answers are static files, so `genuine` shows as superseded and
`withdrawn` as withdrawn. The page downloads about 1.1 MB of WebAssembly on the first visit; the
PDF reader (another 1.1 MB) is fetched only the first time someone opens a PDF, and is then kept
for offline use too. It uses the browser's
`BarcodeDetector` where there is one (Chrome on Android) and otherwise the Rust decoder in a Web
Worker (slower: seconds per code). The camera and offline mode need https or `localhost`, so to
test on a phone, serve `web/verifier` from an https host (GitHub Pages works), then open
`demo/index.html` on another screen or print it and scan.

### Mobile

`rl-ffi` exposes `Verifier(trustToml, registrySnapshot, schemasJson).verify(text, now)`,
returning the same JSON report as the web page, and `onlineUrl(text)` with
`verifyOnline(text, now, answerJson, error)` for the online check. Generate Kotlin bindings with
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
