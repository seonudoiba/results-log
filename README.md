# Results Log

A public, append-only, tamper-evident log of issued documents (results, transcripts, certificates,
licences, permits), checkable offline from a QR code.

* [PRD.md](PRD.md): what we are building and why.
* [TECHNICAL_DOCUMENTATION.md](TECHNICAL_DOCUMENTATION.md): the design and formats.

## Status

| Milestone | State |
|---|---|
| M0 `rl-merkle`, `rl-note`, `rl-tiles` | Done |
| M1 Sequencer, storage backends, crash safety | Done (witness cosigning is M3) |
| M2–M6 | Not started |

## Crates

| Crate | What it does |
|---|---|
| `rl-merkle` | RFC 6962/9162 hashing, tree roots, inclusion and consistency proofs (`no_std`) |
| `rl-note` | C2SP signed notes, checkpoints, witness cosignatures, checkpoint trust policy (`no_std` without `std` feature) |
| `rl-tiles` | C2SP `tlog-tiles` paths and encoding, tiles to write per growth step, proofs from tiles (`no_std`) |
| `rl-storage` | Filesystem (atomic writes), in-memory (fault injection) and S3/R2 (`object_store` feature) backends |
| `rl-sequencer` | Pending pool (SQLite), batching, tile writing, signed checkpoints, startup consistency checks, HTTP API |

## Build and test

```sh
cargo test --workspace --release
```

## Run a local log

```sh
mkdir -p data
cargo run -p rl-sequencer -- keygen results.example.org/log/1 data/log.key   # prints the public key
cargo run -p rl-sequencer -- hash-token my-secret-token                       # put this in token_sha256
cp config/rl-sequencer.example.toml rl-sequencer.toml                         # edit token_sha256
cargo run -p rl-sequencer -- serve rl-sequencer.toml

curl -H "Authorization: Bearer my-secret-token" --data-binary @entry.cbor \
     "http://127.0.0.1:8443/v1/add-entry?wait=true"
curl http://127.0.0.1:8443/checkpoint
```

For S3 or Cloudflare R2 storage, build with `--features s3` and set `storage.url = "s3://bucket/prefix"`
with `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION` and (for R2) `AWS_ENDPOINT`.

Until M2, the sequencer accepts any entry up to `max_entry_size` from an authenticated client;
entry and issuer validation arrive with the issuer registry.
