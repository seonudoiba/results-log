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
| M4–M6 | Not started |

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

### Durability

`add-entry?wait=true` answers only after the entry is in a checkpoint, by which point it is
fsynced. With `wait=false`, a `202` means the entry is in the pending pool and survives a crash
of the sequencer process, but becomes durable against power loss only when its batch commits
(within about a second); look it up with `/v1/lookup` before relying on it.

Throughput (M1 target 1,000 entries/s) is measured by an opt-in test:
`cargo test --release -p rl-sequencer --test throughput -- --ignored --nocapture`
(about 3,500 entries/s on the development machine, writing tiles to local disk).
