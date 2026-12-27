# Results Log: technical documentation

> A public, append-only, tamper-evident log of issued documents: results, transcripts, certificates,
> licences, permits and any other credential, checkable offline from a QR code.
> Status: design · Version 0.1 · 2026-12-24

---

## Contents

1. [Summary](#1-summary)
2. [Who it is for](#2-who-it-is-for)
3. [Threat model](#3-threat-model)
4. [Goals and non-goals](#4-goals-and-non-goals)
5. [Concepts](#5-concepts)
6. [System architecture](#6-system-architecture)
7. [Cryptographic building blocks](#7-cryptographic-building-blocks)
8. [Entries and documents](#8-entries-and-documents)
9. [The sequencer](#9-the-sequencer)
10. [Storage layout: tiles and checkpoints](#10-storage-layout-tiles-and-checkpoints)
11. [Witnesses](#11-witnesses)
12. [Issuer registry](#12-issuer-registry)
13. [Corrections, revocation and supersession](#13-corrections-revocation-and-supersession)
14. [The QR payload](#14-the-qr-payload)
15. [Verification](#15-verification)
16. [Monitors](#16-monitors)
17. [APIs](#17-apis)
18. [Privacy](#18-privacy)
19. [Crates and code layout](#19-crates-and-code-layout)
20. [Configuration](#20-configuration)
21. [Observability](#21-observability)
22. [Testing](#22-testing)
23. [Deployment and operations](#23-deployment-and-operations)
24. [Performance and cost](#24-performance-and-cost)
25. [Milestones](#25-milestones)
26. [Risks and open questions](#26-risks-and-open-questions)

---

## 1. Summary

Forged certificates and results are common, and checking a document today means phoning or e-mailing the issuer,
which is slow and sometimes impossible. A plain digital signature on a document proves who signed it, but not
**when**, and it does not stop an issuer (or someone who has the issuer's key) from quietly issuing a backdated or
altered document later.

Results Log fixes both:

* **Issuers commit** to every document they issue by adding an entry to a public log. Entries contain no personal
  data, only a salted commitment.
* The log is a **Merkle tree** published as static files. Anyone can download it and check it has only grown, never
  been rewritten.
* **Independent witnesses** cosign each version of the tree, so the operator cannot show different histories to
  different people.
* Each printed or PDF document carries a **QR code** with everything needed to check it **offline**: the document's
  key data, the salt, the issuer's signature, an inclusion proof and a cosigned checkpoint.
* Corrections are new entries that **supersede** old ones; nothing is ever edited or deleted.

The design follows Certificate Transparency's static-log approach and the C2SP specifications
(`tlog-tiles`, `signed-note`, `tlog-checkpoint`, `tlog-cosignature`, `tlog-witness`), so existing tools and
witnesses from that ecosystem can interoperate.

## 2. Who it is for

| Issuer | Documents |
|---|---|
| Schools, universities, polytechnics | Result slips, transcripts, degree and diploma certificates, admission letters |
| Exam boards and testing bodies | Exam results, language test reports |
| Professional bodies and regulators | Practising licences (medicine, nursing, law, engineering, accounting), membership certificates |
| Training providers | Course and skills certificates |
| Employers | Employment and reference letters, payslip attestations |
| Government agencies | Permits, registrations, land and property documents, certificates of occupancy |
| Laboratories and inspectors | Test reports, product conformity certificates, vehicle inspection reports |
| Health providers | Medical fitness certificates, vaccination records |
| Businesses | High-value receipts, warranties, certificates of authenticity |

**Verifiers** are anyone the holder shows the document to: employers, universities, embassies, banks, landlords,
border officials, buyers. They need only a phone or a browser.

## 3. Threat model

| Threat | Defence |
|---|---|
| A forger prints a fake document | No valid issuer signature; no inclusion in the log. |
| A forger alters a real document (grade, name, date) | The commitment no longer matches; verification fails. |
| An issuer (or an insider with the key) issues a **backdated** document | Entries are timestamped by the log at integration; a document's "issued" date cannot precede its log time by more than the allowed skew. |
| An issuer quietly **changes** an issued record | Not possible: entries are append-only; a change must be a visible superseding entry. |
| An issuer's key is stolen | Issuer monitors see entries they did not submit; key revocation in the registry; documents logged after revocation fail. |
| The log operator **rewrites history** | Consistency proofs; witnesses refuse to cosign a tree that is not an extension of the last one they saw. |
| The log operator shows **different trees** to different people (split view) | Verifiers require cosignatures from several independent witnesses; witnesses only ever cosign one history per log. |
| The log operator **hides** an entry from monitors | Tiles are public; anyone can download all entries. An entry that is in a cosigned tree is in every copy. |
| The log goes offline | Offline verification needs nothing from the log; static files can be mirrored by anyone. |
| Grade guessing from public data | Entries contain only salted commitments; the salt is only on the document. |

**Out of scope**: proving the document belongs to the person showing it (the verifier compares the name and, if
desired, a photo or ID), and proving the issuer's underlying data was correct (garbage in, garbage logged).

## 4. Goals and non-goals

**Goals**
* Offline verification on a phone in under a second.
* Cost so low that a single small VPS plus object storage serves a country (static files behind a CDN).
* No personal data in the public log.
* Interoperability with C2SP transparency-log tooling.
* Open verification: anyone can write a verifier from the specification in this document.

**Non-goals**
* A blockchain, a token, or consensus between operators. One operator sequences; witnesses keep it honest.
* Storing documents. Issuers keep documents; the log keeps commitments.
* Identity of holders. A verifier compares the data shown with the person in front of them.

## 5. Concepts

| Term | Meaning |
|---|---|
| **Issuer** | An organization registered to add entries, with one or more Ed25519 keys. |
| **Document** | What the issuer gives the holder: a PDF or printed paper with a QR code. |
| **Claims** | The structured key data of a document (name, programme, grades, date, document number). |
| **Salt** | 16 random bytes per document; makes the commitment unguessable. |
| **Commitment** | `SHA-256(domain ‖ salt ‖ canonical_cbor(claims))`. |
| **Entry** | The bytes added to the log for one document: issuer id, key id, type, time, commitment, supersedes, signature. |
| **Leaf hash** | `SHA-256(0x00 ‖ entry)`, per RFC 6962. |
| **Tree** | The Merkle tree over all leaf hashes, in order. |
| **Checkpoint** | A signed note stating the origin (log name), tree size and root hash. |
| **Tile** | A static file containing 256 consecutive hashes at one level of the tree. |
| **Inclusion proof** | The hashes needed to show a leaf is in a tree of a given size. |
| **Consistency proof** | The hashes needed to show a larger tree contains a smaller one as a prefix. |
| **Witness** | An independent party that verifies consistency and cosigns checkpoints. |
| **Monitor** | Anyone who downloads the whole log to look for something (e.g. misuse of an issuer's key). |
| **Issuer registry** | A second log listing issuers and their keys over time. |

## 6. System architecture

```
                 ┌───────────── Operator ─────────────┐
 Issuer system   │                                    │        Public, static (CDN)
 (any school,    │  ┌──────────┐     ┌─────────────┐  │      ┌─────────────────────────────┐
 board, agency)──┼─▶│ Issuer   │────▶│ Sequencer   │──┼─────▶│ /checkpoint                 │
  signs entry    │  │ API      │     │ (single     │  │write │ /tile/<L>/<N>[.p/<W>]       │
                 │  └──────────┘     │  writer)    │  │      │ /tile/entries/<N>[.p/<W>]   │
 Issuer SDK /    │                   └─────┬───────┘  │      │ /registry/...  (same layout)│
 CLI             │                         │ cosign   │      │ /verifier/ (WASM web app)   │
                 │                         ▼ requests │      └───────────▲─────────────────┘
                 └─────────────────┐  ┌──────────┐    │                  │ fetch
                                   │  │ Witness 1│◀───┤                  │
                                   │  │ Witness 2│◀───┤         ┌────────┴────────┐
                                   │  │ Witness 3│◀───┘         │ Verifiers       │
                                   │  └──────────┘              │ phone · web ·   │
                                   │   (other organizations)    │ CLI · library   │
                                   │                            └────────┬────────┘
                                   │                                     │ scan QR (offline)
                                   └── Monitors (issuers, public) ◀─ download all tiles
```

| Component | Description |
|---|---|
| **Issuer API** | Authenticated endpoint where issuers submit signed entries. Validates and forwards to the sequencer pool. |
| **Sequencer** | The only writer. Batches entries, extends the tree, writes tiles, signs checkpoints, collects cosignatures, publishes. |
| **Object storage + CDN** | Holds the log as immutable static files (tiles never change once full). |
| **Witnesses** | Separate binaries run by separate organizations. |
| **Verifier** | One Rust crate compiled to native (CLI, server library), WASM (web page) and mobile (via `flutter_rust_bridge` or `uniffi`). |
| **Monitor** | A binary that tails the log and checks rules (unexpected entries for an issuer key, registry changes). |
| **Issuer SDK / CLI** | Helps issuers build claims, commitments, entries, signatures and QR codes, and keep their own record of submitted entries. |
| **Supersession index** | An online service mapping entry index → superseding entries; rebuildable by anyone from the log. |

## 7. Cryptographic building blocks

| Purpose | Algorithm |
|---|---|
| Hash | SHA-256 |
| Merkle tree | RFC 6962 / RFC 9162: leaf `H(0x00 ‖ data)`, node `H(0x01 ‖ left ‖ right)` |
| Signatures (issuer, log, witnesses) | Ed25519 (RFC 8032), strict verification (`ed25519-dalek` `verify_strict`) |
| Signed notes | C2SP `signed-note` (key hash = first 4 bytes of `SHA-256(name ‖ 0x0A ‖ 0x01 ‖ pubkey)` for Ed25519) |
| Witness cosignatures | C2SP `tlog-cosignature` (timestamped Ed25519 cosignature) |
| Encoding | Deterministic CBOR (RFC 8949 §4.2.1: shortest integers, sorted map keys, definite lengths) |
| QR text | Base45 (RFC 9285) in QR alphanumeric mode |

Crypto agility: every structure carries a version. A post-quantum signature (ML-DSA, FIPS 204) can be added as a new
version later; old documents keep verifying under their version.

## 8. Entries and documents

### 8.1 Claims

Each issuer publishes a **schema** per document type (registered in the issuer registry, section 12) describing its
claims. Example for a transcript:

```json
{
  "doc_type": 3,
  "name": "transcript.v1",
  "fields": [
    {"key": 1, "name": "holder_name", "type": "text"},
    {"key": 2, "name": "holder_ref",  "type": "text"},
    {"key": 3, "name": "programme",   "type": "text"},
    {"key": 4, "name": "award",       "type": "text"},
    {"key": 5, "name": "class",       "type": "text"},
    {"key": 6, "name": "cgpa",        "type": "decimal"},
    {"key": 7, "name": "date_awarded","type": "date"},
    {"key": 8, "name": "doc_number",  "type": "text"},
    {"key": 9, "name": "pdf_sha256",  "type": "bytes32", "optional": true}
  ],
  "display": ["holder_name", "programme", "award", "class", "cgpa", "date_awarded", "doc_number"]
}
```

Claims are encoded as a deterministic CBOR map with integer keys. Text is NFC-normalized before encoding.
For large documents (a multi-page transcript), the claims hold a summary plus `pdf_sha256`, the hash of the exact PDF;
a verifier with the PDF file can check it too.

### 8.2 Commitment

```
commitment = SHA-256( "results-log/v1/commitment" ‖ 0x00 ‖ salt[16] ‖ canonical_cbor(claims) )
```

The salt is 16 bytes from the OS random source, generated by the issuer SDK, printed in the QR code and kept by the
issuer. Without the salt, the commitment reveals nothing about the claims even for low-entropy fields like grades.

### 8.3 Entry

The entry is a deterministic CBOR map with integer keys (so it is small):

| Key | Field | Type | Notes |
|---|---|---|---|
| 0 | `v` | uint | 1 |
| 1 | `kind` | uint | 1 = document, 2 = correction, 3 = revocation-only (registry log uses its own kinds) |
| 2 | `issuer` | bytes(8) | issuer id from the registry |
| 3 | `key` | bytes(4) | issuer key id (first 4 bytes of SHA-256 of the public key) |
| 4 | `doc_type` | uint | schema number within the issuer |
| 5 | `issued_at` | uint | Unix seconds, as stated by the issuer |
| 6 | `commitment` | bytes(32) | see 8.2 |
| 7 | `doc_ref` | bytes(16) | `HMAC-SHA-256(issuer_ref_key, doc_number)[0..16]`: lets the issuer find entries by document number without revealing it |
| 8 | `supersedes` | uint | optional: index of the entry this one replaces |
| 9 | `reason` | uint | optional: 1 typo, 2 regrade, 3 withdrawn, 4 fraud, 5 other |
| 10 | `sig` | bytes(64) | issuer Ed25519 signature over `"results-log/v1/entry" ‖ 0x00 ‖ cbor(fields 0..9)` |

Typical size: about 160 bytes.

The **log time** of an entry is the time of the first checkpoint that contains it. The sequencer rejects entries whose
`issued_at` is more than `max_skew` (default 24 h) away from the time it receives them, so `issued_at` is trustworthy to
within a day. Issuers that need to log documents issued in the past (a backlog of historic certificates) use kind `1`
with a special `doc_type` flag `historic`, and verifiers display "logged on <log date>, issued <date> (stated by issuer)".

## 9. The sequencer

### 9.1 Responsibilities

1. Accept entries from the issuer API into a durable pending pool.
2. Every `batch_interval` (default 1 s) or when `batch_max` (default 4,096) entries are pending:
   1. take the pending entries in arrival order;
   2. assign consecutive indices;
   3. compute leaf hashes and the new tree;
   4. write new and changed tiles (entry bundles and hash tiles) to storage;
   5. sign the new checkpoint with the log key;
   6. send it to the witnesses with a consistency proof from each witness's last-known size;
   7. once the configured number of cosignatures is collected, publish `/checkpoint` (log signature + cosignatures);
   8. answer the waiting submitters with index, inclusion proof and cosigned checkpoint.
3. Never sign two different roots for the same size.

### 9.2 Validation of a submitted entry

* Valid CBOR, deterministic encoding, known version, size ≤ 1 KiB.
* `issuer` exists and `key` is **active** in the registry at the current time.
* `sig` verifies under that key.
* `|issued_at − now| ≤ max_skew` (unless `historic`).
* `supersedes`, if present, is an existing index belonging to the same issuer, and not already superseded by a
  revocation (a withdrawn document cannot be corrected, only reissued).
* The submitter is authenticated (API token or mTLS) as that issuer: the signature proves authorship, the token stops
  spam and enables rate limits.
* De-duplication: an identical entry (same bytes) returns the existing index.

### 9.3 State and crash safety

* Pending pool and sequencer state live in SQLite (`rusqlite`, WAL mode) on the sequencer host:
  `pending(id, entry, received_at)`, `state(size, root, last_checkpoint)`, `witness_state(witness, size)`.
* A lock (file lock, or a lease in object storage) guarantees one sequencer per log.
* Order of operations per batch: write tiles → fsync/confirm upload → record new size and root in SQLite →
  sign checkpoint → publish checkpoint. A crash after tiles but before the checkpoint is harmless: tiles for indices
  beyond the published size are ignored and rewritten identically on restart (the entries are still pending).
* Before signing, the sequencer checks that it has never signed a different root for this size (from SQLite and from
  the published checkpoint). If storage and local state disagree, it stops and pages a human.

### 9.4 Submission latency

The `POST /add-entry` call waits until the entry is in a cosigned checkpoint (typically 1–3 s) and returns the full
proof bundle, so the issuer can print the QR code immediately. A non-waiting mode returns the index at once and the
issuer fetches the proof later.

## 10. Storage layout: tiles and checkpoints

Following C2SP `tlog-tiles`:

* Tiles have **height 8**: each full tile holds 256 hashes (8 KiB).
* Level 0 tiles hold leaf hashes; a level-L tile holds the hashes of complete level-(L−1) tiles' subtrees.
* Path: `tile/<L>/<N>`, where `N` is the tile index written in groups of three digits with an `x` prefix on all but the
  last, e.g. tile 1234067 at level 0 is `tile/0/x001/x234/067`.
* A partial tile (the right edge, fewer than 256 hashes) is `tile/<L>/<N>.p/<W>` with width `W` (1–255).
* **Entry bundles**: `tile/entries/<N>[.p/<W>]` hold the entries themselves, 256 per bundle, each prefixed by its length
  as a big-endian uint16.
* Full tiles and bundles are **immutable**: served with `Cache-Control: public, max-age=31536000, immutable`.
  Partial tiles and `/checkpoint` are short-cache (`max-age=5`).
* `/checkpoint`:

```
results.example.org/log/1
1048576
pK5wD2Z1y8bOJuG6m0b1d0K3a6mX4mXcQmS9T1wq9zE=

— results.example.org/log/1 Az3grlg8...
— witness.example.net/w1 wVAr0Hkt...
— witness.example.com/w2 Lbm7aQ2f...
```

Lines: origin, tree size, base64 root hash, blank line, then one signature line per signer (`— <name> <base64(keyhash ‖ signature)>`).

Any C2SP-compatible client (for example Go's `golang.org/x/mod/sumdb/tlog`, Sigsum and Sunlight tooling) can read the
tiles, which is a useful cross-check of this implementation.

## 11. Witnesses

### 11.1 Protocol

Witnesses implement C2SP `tlog-witness`:

* The sequencer sends `POST /add-checkpoint` with the old size the witness last cosigned, a consistency proof from that
  size to the new one, and the new checkpoint signed by the log.
* The witness checks: the log signature is valid under the log key it was configured with; the old size matches its
  own record (otherwise it replies `409` with its current size, and the sequencer retries with the right proof); the
  consistency proof is valid; the new size is ≥ the old one.
* It atomically stores the new size and root for that origin, then returns a timestamped cosignature.
* A witness **never** cosigns a checkpoint that is inconsistent with what it already cosigned, so a forked log cannot
  obtain cosignatures from honest witnesses.

### 11.2 Witness binary

`results-log-witness` is a small Rust binary (axum + SQLite) that can witness many logs. Its state is a table
`(origin, size, root, updated_at)`. It runs comfortably on the smallest VPS.

### 11.3 Policy

Verifiers ship with a **trust policy**:

```toml
[log."results.example.org/log/1"]
key = "results.example.org/log/1+a1b2c3d4+AaBbCc..."   # signed-note verifier key string
witnesses_required = 2
witnesses = [
  "witness.example.net/w1+e5f6a7b8+...",
  "witness.example.com/w2+c9d0e1f2+...",
  "witness.example.edu/w3+a3b4c5d6+...",
]
```

At least two of three witnesses run by organizations independent of the operator (for example a university consortium,
a civil-society group, an existing transparency-log witness network).

## 12. Issuer registry

The registry is a **second log** (its own origin, same tile layout) whose entries describe issuers and keys:

| Kind | Fields |
|---|---|
| `issuer.register` | issuer id, legal name, country, website domain, category, accreditation reference, first key |
| `issuer.update` | display name, domain, logo hash |
| `key.add` | key id, Ed25519 public key, valid_from |
| `key.revoke` | key id, revoked_at, reason (`retired` or `compromised`), effective_from |
| `schema.add` | doc_type number, schema JSON hash and URL |
| `issuer.suspend` / `issuer.reinstate` | reason |

Each registry entry is signed by the **registration authority** key (the operator, or a body appointed for a country or
sector), and `key.add` / `key.revoke` are also signed by an existing key of the issuer, so the authority alone cannot
add keys to an issuer.

**Onboarding an issuer**: identity checks (registration documents, a DNS TXT record on the issuer's domain proving
control, a letter from an accrediting body where one exists), then `issuer.register`. The issuer SDK generates the key
locally; the private key never leaves the issuer.

**Key validity**: a document entry is valid if its key was active at the entry's **log time**. For a `compromised`
revocation, `effective_from` may be earlier than `revoked_at`; entries logged between those times are shown as
"issued with a key reported compromised".

Verifiers carry a snapshot of the registry (it is small: about 1 KB per issuer) and refresh it when online.

## 13. Corrections, revocation and supersession

* **Correction**: a new entry with `kind = 2`, `supersedes = <old index>` and a reason. The new document gets its own QR code.
* **Withdrawal** (a degree revoked for fraud): an entry with `kind = 3`, `supersedes = <old index>`, `reason = 4`, and a
  commitment of zeros (there is no new document).
* The **supersession index** (`GET /v1/supersessions/<index>`) maps an index to the entries that supersede it. It is
  derived from the log, so any monitor can rebuild it and compare; an index that hides a supersession is detectable.
  Only the newest version of a document can be superseded, so the supersessions of a document form a chain; the
  answer gives the whole chain, oldest first, against the latest checkpoint:

  ```json
  {"index": 412, "tree_size": 1200, "checkpoint": "<cosigned checkpoint note>",
   "inclusion_proof": ["<base64>", ...],          // of entry 412 in tree_size
   "consistency_proof": ["<base64>", ...],        // from ?from=<size> (the code's checkpoint) to tree_size
   "supersessions": [{"index": 900, "entry": "<base64 entry>", "inclusion_proof": [...]}]}
  ```

  The verifier checks every part (`rl_verify::verify_online`): the checkpoint against the trust policy, consistency
  with the code's checkpoint, each entry's inclusion, that it supersedes the one before it, comes from the same issuer
  and is signed with a key valid when it was logged. A dishonest index can only leave entries out. A superseding entry
  signed with a key reported compromised is shown but does not change the verdict (a thief must not be able to
  withdraw genuine documents).
* Offline verification cannot know about later supersessions. The verifier always shows "checked offline against the
  log as of <checkpoint time>; go online to check for later corrections". Online verification does the extra lookup.

## 14. The QR payload

### 14.1 Content

The QR code holds a deterministic CBOR map with keys 0–8 (a map rather than an array, at 9 bytes' cost, so it is
decoded with the same strict map decoder as entries), then Base45 text, prefixed with `RL1:`:

| Key | Field | Size (bytes) |
|---|---|---|
| 0 | version and flags (offline / online) | 1 |
| 1 | log id (key hash of the log) | 4 |
| 2 | leaf index | 3–5 |
| 3 | salt | 16 |
| 4 | claims (CBOR map, the display fields) | 80–250 |
| 5 | entry fields other than the commitment: issuer, key, doc_type, issued_at, doc_ref, supersedes, reason | ~40 |
| 6 | issuer signature | 64 |
| 7 | inclusion proof (⌈log₂ size⌉ hashes) | 32 × 24 = 768 for 16 M entries |
| 8 | checkpoint: size, root, log signature, two cosignatures (with timestamps); the origin and signer names come from the trust policy, found by key hash | ~ 230 |

The verifier recomputes the commitment from the salt and claims, rebuilds the entry, and hashes it, so neither the
commitment nor the leaf hash needs to be in the QR code.

### 14.2 Sizes

| Variant | Bytes | Base45 chars | QR version (error correction M) |
|---|---|---|---|
| Online (fields 0–6) | ~ 300 | ~ 450 | ~ 14 |
| Offline, 1 M entries (20 hashes) | ~ 1,200 | ~ 1,800 | ~ 30 |
| Offline, 16 M entries (24 hashes) | ~ 1,330 | ~ 2,000 | ~ 32 |

An offline QR code of version ~ 30–32 should be printed at least 4 cm wide for reliable phone scanning. Documents
with less room use the online variant, or two QR codes.

A **compact mode** is possible for verifier apps that sync when online: an app that caches the upper-level tiles
(a few hundred KB for millions of entries) only needs the lower 8–16 proof hashes from the QR code. The plain web
verifier cannot assume a cache, so the default offline payload always carries the full proof.

### 14.3 PDF documents

PDFs embed the same payload as an attachment (`results-log.cbor`) and show the QR code visually. The verifier accepts
either the scanned QR or the uploaded PDF; with the PDF it also checks `pdf_sha256` against the file's bytes
(excluding the attachment, using a defined hashing of the PDF before embedding).

The defined hashing (`rl-pdf`):

1. The issuer has the **original** PDF (its own template, or `rl-issuer`'s plain one) and puts
   `pdf_sha256 = SHA-256(original)` in the claims, if the schema has that field. Then it logs the document.
2. The code is embedded as an **incremental update** appended to the original: the original's bytes stay unchanged
   as a prefix. The update rewrites the stamped page (wrapping its content in `q … Q` and adding the QR as vector
   rectangles plus a caption) and the catalog (adding `/Names /EmbeddedFiles` with `results-log.cbor`). The file
   specification records `/RLOriginalLength` and the stamp's position (`/RLStamp`, integer micrometres).
3. The update is **deterministic**: fixed object numbers after the original's, no timestamps, integer geometry. A
   verifier takes the first `RLOriginalLength` bytes, embeds the attached payload again with the recorded stamp and
   compares the result with the whole file. Any later change (an edit, another incremental update, added pages)
   fails this check (`pdf_altered`); a genuine code in another document fails the hash check (`pdf_mismatch`).
4. Encrypted PDFs and PDFs that already have attachments are refused at issue.

## 15. Verification

```
verify(qr, policy, registry, now, online):
  1  parse RL1: payload; reject unknown versions
  2  look up the log in the policy by log id
  3  checkpoint: verify the log signature and ≥ witnesses_required cosignatures from the policy
  4  commitment = SHA-256(domain ‖ salt ‖ canonical_cbor(claims))
  5  entry = canonical_cbor({fields from the QR, commitment})
  6  issuer key = registry[issuer][key]; verify the issuer signature over the entry's fields 0..9
  7  leaf = SHA-256(0x00 ‖ entry); verify the inclusion proof of leaf at index in (size, root)
  8  key validity: key active at the entry's log time (cosignature timestamps give an upper bound on log time)
  9  issued_at plausibility: issued_at ≤ checkpoint time + skew
 10  if online:
       fetch the latest checkpoint (verified as in 3) and a consistency proof from the QR's checkpoint
       query the supersession index for index; if superseded, fetch and show the superseding entry
       refresh the registry and re-check the key status
 11  show result: VALID / VALID OFFLINE / SUPERSEDED / WITHDRAWN / INVALID (with the reason),
     the issuer's registered name, and the display claims for the person to compare with the paper
```

The verifier shows the claims **from the QR code**, so the person checking compares them with the printed text and
spots a paper that was altered but carries a genuine code from another document.

**Implementations**: the `rl-verify` crate (no I/O, `no_std` + `alloc` friendly) is wrapped by:
* a **web page** (WASM via `wasm-bindgen`, camera scanning via the browser's `BarcodeDetector` API or a JS fallback),
  served as static files and installable as a PWA so it works offline;
* a **mobile app** (Flutter or native) through `flutter_rust_bridge` / `uniffi`;
* a **CLI** (`rl verify <image|pdf|text>`);
* a **server library** and HTTP endpoint for organizations that verify in bulk (HR systems, admissions).

## 16. Monitors

* **Issuer monitor** (in the issuer SDK): the issuer stores every index it submitted. The monitor tails the log and
  raises an alarm for any entry signed with the issuer's key that it did not submit (sign of key theft).
* **Public monitor** (`rl-monitor`): checks every checkpoint is consistent with the previous one (by extending its
  copy of the tree's right edge with the new entries and comparing the root), entries are well-formed, signatures
  verify with a key valid at log time, `issued_at` rules hold and supersessions follow the rules of §13, and rebuilds
  the supersession index to compare with the operator's: for each supersession it finds, the operator's answer must
  list that entry.
* **Registry monitor** (part of `rl-monitor`): reports a notice when a registry entry for a watched issuer appears
  (`key.add`, `key.revoke`, suspension), and an alarm if the registry log is rewritten or holds an entry that breaks
  the registry rules.

Monitors read the static tiles only; they need no special access.

## 17. APIs

### 17.1 Issuer API (authenticated)

| Method and path | Purpose |
|---|---|
| `POST /v1/add-entry?wait=true` | Body: CBOR entry. Returns `{index, inclusion_proof, checkpoint}` (CBOR or JSON). |
| `GET /v1/proof?index=&size=` | Inclusion proof for an index against a given tree size. |
| `GET /v1/entries?doc_ref=` | The issuer's own entries by document reference (the issuer comes from the API token, so an issuer only sees its own). |
| `GET /v1/lookup?leaf_hash=` | Where an entry is, with its proof; `422` with the reason if it was rejected at integration. |

Rate limits per issuer (default 50 entries/s, burst 1,000) and a daily quota tied to the issuer's plan.

### 17.2 Public read API (static)

| Path | Content |
|---|---|
| `/checkpoint` | Latest cosigned checkpoint |
| `/tile/<L>/<N>[.p/<W>]` | Hash tiles |
| `/tile/entries/<N>[.p/<W>]` | Entry bundles |
| `/registry/checkpoint`, `/registry/tile/...` | Registry log |
| `/schemas/<issuer>/<doc_type>.json` | Schemas (content hash in the registry) |

### 17.3 Public dynamic API

| Method and path | Purpose |
|---|---|
| `GET /v1/supersessions/<index>?from=<size>` | Entries superseding an index, with proofs against the latest checkpoint (§13) |
| `GET /v1/consistency?from=&to=` | Consistency proof (also derivable from tiles) |
| `POST /v1/verify` | Server-side verification of a payload (for bulk verifiers) |

### 17.4 Issuer SDK (Rust, with bindings for PHP, Python, JavaScript, Java via a small HTTP sidecar or FFI)

```rust
let issuer = Issuer::load("issuer.toml")?;              // id, key, log URL, ref key
let claims = Claims::new(schema_transcript_v1)
    .text(1, "Toluwalope Adebayo").text(3, "BSc Computer Science")
    .decimal(6, "4.62").date(7, "2027-07-14").text(8, "TR/2027/0042");
let issued = issuer.issue(&claims).await?;              // salt, commitment, entry, sign, submit, wait
let qr_png = issued.qr().offline().png(1200)?;          // or .svg(), .text()
issuer.ledger().record(&issued)?;                       // local record for the issuer monitor
```

Systems written in other languages call the SDK's **sidecar** (`rl-issuer serve`, a local HTTP service holding the key)
so the signing key never sits inside a PHP or Node.js process.

## 18. Privacy

* The public log contains **no personal data**: issuer id, document type, time, a salted commitment, a keyed hash of the
  document number and a signature.
* The salt is only on the document and in the issuer's records. Without it, a commitment is computationally hiding.
* `doc_ref` uses an issuer-secret HMAC key, so document numbers cannot be enumerated.
* Volume metadata (how many documents of a type an issuer logs per day) is public. Issuers who consider this sensitive
  can batch submissions (for example once a day).
* **Right to erasure** (GDPR, NDPA and similar laws): the log stores no personal data, so there is nothing to erase in
  it; the issuer deletes its own records and the salt, after which the entry is unlinkable to any person.
* Verifiers do not phone home in offline mode; in online mode they request the supersession entry for one index only
  (optionally through a privacy-preserving fetch of the whole tile instead).

## 19. Crates and code layout

```
results-log/
  crates/
    rl-merkle/     RFC 6962 hashing, tree math, inclusion and consistency proofs (no_std + alloc)
    rl-note/       signed-note, checkpoint, cosignature parsing and signing
    rl-tiles/      tile paths, encoding, tile-based proof construction, reader and writer traits
    rl-entry/      claims, schemas, commitment, entry CBOR, canonical encoding checks
    rl-qr/         QR payload encode/decode, Base45, QR generation
    rl-verify/     the verifier (no I/O); trust policy; registry snapshot
    rl-storage/    object_store backends (S3, R2, GCS, Azure, local disk)
    rl-sequencer/  pending pool, batching, integration, witness client
    rl-witness/    witness server
    rl-monitor/    monitors
    rl-issuer/     issuer SDK and sidecar
    rl-wasm/       wasm-bindgen wrapper for the web verifier
    rl-wasm-pdf/   PDF reader for the web verifier, loaded only when a PDF is opened
    rl-ffi/        uniffi / flutter_rust_bridge wrapper for mobile
  bins/  rl-sequencer  rl-witness  rl-monitor  rl  (CLI)  rl-issuer
  web/verifier/    static PWA using rl-wasm
  testdata/        C2SP vectors, generated trees, sample QR images
```

| Need | Crate |
|---|---|
| Hashing | `sha2` |
| Signatures | `ed25519-dalek` (with `batch` for verifying many cosignatures) |
| CBOR | `ciborium` (with a canonical-encoding check layer) or `minicbor` |
| Base45 / Base64 | `base45`, `base64` |
| HMAC | `hmac` |
| Randomness | `rand_core` + `getrandom` |
| HTTP | `axum`, `reqwest` |
| SQLite | `rusqlite` (bundled) |
| Object storage | `object_store` |
| QR | `qrcode` (generate), `rqrr` (decode, tests and CLI) |
| PDF embedding | `lopdf` |
| WASM | `wasm-bindgen`, `wasm-pack`, `web-sys` |
| Mobile | `uniffi` or `flutter_rust_bridge` |
| Telemetry | `tracing`, `metrics`, `metrics-exporter-prometheus` |
| Reference | Cloudflare's Rust static CT log work (`azul`: `tlog_tiles`, `signed_note`) is worth reviewing before writing `rl-merkle`/`rl-note`/`rl-tiles`; reuse it if the licence and API fit. |
| Tests | `proptest`, `insta` |

## 20. Configuration

```toml
# rl-sequencer.toml
[log]
origin = "results.example.org/log/1"
signing_key = "file:/etc/results-log/log.key"      # or "kms:..."
batch_interval_ms = 1000
batch_max = 4096
max_skew_seconds = 86400

[storage]
url = "s3://results-log-prod"                       # R2 / S3 / GCS / file:///var/lib/results-log
public_base = "https://log.results.example.org"

[witnesses]
required = 2
timeout_ms = 3000
list = [
  { name = "witness.example.net/w1", url = "https://w1.example.net", key = "witness.example.net/w1+e5f6a7b8+..." },
  { name = "witness.example.com/w2", url = "https://w2.example.com", key = "witness.example.com/w2+c9d0e1f2+..." },
  { name = "witness.example.edu/w3", url = "https://w3.example.edu", key = "witness.example.edu/w3+a3b4c5d6+..." },
]

[registry]
origin = "results.example.org/registry/1"
url = "https://log.results.example.org/registry"

[api]
listen = "0.0.0.0:8443"
admin_listen = "127.0.0.1:9090"
```

## 21. Observability

| Metric | Meaning |
|---|---|
| `rl_tree_size` | Current published size |
| `rl_pending_entries` | Entries waiting for the next batch |
| `rl_batch_duration_seconds` | Integration + upload + signing time |
| `rl_witness_cosign_seconds{witness}` | Latency per witness |
| `rl_witness_failures_total{witness,reason}` | Failed cosign requests |
| `rl_checkpoint_age_seconds` | Time since last published checkpoint (alert > 60 s with pending entries) |
| `rl_entries_rejected_total{reason}` | Validation failures |
| `rl_storage_put_failures_total` | Storage errors |

Alerts: checkpoint stale, fewer than `required` witnesses reachable, any local/remote state mismatch (critical),
unusual submission spikes per issuer.

## 22. Testing

* **Merkle and proofs**: property tests over random trees up to 10⁶ leaves: every inclusion proof verifies, every
  consistency proof between random sizes verifies, any single bit flip fails.
* **Interop**: C2SP test vectors; cross-check tiles and proofs against Go's `sumdb/tlog` in CI (a small Go program in
  `testdata/interop`).
* **Canonical CBOR**: reject non-canonical encodings (non-shortest integers, unsorted keys, indefinite lengths).
* **Sequencer crash tests**: kill the process at every step of a batch (fault injection points) and check restart
  produces a consistent, identical log.
* **Fork test**: a malicious sequencer test double tries to get witnesses to cosign a fork; they must refuse.
* **QR**: generate payloads at the maximum size, render, print-scan simulation (blur, perspective, noise) and decode with `rqrr`.
* **Verifier**: the same test corpus runs against native, WASM (`wasm-bindgen-test`) and mobile builds.
* **Fuzzing**: QR payload decoder, CBOR entry parser, signed-note parser, tile parser.

## 23. Deployment and operations

* **Sequencer**: one small VPS (2 vCPU, 4 GB) running `rl-sequencer` under systemd. Single writer by design; a standby
  host can take over manually using the lease in storage. The log signing key is a file readable only by the service
  user, or a cloud KMS / HSM key (Ed25519 support is required).
* **Storage**: Cloudflare R2 or any S3-compatible bucket behind a CDN. Replicate to a second provider nightly (the tiles
  are the log; losing them is losing the log).
* **Verifier site**: static files on the same CDN, at a short domain that is easy to type (also printed under the QR code).
* **Witnesses**: the same `rl-witness` binary, run by other organizations; the operator provides packages and a guide.
* **Key ceremony**: generate the log key offline, record the public key, publish the trust policy; keep an encrypted
  backup in two places.
* **Log rotation**: logs can be "frozen" (no more entries) and a new log (`/log/2`) started, for example yearly or when
  the algorithm changes. Verifiers keep trusting frozen logs.
* **Country or sector instances**: the software supports several independent operators (for example one per national
  exam body) sharing witnesses.

## 24. Performance and cost

| Measure | Target |
|---|---|
| Sustained integration | ≥ 1,000 entries/s on 2 vCPU |
| Add-entry latency (wait mode) | p95 < 3 s |
| Verification (offline, phone) | < 50 ms compute |
| Storage per million entries | ~ 160 MB entries + ~ 34 MB hash tiles |
| Serving cost | Static CDN traffic; a verification online fetches < 10 KB |

At 10 million documents per year, storage stays under 2 GB per year.

## 25. Milestones

| # | Weeks | Deliverable | Done when |
|---|---|---|---|
| M0 | 2 | `rl-merkle`, `rl-note`, `rl-tiles` with proofs and test vectors | Property tests and Go interop pass |
| M1 | 3 | Sequencer: pending pool, batching, tile writing, signed checkpoints, storage backends, crash safety | 1,000 entries/s sustained; crash tests pass |
| M2 | 2 | Issuer registry log, key rotation and revocation, schemas | Entries signed with revoked keys are rejected or flagged correctly |
| M3 | 2 | Witness binary and protocol; trust policy | Two witnesses cosign; a forked log is refused |
| M4 | 3 | QR format, `rl-verify`, web PWA, CLI, mobile binding | A printed document verifies offline on a mid-range Android phone |
| M5 | 2 | Issuer SDK, sidecar, PDF embedding, issuer monitor | A pilot issuer issues documents from its own system |
| M6 | 2 | Supersession index, public monitor, online verification | A correction is shown as superseding on the verifier |
| M7 | ongoing | Outside witnesses, more issuers and sectors, national instances | At least two witnesses run by other organizations |

About 16 weeks to a pilot.

## 26. Risks and open questions

| Risk | Mitigation |
|---|---|
| Adoption by issuers | Free tier for schools; SDK and sidecar make integration a few lines; value to issuers (fewer verification requests, less forgery). |
| Adoption by verifiers | Zero-install web verifier; short domain on every document. |
| Witnesses run by people close to the operator | Publish witness operators; recruit universities, NGOs, the transparency-log community. |
| Issuer key handling | Sidecar keeps keys out of application processes; issuer monitor detects misuse; revocation in the registry. |
| Large QR codes | Online variant; minimum print size guidance; two-code layout. |
| Bugs in proof code | Interop tests against an independent implementation; fuzzing. |

Open questions:
* Should the registration authority be one operator, or should a national accreditation body sign `issuer.register`?
* Should holders be able to present a **selective disclosure** (show the degree but not the grades)? Possible with a
  commitment per field (a small Merkle tree of claims) at the cost of a bigger QR code; a candidate for version 2.
