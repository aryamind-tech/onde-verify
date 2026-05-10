# OWP_SPECIFICATION — Onde Witness Proof File Format

| Field        | Value                                              |
| ------------ | -------------------------------------------------- |
| Document     | OWP_SPECIFICATION                                  |
| Version      | 1.1.2                                              |
| Status       | v1 launch — frozen for major version 1 (patches: v1.0.1 §5.1 prose correction; v1.0.2 §5.2 multi-segment leaf-prefix encoding; v1.1.0 §3 event semantics extended with multi-party signing per D49; v1.1.1 §7 verification procedure extended with anchor verification step per D50; v1.1.2 §7 verification procedure prose extended with the evidence-summary presentation as a legitimate verifier output mode per D53 — no algorithmic change) |
| License      | Apache 2.0                                         |
| Repository   | `github.com/onde-io/onde-verify` (canonical proto) |
| Mirror       | `github.com/onde-io/spec/OWP_SPECIFICATION.md`     |
| Audience     | Implementers of `.owp` producers and verifiers     |
| Spec basis   | Onde technical spec v3.0 §3.3, §4 (supersedes v2.3 §T30, §T31) |

This document is the implementer-facing specification of the Onde
Witness Proof file format (`.owp`). Anyone reading only this document
should be able to implement a conforming producer or verifier in any
programming language with a Protobuf3 runtime, a CBOR codec, a
SHA-256 implementation, and an ECDSA P-256 implementation. Design
rationale is intentionally not duplicated here — see Onde technical
specification v2.3 §T30 (canonical schema) and §T31 (analysis
extensions) for that material.

The format is a public protocol. The `.owp` byte sequence is the
sole interface between an Onde Witness producer and an Onde Verify
implementation. No additional inputs, side-channels, or shared
infrastructure are required for verification. Any two conforming
implementations producing or consuming the same `.owp` file MUST
arrive at the same verification result.

## 1. Conventions

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and
**OPTIONAL** in this document are to be interpreted as described in
RFC 2119.

All multi-byte integer fields are encoded according to the encoding
of their host container — Protobuf varints inside the Protobuf
payload, CBOR's native big-endian integer encoding inside the CBOR
header, and big-endian for the file-level magic and length frames
described in §3.

All hashes are 32-byte SHA-256 digests, expressed as raw bytes
unless explicitly qualified as hexadecimal.

All signatures are ECDSA over the NIST P-256 curve (secp256r1) with
SHA-256, encoded as ASN.1 DER per RFC 3279 §2.2.3 — the same encoding
emitted by `java.security.Signature("SHA256withECDSA")` and OpenSSL
`EC_KEY_sign`.

Byte ordering in this document follows network order (most significant
byte first) wherever a multi-byte field exists outside of CBOR and
Protobuf encodings, both of which define their own byte order
internally and are reproduced verbatim by conforming codecs.

## 2. Goals and non-goals

The format provides:

- **Self-contained verification** — given an `.owp` file and the
  appropriate producer public key, a verifier produces a deterministic
  PASS/FAIL result without contacting any service.
- **Cryptographic completeness** — chain integrity, Merkle proofs,
  and producer authenticity are all covered by a single signed
  payload.
- **Portability** — the format depends only on Protobuf3, CBOR,
  SHA-256, and ECDSA P-256, all of which have stable open
  implementations in every major language.
- **Versionability** — future revisions are explicitly bounded by
  the rules in §6.

The format intentionally does not cover:

- Storage of `.owp` files (filesystems, object stores, CAS, etc.)
- Distribution or trust-rooting of producer public keys; that is the
  responsibility of a separate PKI layer outside this document.
- Human-readable presentation of verification results; consumers may
  format the deterministic result as they wish.
- Streaming verification of partial files; an `.owp` file is verified
  as a single, complete unit.

## 3. File layout

An `.owp` file is the concatenation of three frames:

```
+--------------+----------------+----------------+
| MAGIC (4 B)  | CBOR HEADER    | PROTOBUF       |
|  "OWP1"      |  (variable)    |   PAYLOAD      |
+--------------+----------------+----------------+
```

### 3.1 Magic prefix

The first four bytes of every `.owp` file MUST be the ASCII string
`OWP1` (`0x4F 0x57 0x50 0x31`). Verifiers MUST reject any file that
does not begin with this exact sequence.

The trailing `1` is the file-format major version. A file using
major version 2 would carry `OWP2`; see §6 for compatibility rules.

### 3.2 CBOR header

Immediately after the magic prefix, the file carries a CBOR map
encoding metadata that must be readable without a Protobuf runtime.
The map is encoded as a single self-delimiting CBOR data item per
RFC 8949 §3 — a CBOR decoder reads exactly the bytes belonging to
the map and stops there. Verifiers MUST use the byte length consumed
by the CBOR decoder as the start offset of the Protobuf payload.

The map keys are text strings (CBOR major type 3). Decoders MUST
accept keys in any order and MUST ignore unknown keys (forward
compatibility, see §6.4).

Definitive key set for `header schema version 1`:

| Key   | CBOR type      | Required | Meaning                                                        |
| ----- | -------------- | -------- | -------------------------------------------------------------- |
| `v`   | unsigned int   | yes      | Header schema version. MUST be `1` in this revision.           |
| `len` | unsigned int   | yes      | Byte length of the Protobuf payload that follows the header.   |
| `alg` | text string    | yes      | Payload hash algorithm. MUST be `"SHA256"` in this revision.   |
| `h`   | byte string    | yes      | Hash of the Protobuf payload bytes under `alg`.                |
| `ct`  | text string    | yes      | Payload content-type. MUST be `"application/onde.witness.v1"`. |
| `enc` | text string    | no       | Payload encoding: `"identity"` (default) or `"zstd"`.          |

Producers MUST emit canonical CBOR (RFC 8949 §4.2.1): keys in
shortest form, definite-length map encoding, no indefinite-length
items inside the header. Verifiers MUST accept any RFC 8949 valid
encoding, but MUST treat a non-canonical header as advisory only —
the canonical signing scope (§5.3) operates on the payload bytes,
not the header bytes, so header re-encoding does not invalidate the
file.

If `enc` is absent, decoders MUST treat the payload as `"identity"`.
If `enc` is `"zstd"`, decoders MUST decompress the payload bytes
before computing the payload hash check in §3.4 — that is, `h` is
the hash of the compressed bytes as they appear on disk, not the
post-decompression bytes. This keeps the header verification step
streaming-friendly.

### 3.3 Protobuf payload

The bytes immediately following the CBOR header constitute the
Protobuf payload. The payload length MUST equal the value of `len`
in the header. Verifiers MUST reject any file in which the actual
on-disk byte count after the header does not equal `len`.

The payload MUST decode under Protobuf3 wire-format rules to a single
`OndeWitnessProof` message as defined in §4.

There is no trailing data. Bytes beyond the end of the Protobuf
payload constitute a malformed file, and verifiers MUST reject them.

### 3.4 Payload hash check

Before any further processing, verifiers MUST:

1. Read the `len` and `h` fields from the CBOR header.
2. Read exactly `len` bytes after the header.
3. Compute SHA-256 over those bytes.
4. Verify the result equals the `h` value.

A mismatch terminates verification with `FAILED` and attribution
"header.h does not match payload SHA-256". This step is mechanical
tamper detection prior to invoking the Protobuf decoder, and is
deliberately distinct from the cryptographic signature verification
in §5.3.

### 3.5 Multi-party event semantics (D49, v1.1.0)

Events covered by an `.owp` proof MAY be multi-party signed (D49.1,
D49.2). The `.owp` file format itself is unchanged at the wire level
by D49 — `.owp` carries Merkle anchors over event hashes, not the
events' own signature lists. Multi-party signatures live with the
events themselves (per §3.4 of the technical spec) and are bound into
each event's hash via the canonical preimage extension at byte 104
(immediately after `producer_key_fingerprint`):

- For events with `multi_party_indicator = 0x00` (single-party,
  v3.0.7 default), the preimage is byte-identical to the v3.0.7 §3.3
  layout — D43.5 byte-identity preserved end-to-end.
- For events with `multi_party_indicator = 0x01` (REQUIRED_ALL), the
  preimage gains a 1-byte indicator, a 4-byte additional-signers
  count, and N×32 bytes of additional signer fingerprints.
- For events with `multi_party_indicator = 0x02` (THRESHOLD), the
  preimage gains the same plus a 4-byte `threshold_required` value.

The Merkle root computed over the multi-party event's hash is
identical in shape to a single-party event's hash; the OWP Merkle
proof construction (§5.2) and the sibling-path encoding (D43.8) are
unchanged.

A v1.1.0-aware verifier that needs to validate the per-event
signatures (the depth-3 "full content" verification in §4.3) MUST
walk the events themselves (typically supplied out-of-band in the
Onde Store native mode, or reconstructed from the source log in
Witness mode) and apply the per-mode signature semantics in §3.4 of
the technical spec — see also `MultiPartySignatureVerifier` in
`onde-verify`. The OWP `.owp` file's chain-only verification levels
(§4.3 levels 1 and 2) are unaffected.

A v1.0.x verifier reading a v1.1.0-produced `.owp` file sees no wire
difference: every Merkle anchor verifies identically because the
event hashes already incorporate the multi-party block. Such a
verifier cannot perform the per-event signature check at depth 3 for
multi-party events without an upgrade, but the chain-integrity verdict
is unaffected.

## 4. Protobuf payload schema

The canonical Protobuf3 schema lives at:

`onde-verify/src/main/proto/onde_witness_proof.proto`

and is republished at `github.com/onde-io/spec/onde_witness_proof.proto`.
That file is the wire-format source of truth — this document
describes its semantics.

Field numbers in the schema are frozen. New fields take new numbers.
Existing field numbers MUST NOT be reused or renumbered across any
version, major or minor (§6.1).

### 4.1 `OndeWitnessProof` (top-level envelope)

| # | Name              | Type                 | Semantics                                                                              |
| - | ----------------- | -------------------- | -------------------------------------------------------------------------------------- |
| 1 | `version`         | `uint32`             | Protocol major.minor.patch packed: `(major << 16) | (minor << 8) | patch`. v1.0.0 = 1. |
| 2 | `generated_at_hlc`| `int64`              | Hybrid Logical Clock at which the producer emitted this proof.                         |
| 3 | `subject`         | `ProofSubject`       | What range of which log this proof attests. See §4.2.                                  |
| 4 | `chain_proof`     | `ChainProof`         | Merkle anchors and sibling paths. See §4.3.                                            |
| 5 | `producer`        | `ProducerIdentity`   | Public key material identifying the producer. See §4.4.                                |
| 6 | `verification`    | `VerificationResult` | Producer's self-attested verification status (advisory). See §4.5.                     |
| 7 | `schemas`         | `SchemaRegistry`     | Schema definitions necessary to interpret events covered by `subject`. See §4.6.       |
| 8 | `contract`        | `ContractProof`      | Optional. Present only for contract-bearing proofs. See §4.7.                          |
| 9 | `proof_signature` | `bytes`              | ECDSA P-256 signature over the canonical serialization of fields 1–8. See §5.3.        |

### 4.2 `ProofSubject`

| # | Name          | Type    | Semantics                                                              |
| - | ------------- | ------- | ---------------------------------------------------------------------- |
| 1 | `log`         | string  | Logical chain identifier (free-form, producer-namespaced).             |
| 2 | `producer_id` | string  | Stable producer identifier matching `producer.key_fingerprint` scope.  |
| 3 | `event_count` | int64   | Number of events covered by this proof. MUST equal the leaf count.    |
| 4 | `from_hash`   | bytes   | Chain head at the START of the range. 32 zero bytes denotes genesis.   |
| 5 | `to_hash`     | bytes   | Chain head at the END of the range.                                    |
| 6 | `from_hlc`    | int64   | HLC of the first event covered.                                        |
| 7 | `to_hlc`      | int64   | HLC of the last event covered.                                         |

The pair `(from_hash, to_hash)` defines the range. Verifiers MUST
treat a 32-zero-byte `from_hash` as the special genesis sentinel:
the range begins at the chain origin and `chain_proof.full_audit`
SHOULD be `true` in that case.

### 4.3 `ChainProof`

| # | Name           | Type                | Semantics                                                              |
| - | -------------- | ------------------- | ---------------------------------------------------------------------- |
| 1 | `anchors`      | repeated bytes      | Sequence of 32-byte Merkle roots: genesis, every snapshot head encountered, then `subject.to_hash`. |
| 2 | `merkle_paths` | repeated bytes      | One serialized sibling path per anchor (excluding genesis). See §5.2.  |
| 3 | `algorithm`    | string              | Hash algorithm. MUST be `"SHA256"` in this revision.                   |
| 4 | `full_audit`   | bool                | `true` iff the proof spans from genesis with no compaction.            |
| 5 | `causal_links` | repeated `CausalLink` | Optional. Temporal-consistency assessments per T31 §36.3.            |

The first entry of `anchors` is the genesis hash (32 zero bytes for
a full audit, or the published genesis of the log). Each subsequent
entry is a Merkle root that the producer attests as the chain head
at some snapshot point. The final entry MUST equal `subject.to_hash`.

The number of `merkle_paths` MUST equal `len(anchors) - 1` —  one
path per non-genesis anchor that links it to the previous anchor's
chain via the proof of the leaf attached at that snapshot point.

`causal_links` is advisory under T31 §36.3 and MUST NOT influence
the cryptographic PASS/FAIL outcome of verification. Verifiers MUST
surface causal-link assessments to consumers but MUST NOT downgrade
`integrity` or `authenticity` based on them.

### 4.4 `ProducerIdentity`

| # | Name               | Type   | Semantics                                                              |
| - | ------------------ | ------ | ---------------------------------------------------------------------- |
| 1 | `public_key_pem`   | bytes  | PEM-encoded SubjectPublicKeyInfo (RFC 5280 §4.1) for the signing key.  |
| 2 | `key_fingerprint`  | string | Lowercase hex SHA-256 of the DER-encoded SubjectPublicKeyInfo.         |
| 3 | `valid_from_hlc`   | int64  | HLC at which this key began signing.                                   |
| 4 | `previous_key_pem` | bytes  | PEM of the prior key, if this proof spans a key rotation.              |

Verifiers MUST recompute `key_fingerprint` from the embedded PEM and
reject the proof if the computed fingerprint does not match the
declared one.

The `public_key_pem` field is present so that a verifier holding only
the `.owp` file and a trust list of acceptable fingerprints can
extract the key directly. It is the verifier's responsibility — not
this format's — to decide whether the key fingerprint is trusted.

### 4.5 `VerificationResult`

| # | Name           | Type                 | Semantics                                          |
| - | -------------- | -------------------- | -------------------------------------------------- |
| 1 | `integrity`    | `VerificationStatus` | Producer's claim of chain-hash integrity.          |
| 2 | `ordering`     | `VerificationStatus` | Producer's claim of `intended_after` consistency.  |
| 3 | `authenticity` | `VerificationStatus` | Producer's claim of signature validity.            |
| 4 | `completeness` | `VerificationStatus` | Producer's claim that the range is gap-free.       |
| 5 | `summary`      | string               | Free-form human summary.                           |

`enum VerificationStatus { VERIFIED = 0; PARTIAL = 1; FAILED = 2; }`

These fields carry the producer's self-assessment at proof
generation time. Verifiers MUST recompute every status independently;
a `VERIFIED` value here is informational only and never substitutes
for the verifier's own checks.

### 4.6 `SchemaRegistry`

| # | Name             | Type                 | Semantics                                  |
| - | ---------------- | -------------------- | ------------------------------------------ |
| 1 | `schemas`        | repeated `SchemaEntry` | Schema definitions used by events covered. |
| 2 | `log_head_hash`  | bytes                | Hash of the schema log head at proof time. |

`SchemaEntry`:

| # | Name           | Type   | Semantics                              |
| - | -------------- | ------ | -------------------------------------- |
| 1 | `hash`         | bytes  | SHA-256 of `proto_bytes`.              |
| 2 | `event_type`   | string | Fully qualified event type name.       |
| 3 | `version`      | uint32 | Schema version number.                 |
| 4 | `proto_bytes`  | bytes  | FileDescriptorSet serialization.       |
| 5 | `published_at` | int64  | HLC at schema publication.             |

Verifiers MUST recompute each `hash` from `proto_bytes` and reject
the proof on mismatch. Verifiers SHOULD warn on, but MUST NOT reject,
proofs whose `schemas` list is empty when `event_count > 0` —
self-contained interpretability is degraded, but the cryptographic
proof is not invalidated.

### 4.7 `ContractProof` (optional)

Present only when this proof attests a contract execution (Onde
Contracts). Absent for plain log proofs.

| # | Name                         | Type                       | Semantics                                                |
| - | ---------------------------- | -------------------------- | -------------------------------------------------------- |
| 1 | `trigger_hash`               | bytes                      | Chain hash of the trigger event.                         |
| 2 | `commitment_hash`            | bytes                      | Chain hash of the commitment event.                      |
| 3 | `obligation_hash`            | bytes                      | Chain hash of the obligation declaration.                |
| 4 | `time_bound`                 | string                     | ISO-8601 duration (e.g. `PT24H`).                        |
| 5 | `actual_delta_ms`            | int64                      | Observed milliseconds between trigger and obligation.    |
| 6 | `performance_met`            | bool                       | Producer's self-attestation; advisory only.              |
| 7 | `contract_id`                | string                     | Deployment-scoped contract identifier.                   |
| 8 | `commitment_timing_analysis` | `CommitmentTimingAnalysis` | T31 §36.2 advisory analysis. See §4.8.                   |

`performance_met` and `commitment_timing_analysis` are advisory.
Verifiers MUST surface them but MUST NOT use them to determine the
cryptographic PASS/FAIL outcome.

### 4.8 T31 advisory extensions

The `CommitmentTimingAnalysis`, `CausalLink`, and the enums
`TimingAssessment`, `HlcConfidence`, `CausalAssessment` are defined
verbatim in the canonical proto and follow the semantics laid out in
spec v2.3 §T31. Per T31's own framing, all three are advisory: they
describe interpretive findings layered on top of cryptographic proof,
never inputs to the cryptographic verdict.

## 5. Cryptographic constructions

This section defines the bit-exact operations a verifier performs.
Implementations MUST follow them precisely; any deviation produces
a non-conforming verifier.

### 5.1 Hash chain

The hash-chain construction operates inside the producer's event log
and is summarized here for verifiers that must recompute leaf-level
hashes from raw events. The `.owp` format itself transports already-
computed hashes (anchors, leaf hashes inside `merkle_paths`), so
verifiers that consume only `.owp` files do not need to recompute
chain hashes from event payloads.

The canonical preimage is the byte sequence produced by
`io.onde.protocol.chain.HashComputer.preimage(...)` and documented
normatively in **Onde technical specification v3.0 §3.3**. v3.0 §3.3
is the authoritative source if this section and §3.3 ever diverge;
this section reproduces §3.3 verbatim for self-contained reading.

```
preimage = parent_hash                                  (32 raw bytes)
        ‖ hlc                                           (8 bytes,  big-endian signed int64)
        ‖ schema_hash                                   (32 raw bytes)
        ‖ producer_key_fingerprint                      (32 raw bytes)
        ‖ intended_after_total_bytes                    (4 bytes,  big-endian signed int32, value = N × 32)
        ‖ intended_after[0..N-1]                        (N × 32 raw bytes, concatenated)
        ‖ payload_length                                (4 bytes,  big-endian signed int32)
        ‖ payload                                       (payload_length raw bytes)

event_hash = SHA-256(preimage)
```

The first four fields are fixed-size and concatenate without length
prefixes. Only `intended_after` and `payload` carry length prefixes
(`intended_after_total_bytes` and `payload_length`, both 4-byte
big-endian signed int32 per Java's `DataOutputStream.writeInt`).

The genesis predecessor (the first event of a log) uses 32 zero
bytes as `parent_hash`. An event with no `intended_after` entries
encodes `intended_after_total_bytes = 0` followed by zero hash bytes.

`producer_key_fingerprint` is the SHA-256 of the producer's
DER-encoded `SubjectPublicKeyInfo` (RFC 5280 §4.1) — NOT the raw
public key bytes. `hlc` is encoded as a Java big-endian signed
64-bit integer; negative values use two's-complement encoding (e.g.
`−1` encodes as `ff ff ff ff ff ff ff ff`).

Two reference golden vectors with full preimage hex and SHA-256
hash values are documented in v3.0 §3.3 and committed as a
machine-readable corpus at `onde-verify-python/tests/fixtures/
canonical-vectors.json`. Any conforming producer or verifier MUST
reproduce both vectors byte-for-byte.

### 5.2 Merkle tree

Each segment carries a binary Merkle tree built from event chain
hashes:

- **Leaf level (level 0)**: each event's 32-byte chain hash is a
  leaf, in event order.
- **Internal nodes (level k+1)**: at each level, adjacent pairs at
  level k are concatenated (left || right) and SHA-256-hashed:
  `parent = SHA-256(left || right)`.
- **Odd-count handling**: at any level whose node count is odd, the
  LAST node is duplicated and paired with itself before hashing.
  Padding with a fixed sentinel (e.g. zero hash) is forbidden — the
  duplicate-last rule preserves structural simplicity and matches
  the chain reconstruction logic used by sibling-path proofs.
- **Termination**: the tree is built bottom-up until exactly one
  node remains. That node is the segment's Merkle root and becomes
  an anchor in `chain_proof.anchors`.

A sibling path proof (`merkle_paths` entry) has one of two shapes
depending on whether the proof is single-segment or multi-segment
(see D43.8 in `onde/docs/SPEC_DECISIONS.md`):

**Single-segment full-audit (canonical for v0.1.0 Native Mode and
External Mode).** The single non-genesis anchor is the segment's
Merkle root; no sibling path is needed because the verifier trusts
the proof signature alone:

```
merkle_paths[0] = (empty bytes — zero length)
```

This is the encoding used by every fixture in the v0.1.0 corpus
(see §8.1 Vector A).

**Multi-segment (Native Mode only, per D43.9).** Each non-empty
`merkle_paths[i-1]` proves that a specific leaf is included in
segment `i-1`'s tree. The wire format is:

```
+----------------------+------------------------+
| leaf hash (32 bytes) | sibling steps (33×N B) |
+----------------------+------------------------+
```

Followed by zero or more 33-byte sibling steps. Each step is:

```
+-----------+------------------+
| pos (1 B) |  sibling (32 B)  |
+-----------+------------------+
```

`pos` is `0x00` for LEFT (sibling sits to the left of the running
hash) or `0x01` for RIGHT. Any other value MUST cause the verifier
to reject the proof. The sibling field is the raw 32-byte hash.

A non-empty path entry MUST be at least 32 bytes (the leaf prefix);
any bytes beyond the prefix MUST be a multiple of 33 bytes (the
sibling steps). Concatenation order for the steps is leaf-to-root:
the first 33-byte step pairs with the leaf to form a level-1 hash;
the last step pairs with the level-(d-1) hash to form the root.

The leaf hash is the **boundary event** of segment `i-1` — the event
whose append triggered rotation, equivalently the last leaf in
segment `i-1`'s tree (`leafIndex = leafCount - 1`). For segment 0
all leaves are regular events; for segment 1+ leaf 0 is the
`SegmentRotation` lifecycle event and leaves 1..leafCount-1 are
regular events. The boundary is at `leafCount-1` in both cases
(uniform formula per D43.2 R3 boundary-event clarification).

**Verification.**

```
if path is empty:
    SKIP reconstruction; trust signature alone (single-segment case)
else:
    leaf_hash = path[0:32]
    steps     = path[32:]   # MUST be multiple of 33 bytes
    current   = leaf_hash
    for each (pos, sibling) in steps:
        if pos == LEFT:   current = SHA-256(sibling || current)
        else:             current = SHA-256(current || sibling)
    if current != anchors[i-1]:
        FAIL
```

Note the comparison target: a non-empty `merkle_paths[i-1]`
reconstructs to `anchors[i-1]`, which equals `segment_root[i-1]`
under D43.2 R3. The path proves "leaf is in segment i-1"; the
anchor names that segment's root.

### 5.3 Signature scope

`OndeWitnessProof.proof_signature` is an ECDSA P-256 signature
covering the canonical Protobuf serialization of fields 1 through 8.

The exact signed bytes are defined as: serialize the
`OndeWitnessProof` message with field 9 (`proof_signature`) absent —
i.e. the bytes that would be produced by encoding all populated
fields with tag numbers 1–8 in **ascending tag order**, using
Protobuf3 wire-format rules. The result is the message of fields 1–8
serialized canonically.

To make this construction fully deterministic across Protobuf
implementations, the producer MUST emit fields in ascending tag
order and MUST NOT include the field-9 tag. Verifiers MUST
reconstruct the same canonical byte sequence by:

1. Decoding the Protobuf payload into an `OndeWitnessProof` message.
2. Capturing the value of field 9.
3. Re-serializing the message with field 9 cleared, with all other
   fields in ascending tag order.
4. Hashing those bytes with SHA-256.
5. Verifying the field-9 ECDSA signature against that hash, using
   the public key extracted from `producer.public_key_pem`.

ECDSA signatures MUST be DER-encoded per RFC 3279 §2.2.3. Verifiers
MUST reject signatures that are not strictly DER (e.g. with extra
leading zeros, indefinite-length form, or trailing bytes).

The signature thus binds: the version, the proof subject, the chain
proof (anchors and paths), the producer identity, the producer's
self-attested verification result, the schema registry, and any
contract proof — but not itself.

#### Single-party vs multi-party scope (D49 / v1.1.0)

`OndeWitnessProof.proof_signature` is the WITNESS's signature over
the proof envelope. It is a single ECDSA P-256 signature regardless
of whether the underlying events covered by the proof are
single-party or multi-party signed. Multi-party signatures live with
the events themselves (per §3.5 and §3.4 of the technical spec); the
OWP envelope signature is orthogonal to those event-level
signatures. Verifiers MUST NOT confuse the two scopes:

- The OWP `proof_signature` (this section) authenticates the
  WITNESS's claim about the chain — that the Merkle anchors and
  paths it published correspond to a real chain it observed.
- A multi-party event's per-event signatures (§3.5 and the technical
  spec §3.4) authenticate the EVENT — that the signers jointly
  authorised the action the event records.

Both are required for full-trust verification of a multi-party
event-bearing proof, but they're verified independently and against
different keys (the witness's vs. each event signer's).

## 6. Versioning

The format follows semantic versioning. The version is encoded both
in the file magic (`OWP1`) and in `OndeWitnessProof.version`. The
header CBOR map carries an additional schema version (`v`).

### 6.1 What constitutes each version increment

- **Patch increment**: editorial corrections to this document with
  no observable wire-format change. Existing files remain valid.
- **Minor increment**: additive changes only. New optional Protobuf
  fields with new field numbers; new optional CBOR header keys; new
  enum values. A minor-newer producer MUST produce files that a
  minor-older verifier still accepts (forward compatibility, see
  §6.4).
- **Major increment**: breaking changes. Any of the following is a
  breaking change:
  - Removing or repurposing a field number.
  - Changing the canonical signature scope (§5.3) — for example,
    adding field 10 to the signed range.
  - Changing the magic prefix (`OWP1` → `OWP2`).
  - Changing the hash algorithm beyond what `algorithm` and `alg`
    can express.
  - Changing the Merkle construction.

A major increment MUST change both the magic prefix and the high
byte of `OndeWitnessProof.version`.

### 6.2 Compatibility expectations

- A v1.x.y verifier MUST verify any v1.a.b file where `(a, b) ≤
  (x, y)` lexicographically.
- A v1.x.y verifier MAY verify a v1.a.b file with `(a, b) > (x, y)`,
  applying the unknown-field rule in §6.4.
- A v1 verifier MUST refuse to verify a v2 file (different magic
  prefix) and MUST report "unsupported major version".

### 6.3 Field number policy

Field numbers are immutable. A field number, once allocated in a
released version, MUST NOT be:

- Reused for a different field name or type.
- Removed from the schema (mark unused fields `reserved` rather
  than reclaiming them).
- Renumbered.

Producers MAY stop populating a field; verifiers MUST tolerate its
absence if it was originally optional, or fail closed if it was
originally required.

### 6.4 Unknown-field handling

Forward compatibility relies on this rule. Verifiers MUST:

- Accept and silently ignore unknown Protobuf fields (Protobuf3's
  default behavior — preserve unknown fields when re-serializing).
- Accept and silently ignore unknown CBOR header keys.
- Accept new `VerificationStatus`, `TimingAssessment`,
  `CausalAssessment`, and `HlcConfidence` enum values, treating
  unknown values conservatively (e.g. unknown `VerificationStatus`
  treated as `PARTIAL`).

CRITICAL: when re-serializing the message of fields 1–8 for
signature verification (§5.3), verifiers MUST preserve unknown
fields exactly as received. If unknown fields are dropped, the
recomputed hash will not match the signed hash. Implementations
SHOULD verify the signature against the original on-disk byte slice
covering fields 1–8 rather than re-serializing — this avoids the
drop-unknowns trap entirely. Both approaches are conformant; the
direct-byte-slice approach is RECOMMENDED.

## 7. Verification procedure

A conforming verifier executes the following deterministic algorithm
on input bytes `B` and a trust set of acceptable producer key
fingerprints `T`. Output is exactly one of `PASS`, `FAIL(reason,
attribution)`, where `attribution` identifies the smallest unit at
which the failure was detected (event index, anchor index, field
name, etc.).

```
1.  Read and check magic: B[0..4) == "OWP1".
    On mismatch: FAIL("bad magic", attribution=file).

2.  Decode CBOR header starting at offset 4. Let cbor_end be the
    first byte after the header.
    On decode error: FAIL("malformed header", attribution=header).

3.  Validate header field set: v == 1, alg == "SHA256",
    ct == "application/onde.witness.v1", len present, h present.
    On mismatch: FAIL("unsupported header", attribution=field name).

4.  Verify file length: len(B) == cbor_end + header.len.
    On mismatch: FAIL("payload length mismatch", attribution=file).

5.  Compute SHA-256 over B[cbor_end..cbor_end+header.len). Compare
    with header.h.
    On mismatch: FAIL("payload hash mismatch", attribution=header.h).

6.  If header.enc == "zstd", decompress payload bytes; otherwise
    use them directly. Decode as OndeWitnessProof.
    On decode error: FAIL("malformed payload", attribution=protobuf).

7.  Validate version: top byte of OndeWitnessProof.version == 1.
    On mismatch: FAIL("unsupported major version", attribution=
                       OndeWitnessProof.version).

8.  Validate producer identity: recompute SHA-256 of DER-encoded
    SubjectPublicKeyInfo from public_key_pem; compare hex with
    key_fingerprint.
    On mismatch: FAIL("producer fingerprint mismatch",
                       attribution=ProducerIdentity).

9.  Validate trust: key_fingerprint ∈ T (or T is the wildcard set).
    On mismatch: FAIL("untrusted producer key",
                       attribution=ProducerIdentity).

10. Recompute schema hashes: for each SchemaEntry, recompute
    SHA-256(proto_bytes) and compare with hash.
    On mismatch: FAIL("schema hash mismatch",
                       attribution=SchemaEntry[i].hash).

11. Validate ChainProof.algorithm == "SHA256".
    On mismatch: FAIL("unsupported chain algorithm",
                       attribution=ChainProof.algorithm).

12. Validate anchor count: len(merkle_paths) ==
    len(anchors) - 1.
    On mismatch: FAIL("anchor/path count mismatch",
                       attribution=ChainProof).

13. For i in 1..len(anchors):
      - If merkle_paths[i-1] is the empty byte string: SKIP
        reconstruction (single-segment full-audit base case per
        SPEC_DECISIONS.md D26 / D43.5; trust signature alone).
      - Otherwise:
          - Validate path length: at least 32 bytes (leaf prefix);
            remaining bytes MUST be a multiple of 33.
            On invalid length: FAIL("malformed sibling path",
                                     attribution=ChainProof.merkle_paths[i-1]).
          - Parse first 32 bytes as the leaf hash; remaining bytes
            as 33-byte sibling steps.
          - Reconstruct via §5.2 algorithm starting from the parsed
            leaf. Compare with anchors[i-1] (= segment_root[i-1]
            under D43.2 R3).
          - On mismatch: FAIL("merkle path does not reconstruct
                                anchor", attribution=anchors[i-1]).

14. Validate that subject.from_hash == anchors[0] and
    subject.to_hash == anchors[-1].
    On mismatch: FAIL("subject endpoints do not match anchor
                       endpoints", attribution=ProofSubject).

15. Reconstruct signed bytes per §5.3 (RECOMMENDED: direct byte
    slice covering fields 1–8 in the on-disk payload).

16. Verify ECDSA P-256 signature proof_signature over the bytes
    from step 15, using public key from public_key_pem.
    On mismatch: FAIL("signature verification failed",
                       attribution=OndeWitnessProof.proof_signature).

17. (D50, v1.1.1) For each event in the chain whose schema_hash equals
    LifecycleSchemaHashes.EXTERNAL_TIME_ANCHOR, perform anchor
    verification:
      - Decode payload as ExternalTimeAnchor proto. On parse error:
        annotate the event with attribution
        external_time_anchor_invalid (code
        EXTERNAL_TIME_ANCHOR_MALFORMED). Continue with the rest.
      - Parse rfc3161_token as a DER-encoded RFC 3161 TimeStampToken
        (CMS SignedData per RFC 3161 §2.4.2). On parse error:
        EXTERNAL_TIME_ANCHOR_MALFORMED.
      - Compare the token's messageImprint.hashedMessage to
        anchored_chain_hash byte-for-byte. On mismatch:
        EXTERNAL_TIME_ANCHOR_HASH_MISMATCH.
      - Locate the TSA signing cert (token-embedded preferred, trust
        store fallback). If none matches a trusted root:
        EXTERNAL_TIME_ANCHOR_UNKNOWN_TSA.
      - Validate the cert's notBefore/notAfter against the token's
        genTime. On out-of-window: EXTERNAL_TIME_ANCHOR_CERT_EXPIRED.
      - Verify the token's CMS signature against the located cert.
        On failure: EXTERNAL_TIME_ANCHOR_INVALID_SIGNATURE.
      - Optionally cross-check genTime against [hlc(parent),
        hlc(next)] under a configurable skew window (default ±5
        minutes). On out-of-window:
        EXTERNAL_TIME_ANCHOR_HLC_INCONSISTENT.

    Anchor failures are EVENT-LEVEL — they annotate the failing
    anchor event with the AttributionCode but do NOT change the
    chain-level PASS/FAIL outcome computed by steps 1..16. The chain
    itself remains PASS for chains whose only failures are anchor
    events; the anchor verdicts are surfaced via the per-event
    extension axis (§7.4 of onde technical spec v3.0). One bad anchor
    invalidates only itself; other anchors are verified independently.

18. PASS.
```

The algorithm is deterministic: identical `B` and `T` always yield
identical outcomes. Verifiers SHOULD report the first failure
encountered, with attribution; verifiers MAY continue and report
multiple failures for diagnostic purposes, but MUST NOT report
`PASS` if any check fails.

**Output presentation modes (v1.1.2 / D53).** The deterministic
PASS / FAIL verdict above is the verifier's normative output. Verifiers
MAY ALSO render the same verification data as an **evidence summary**
intended for non-developer audiences (forensic accountants, attorneys,
auditors, claim investigators). The evidence summary is a presentation-
layer projection of the same fields the verifier already computes
during steps 1–18 — file SHA-256, header verdict, producer key
fingerprint, HLC range, per-axis check results, anchor manifest — and
SHOULD render in HTML and PDF formats. The reference implementations
expose this via the `--summary html|pdf|both` flag on the standalone
`onde-verify` CLI and via the inline panel on the
`verify.aryamind.ma` browser verifier; details are in §7.4 and §7.9 of
the Onde technical specification (v3.1.1+). The evidence-summary mode
does NOT alter the algorithm above; it is an additional surface for
the verifier's existing output. A conforming verifier MAY omit
evidence-summary rendering entirely without affecting conformance.

## 8. Test vectors

Two reference test vectors accompany this specification. They are
described here in full input form so that any implementation can
produce and verify the expected outputs. Conforming implementations
MUST produce the documented PASS/FAIL outcome on these inputs and
SHOULD include them in their automated test suite.

### 8.1 Vector A — minimal passing proof

**Inputs (deterministic):**

- Log identifier: `"vector-a"`.
- Producer ID: `"acme/payments"`.
- Single event covered:
  - HLC: `1`
  - Schema hash: `SHA-256("vector-a-schema-v1")` (32 bytes).
  - Producer key fingerprint: SHA-256 of producer SPKI DER.
  - Payload: ASCII bytes of `"hello"` (5 bytes).
  - `intended_after`: empty.
- Producer key: P-256, generated deterministically from seed
  `"vector-a-seed"` per RFC 6979 (deterministic ECDSA — included
  here so the test vector is reproducible without a pinned key file).
- HLC range: `from_hlc = 0`, `to_hlc = 1`.
- `from_hash`: 32 zero bytes (genesis).
- Header `enc`: `"identity"`.

**Expected derivation steps any implementation MUST reproduce
identically:**

1. `chain_hash_0 = SHA-256(preimage)` where `preimage` is the
   concatenation defined in §5.1 with the inputs above.
2. The Merkle tree has a single leaf, so `anchor[0] = 32 zero bytes`
   (genesis), `anchor[1] = chain_hash_0`, and
   `merkle_paths[0]` is the empty byte string (zero proof steps,
   since a single-leaf tree has root = leaf).
3. `subject.to_hash = chain_hash_0`.
4. `proof_signature = ECDSA-P256-DER(SHA-256(canonical fields 1–8),
   producer_private_key)`, deterministic per RFC 6979.
5. `header.h = SHA-256(payload bytes on disk)`.
6. `header.len = byte length of payload`.

**Expected verification result:** `PASS`.

A reference encoding of this vector lives at
`onde-verify/src/test/resources/vectors/vector_a.owp` once that test
fixture is added in week 5. The fixture is generated by running the
Onde Witness reference producer with the inputs above; any
conforming producer MUST emit a byte-identical file given the same
deterministic key derivation and event content.

### 8.2 Vector B — tampered proof

**Inputs:** same as Vector A.

**Mutation:** flip the lowest-order bit of the byte at offset 4 +
`header.len_field_byte_count` + (offset of `payload` inside the
event encoding) — i.e. mutate the `"h"` of `"hello"` into `"i"`.
This changes the leaf hash, which propagates to the anchor.

**Expected verification result:** `FAIL`, with attribution
`merkle path does not reconstruct anchor` and the anchor index 1.

A second mutation variant flips the last byte of
`proof_signature`. Expected attribution:
`signature verification failed`. Implementations SHOULD test both
variants.

### 8.3 Cross-implementation conformance

When a second independent implementation exists (week 5
deliverable), the reference test vectors `vector_a.owp` and
`vector_b.owp` MUST verify identically across both implementations.
Discrepancies are bugs in this document or in one of the
implementations and require updating the spec or fixing the
implementation before merge.

## 9. Public protocol contract

Three guarantees define this format as a public protocol rather than
an internal serialization detail.

1. **Producer–verifier compatibility.** Any implementation that
   produces a conforming `.owp` file is compatible with any
   conforming verifier. Compatibility is byte-level: the format does
   not depend on producer-side state, encoder identity, or version
   negotiation. Two producers given the same logical inputs MAY
   produce different bytes (different timestamps, different keys),
   but each produced file MUST verify under any conforming verifier.

2. **Self-contained verification.** Verification requires only the
   `.owp` file and a set of acceptable producer public key
   fingerprints. No registry lookup, no service call, no shared
   secrets, no operating-system features beyond a Protobuf3
   runtime, a CBOR codec, SHA-256, and ECDSA P-256.

3. **Determinism.** For a given `(file bytes, trust set)` input,
   verification produces the same `PASS / FAIL(reason, attribution)`
   output every time, on every conforming implementation, on every
   platform.

These three properties are what make the format suitable as a wire
protocol between independent organizations (per Onde Connect, week 7)
and as the long-lived attestation artefact regulators receive (per
spec v2.3 §"Onde Modular Architecture").

## 10. Out of scope

This specification does not cover, and conforming implementations
need not address:

- **Storage**: where `.owp` files live (filesystem, object store,
  CAS, IPFS, etc.) is the consumer's choice.
- **Distribution and PKI**: how producer public keys are published,
  rotated, revoked, or trust-rooted is a separate problem outside
  this format.
- **Presentation**: how verification results are rendered to a human
  (CLI, GUI, audit report) is the consumer's choice. The format
  defines only the deterministic verdict and attribution.
- **Streaming verification**: an `.owp` file is verified as a
  complete unit. Partial-file verification is not defined.
- **Compression algorithms beyond `zstd`**: future versions may add
  encodings; v1.x is `identity` or `zstd` only.
- **Confidentiality**: `.owp` files are integrity-protected, not
  confidentiality-protected. Encryption at rest or in transit is the
  storage layer's responsibility.

## 11. Cross-references

- Onde technical specification v2.3 §T30 — canonical Protobuf3
  schema and design rationale.
- Onde technical specification v2.3 §T31 — analysis-extension
  semantics (`CorroborationIndex`, `CommitmentTimingAnalysis`,
  `CausalLinkAssessment`).
- Onde technical specification v2.3 §T18.5 — segment Merkle tree
  construction inside Onde Store (the source of the leaf hashes
  this format transports).
- Onde technical specification v2.3 §"Onde Modular Architecture" —
  the role of `.owp` as the spine connecting modules.
- `onde-verify/src/main/proto/onde_witness_proof.proto` — canonical
  schema source file.
- `onde-verify/src/main/proto/owp_header.proto` — CBOR header
  documentation source.

## Appendix A. Algorithm identifiers

| Identifier | Meaning                                                |
| ---------- | ------------------------------------------------------ |
| `SHA256`   | SHA-256 per FIPS 180-4. 32-byte digest, raw bytes.     |

Future versions MAY introduce additional identifiers; any unknown
value in `header.alg` or `ChainProof.algorithm` MUST cause v1
verifiers to reject the proof.

## Appendix B. Encoding identifiers

| Identifier  | Meaning                                              |
| ----------- | ---------------------------------------------------- |
| `identity`  | No transformation. `header.h` is over payload bytes. |
| `zstd`      | RFC 8478. `header.h` is over compressed bytes.       |

## Appendix C. Change log

- **1.1.2** (2026-05-09) — §7 verification procedure: added an
  "Output presentation modes" paragraph describing the evidence-
  summary projection (D53) as a legitimate verifier output mode
  alongside the deterministic PASS / FAIL verdict. The
  algorithm itself is unchanged; the new prose is purely a
  forward reference to §7.4 / §7.9 of the Onde technical
  specification (v3.1.1+) where the layered presentation
  architecture is described. No `.owp` wire-format change, no
  verification-semantics change. Cross-implementation
  conformance harness (D-CC) is unaffected. Closes the OWP_SPEC
  commitment of prompt 09.17 Phase 6.
- **1.1.1** (2026-05-09) — §7 verification procedure: added step
  17 (D50) for `ExternalTimeAnchor` event verification (RFC 3161
  TimeStampToken parse + messageImprint match + TSA cert chain
  validation). Anchor failures are EVENT-LEVEL — they annotate
  the failing anchor event but do not change the chain-level
  PASS / FAIL outcome computed by steps 1..16. No wire-format
  change. Closes the OWP_SPEC commitment of prompt 09.14.
- **1.1.0** (2026-05-09) — §3.5 added: multi-party event semantics
  (D49). The `.owp` file format is unchanged at the wire level — the
  multi-party signature list lives with each event, and the OWP
  Merkle anchors cover those event hashes which now incorporate the
  multi-party block per the extended §3.3 preimage. §5.3 updated
  with a new "Single-party vs multi-party scope" subsection
  clarifying the relationship between the OWP envelope's
  `proof_signature` and the per-event multi-party signatures: they
  are orthogonal scopes verified against different keys (witness vs.
  event signers). Minor increment per §6.1: additive semantic
  extension to event interpretation; existing v1.0.x fixtures verify
  byte-identical under v1.1.0 verifiers (D43.5 byte-identity
  preserved end-to-end). Closes the OWP_SPEC commitment of prompt
  09.13 Phase 7.
- **1.0.2** (2026-05-09) — §5.2: documented the multi-segment
  leaf-prefix encoding for non-empty `merkle_paths` entries. Per
  D43.8 (in `onde/docs/SPEC_DECISIONS.md`), a non-empty path entry
  is `[32-byte leaf hash][33-byte sibling step]*` where the leaf is
  the boundary event of segment `i-1`. Empty path entries remain the
  canonical encoding for the single-segment full-audit base case
  (Vector A unchanged). The verifier reconstructs from the parsed
  leaf and compares against `anchors[i-1]` (= `segment_root[i-1]`).
  v1.0.1 fixtures (single-segment) verify byte-identical under
  v1.0.2 verifiers — D43.5 compatibility commitment preserved.
  Native Mode (Onde Store) emits multi-segment proofs when the
  proof range crosses rotation boundaries; External Mode (Onde
  Witness) is single-segment only in v0.1.0 per D43.9.
- **1.0.1** (2026-05-08) — §5.1: corrected preimage algorithm to match
  Onde technical specification v3.0 §3.3 / `HashComputer.preimage()`.
  The v1.0.0 §5.1 algorithm had stale field order (`payload` before
  `intended_after` instead of `intended_after` before `payload`) and a
  self-contradictory "length-implicit, no framing" description that
  did not match the live Java implementation (which embeds 4-byte
  big-endian length prefixes for both `intended_after_total_bytes`
  and `payload_length`). The wire format is unchanged; only the
  documentation prose is corrected. No code, no `.owp` file format
  change, no verifier behaviour change. Resolves finding F-1 from
  09.06 Phase 1 (`onde-verify-python/findings.md`).
- **1.0.0** (2026-05-03) — initial publication, frozen for v1 launch.
  Schema matches Onde technical specification v2.3 §T30 with §T31
  extensions applied to `ContractProof` and `ChainProof`.
