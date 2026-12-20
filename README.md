> ⚠️ **DECOMMISSIONED 2026-05-15.** Onde was retired as a product line; its
> architectural ideas and byte-identity cross-implementation harness were
> carried forward into [CarveTrace](https://github.com/aryamind-tech/carvetrace).
> This repo is preserved read-only for git-archaeology. No new work.

# Onde Verify

Open-source verification for Onde proofs. Library, CLI, and (post-launch) browser-based
verifier — all Apache 2.0, all infrastructure-free, all the trust anchor for the Onde
ecosystem.

## Quickstart

In your terminal, after building locally with `mvn install`:

```bash
java -jar target/onde-verify-0.1.0-SNAPSHOT-cli.jar your-file.owp
```

In your Java project:

```xml
<dependency>
    <groupId>ma.aryamind.onde</groupId>
    <artifactId>onde-verify</artifactId>
    <version>0.1.0-SNAPSHOT</version>
</dependency>
```

In your browser, post-launch: visit <https://verify.aryamind.ma> and drop a `.owp` file.

> **Maven Central / GitHub Releases binary:** the canonical CLI jar publishes to Maven Central
> and the GitHub Releases page once `0.1.0` ships (gated on the validation gate per
> [`STRATEGY_DECISIONS.md`](https://github.com/aryamind-tech/onde/blob/main/STRATEGY_DECISIONS.md)).
> Until then, build locally with `mvn install` from this repo. The CLI jar is shaded into
> `onde-verify-0.1.0-SNAPSHOT-cli.jar` so it runs as a single self-contained executable.

## Cross-implementation compatibility

Onde ships **three independent verifier implementations** of the same OWP specification,
each serving a different operational role:

| Implementation | Role | Use case |
|---|---|---|
| **`onde-verify`** (Java, this repo) | **Authoritative** for customer scenarios | Full spec including multi-party event signing and full RFC 3161 external time anchor verification (TSA signature + certificate chain validation). Use this verifier for all forensic, audit, regulatory, litigation, and insurance workflows. |
| **`onde-verify-python`** | **Reference** implementation | Equivalent feature set to the Java CLI; serves as the cross-impl conformance enforcer and the porting reference for additional languages. Hand-rolled CBOR + protobuf decoders force a careful reading of the spec. |
| **`onde-verify-wasm`** | **Public demonstration** (browser-deliverable) | Single-segment + multi-segment chain verification with full PASS/FAIL verdicts; multi-party + anchor codec parsing for fixture conformance. Hosted at `verify.aryamind.ma` for public demonstrations. **Not intended for evidence-grade verification** — full RFC 3161 verification is provided by the Java CLI and Python verifier (per spec §7.3). |

All three implementations MUST produce **byte-identical PASS/FAIL outcomes** on
identical `.owp` inputs across the shared fixture corpus in
[`onde-verify-python/tests/corpus/`](https://github.com/aryamind-tech/onde-verify-python/tree/main/tests/corpus)
(28 fixtures: 9 valid + 19 tampered). Cross-implementation divergence is treated as a
release-blocking spec ambiguity and investigated against the
[`OWP_SPECIFICATION.md`](OWP_SPECIFICATION.md) authoritative algorithm — not as a "fix
one verifier" patch.

Cross-impl conformance is enforced via CI on every push:

- Java ↔ Python conformance —
  [`onde-verify-python/.github/workflows/cross-impl-harness.yml`](https://github.com/aryamind-tech/onde-verify-python/blob/main/.github/workflows/cross-impl-harness.yml)
- WASM ↔ corpus conformance —
  [`onde-verify-wasm/.github/workflows/wasm-conformance.yml`](https://github.com/aryamind-tech/onde-verify-wasm/blob/main/.github/workflows/wasm-conformance.yml)

Both must pass for three-way agreement to hold.

**Customers seeking to verify their own `.owp` files independently** should use the Java
CLI (`onde-verify path/to/file.owp`) or the WASM verifier at
[`verify.aryamind.ma`](https://verify.aryamind.ma) (browser-based, no install). The Python
verifier ships as a library at v0.1.0 — embed it in existing Python pipelines via
`pip install onde-verify-python`; a `python -m onde_verify` CLI wrapper is planned for
v0.1.x. Customers building public-facing demonstration UIs MAY embed the WASM verifier
directly via `verify.aryamind.ma` or by self-hosting `onde-verify-wasm`.

See [Onde technical spec §7.3](https://github.com/aryamind-tech/onde/blob/main/docs/onde_technical_spec_v3.0.md)
(verifier roles) and decisions D-CC1 through D-CC4 in
[`SPEC_DECISIONS.md`](https://github.com/aryamind-tech/onde/blob/main/docs/SPEC_DECISIONS.md)
for the architectural framing.

## What this is

Onde Verify checks that `.owp` files are cryptographically valid: correct signatures, intact
hash chain, valid Merkle inclusions, no tampering. Verification is fully local — no upload, no
server, no trust in the verifier provider.

Verification is open source and Apache 2.0 licensed because verifiability that depends on a
vendor remaining operational is not real verifiability. Your `.owp` files remain verifiable
forever using any compatible implementation. Aryamind disappearing from the market does not
invalidate proofs you produced under contract.

The library's runtime dependency budget is fixed and minimal so it can compile to a static
native binary (GraalVM `native-image`) and to WebAssembly:

- `protobuf-java` — payload deserialisation
- `jackson-dataformat-cbor` — `.owp` file header decoding
- `bcprov-jdk18on` — ECDSA P-256 signature verification
- `picocli` — CLI argument parsing (zero transitive deps)

Adding any other runtime dependency requires a hard justification — CI enforces this with a
dependency-tree audit.

## Status

- **Version**: `0.1.0-SNAPSHOT` (publishes as `0.1.0` on Maven Central + GitHub Releases after
  the validation gate)
- **License**: Apache 2.0 — see [LICENSE](LICENSE)
- **Coordinates**: `ma.aryamind.onde:onde-verify:0.1.0-SNAPSHOT`
- **Distribution**:
  - Maven Central jar (`ma.aryamind.onde:onde-verify`) — canonical
  - Shaded CLI jar (`*-cli.jar`) attached as a GitHub Release for non-Java auditors
  - Browser WASM build at `verify.aryamind.ma` (see
    [`onde-verify-wasm`](https://github.com/aryamind-tech/onde-verify-wasm))
- **Java**: 21 minimum

## CLI usage

After `mvn package`, the shaded jar carries an executable manifest:

```bash
java -jar target/onde-verify-0.1.0-SNAPSHOT-cli.jar payments-2026.owp
```

Common flags:

| Flag                   | Purpose                                                                                |
|------------------------|----------------------------------------------------------------------------------------|
| `--public-key <file>`  | Pin a producer key (PEM `SubjectPublicKeyInfo`). Without this flag the verifier extracts the key from the proof's `ProducerIdentity` and accepts any fingerprint. |
| `--verbose`            | Print attribution detail for the failing check.                                        |
| `--json`               | Machine-parseable verification report on stdout.                                       |
| `--strict`             | Exit non-zero on any T31 advisory warning, not just hard verification failures.        |
| `--summary <mode>`     | Emit an evidence summary alongside the verification result. Modes: `none` (default), `html`, `pdf`, `both`. See [Evidence summaries](#evidence-summaries). |
| `--summary-out <path>` | Output path for `--summary`. Required for `pdf` and `both`; optional for `html` (defaults to stdout). |

**Exit codes:** `0` VERIFIED, `1` verification failed, `2` usage error, `3` file error.

## Evidence summaries

The default verifier output is engineered for developers — a structured PASS/FAIL with
per-check attribution. For non-developer audiences (forensic accountants, attorneys,
auditors, claim investigators), `onde-verify` can additionally render an
**evidence summary**: the same verification data laid out as a forensic-grade
document (header with file SHA-256, chain of custody, per-axis cryptographic checks,
event manifest, trust-model statement, verifier metadata).

**For customer deliverables and audit reports, `--summary pdf` is the primary customer-
facing channel; the default text output is engineered for developer/CI workflows.**

```bash
# HTML to stdout (or a file via --summary-out)
java -jar target/onde-verify-0.1.0-SNAPSHOT-cli.jar \
  --summary html --summary-out claim_evidence.html claim.owp

# PDF (requires --summary-out; binary stdout is silent-corruption-prone)
java -jar target/onde-verify-0.1.0-SNAPSHOT-cli.jar \
  --summary pdf --summary-out claim_evidence.pdf claim.owp

# Both: writes claim_evidence.html and claim_evidence.pdf
java -jar target/onde-verify-0.1.0-SNAPSHOT-cli.jar \
  --summary both --summary-out claim_evidence claim.owp
```

The default behaviour (`--summary` omitted, or `--summary none`) is unchanged from
pre-09.17 callers — the summary is emitted alongside, not in place of, the regular
text/JSON output. PDF rendering uses OpenHTMLToPDF with a PDFBox backend; pure Java,
no native dependencies. The same HTML is rendered inline by the
[`verify.aryamind.ma`](https://verify.aryamind.ma) browser verifier so the in-browser
"Save as PDF" output is layout-consistent with `--summary pdf`.

For multi-file evidence packages (case reference + custodian + chain-of-custody
manifest + custodian signing), see the proprietary `onde evidence-package` command in
[onde-cli](https://github.com/aryamind-tech/onde-cli).

## Migration verification

The `io.onde.verify.comparison` package compares two `.owp` streams to verify equivalence —
useful when proving data moved cleanly from a legacy source system to a target (cloud) system.
Deploy two Onde Witness instances (one per system), have each emit `.owp` files, then run the
comparison.

At v0.1.0 the comparison is available as a **Java API** for embedding into custom migration
tooling; a `compare` CLI subcommand is planned for v0.1.x.

```java
import io.onde.verify.comparison.ComparisonEngine;
import io.onde.verify.comparison.ComparisonReport;

ComparisonEngine engine = new ComparisonEngine();
ComparisonReport report = engine.compare(sourceOwp, targetOwp);
```

The v1 comparison is proof-level (per `SPEC_DECISIONS.md` D30): event counts, Merkle-root
agreement, time-window alignment, and the cryptographic integrity of each side independently.
Per-event leaf comparison ships in v2 once the schema carries leaves inline. The full
operational recipe lives at
[`onde/docs/playbooks/migration-verification.md`](https://github.com/aryamind-tech/onde/blob/main/docs/playbooks/migration-verification.md).

## Specification

The canonical `.owp` Protobuf schema is `src/main/proto/onde_witness_proof.proto`. It is
reproduced verbatim from section T30 of the Onde technical specification, with T31 analysis
extensions (`CommitmentTimingAnalysis`, `CausalLink`) attached to `ContractProof` and
`ChainProof` respectively. The on-disk file format wraps that payload in a CBOR header
described by `owp_header.proto`.

Field numbers in the published schema are frozen. New fields take new numbers; existing ones
never get reused or renumbered.

## License

Apache License 2.0 — see [LICENSE](LICENSE). The artefact is signed with the Aryamind release
key (fingerprint published in
[`onde-protocol/docs/release-gpg-key.md`](https://github.com/aryamind-tech/onde-protocol/blob/main/docs/release-gpg-key.md)).

---

## For contributors

### Build

```bash
mvn clean verify
```

Requires JDK 21 and Maven 3.9+. `protoc` is downloaded by the `protoc-jar-maven-plugin`; you
do not need a system install. The build depends on `ma.aryamind.onde:onde-protocol` —
build that first with `cd ../onde-protocol && mvn install` if working from a fresh clone.

To audit the runtime dependency tree (it must stay minimal):

```bash
mvn dependency:tree
```

### Native image

`OndeVerifyCli` is designed to compile to a static native binary under GraalVM. With a
GraalVM 21+ JDK on the path:

```bash
mvn package
native-image \
  --no-fallback \
  -jar target/onde-verify-0.1.0-SNAPSHOT-cli.jar \
  -H:Name=onde-verify \
  -H:IncludeResources=".*\\.proto$" \
  --initialize-at-build-time=org.bouncycastle
./onde-verify file.owp
```

The resulting binary runs without a JVM. Reachability metadata for protobuf and BouncyCastle
is the only configuration required; picocli emits its own at compile time when
`picocli-codegen` is on the annotation-processor path.

### WASM

The WebAssembly build lives in
[`onde-verify-wasm`](https://github.com/aryamind-tech/onde-verify-wasm) — a sibling Apache
2.0 module that consumes this verifier and ships it as the in-browser experience at
`verify.aryamind.ma`.

### Release

The Maven Central release pipeline lives in `.github/workflows/release.yml` and lies dormant
until a `v*` tag is pushed. The first publication is `v0.1.0-RC1` after the validation gate
passes. Setup details: [`onde/docs/maven-central-setup.md`](https://github.com/aryamind-tech/onde/blob/main/docs/maven-central-setup.md).
