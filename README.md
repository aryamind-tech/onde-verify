# Onde Verify

Standalone verification library for the Onde Witness Proof (`.owp`) file
format.

## Status

v1 launch. Apache 2.0 licensed — verifiability must be universal.

## What it does

- Parses `.owp` files (CBOR header + Protobuf payload).
- Verifies chain integrity (hash chain validation).
- Verifies signatures (ECDSA P-256).
- Verifies Merkle proofs.
- Returns clear verification results.

## What it does NOT do

- Generate `.owp` files. Use [Onde Witness](https://github.com/aryamind-tech/onde-witness)
  for that.
- Store events. Use Onde Store for that.
- Run as a service. This is a library; embed it in any Java application,
  or use it through the `onde-cli` tool.

## Usage

Maven coordinates:

```xml
<dependency>
    <groupId>io.onde</groupId>
    <artifactId>onde-verify</artifactId>
    <version>0.1.0-SNAPSHOT</version>
</dependency>
```

Embedding from Java (skeleton — full API lands in subsequent prompts):

```java
import io.onde.verify.Verifier;

// var result = Verifier.verify(Files.readAllBytes(Paths.get("proof.owp")));
// if (result.allVerified()) { ... }
```

## Architecture

This library has no infrastructure dependencies. It contains no server
code, no Kafka consumers, no service infrastructure — only verification
primitives and the canonical schema needed to parse a `.owp` file.

The runtime dependency budget is fixed:

- `protobuf-java` — payload deserialisation.
- `jackson-dataformat-cbor` — file header decoding.
- `bcprov-jdk18on` — ECDSA P-256 signature verification.
- `picocli` — `onde-verify` CLI argument parsing (zero transitive deps).

Adding any other runtime dependency requires a hard justification, since
the verifier is intended to be compiled to native and WASM. CI enforces
this with a dependency-tree audit; see `.github/workflows/ci.yml`.

For proof generation from external event sources, see
[Onde Witness](https://github.com/aryamind-tech/onde-witness). For the
full producer-owned event store, see Onde Store.

## Migration verification

The `io.onde.verify.comparison` package compares two `.owp` streams to
verify equivalence — useful when proving data moved cleanly from a
legacy source system to a target (cloud) system. Deploy two Onde Witness
instances (one per system), have each emit `.owp` files, then run the
comparison.

```java
import io.onde.verify.comparison.ComparisonEngine;
import io.onde.verify.comparison.ComparisonReport;

ComparisonEngine engine = new ComparisonEngine();
ComparisonReport report = engine.compare(sourceOwp, targetOwp);
if (report.isEquivalent()) {
    System.out.println("Migration verified: " + report.summary());
} else {
    System.err.println("Issues found: " + report.summary());
}
```

Or via the CLI:

```bash
onde compare --source source.owp --target target.owp --report report.json
```

The v1 comparison is proof-level (per `SPEC_DECISIONS.md` D30): event
counts, Merkle root agreement, time-window alignment, and the
cryptographic integrity of each side independently. Per-event leaf
comparison ships in v2 once the schema carries leaves inline. See the
playbook at
`onde/docs/playbooks/migration-verification.md` for the operational
recipe and sales motion.

## Specification

The canonical `.owp` Protobuf schema is `src/main/proto/onde_witness_proof.proto`.
It is reproduced verbatim from section T30 of the Onde technical
specification, with the T31 analysis extensions
(`CommitmentTimingAnalysis`, `CausalLink`) attached to `ContractProof` and
`ChainProof` respectively. The on-disk file format wraps that payload in
a CBOR header described by `owp_header.proto`.

Field numbers in the published schema are frozen. New fields take new
numbers; existing ones never get reused or renumbered.

## Build

```
mvn clean verify
```

Requires JDK 21 and Maven 3.9+. `protoc` is downloaded by the
`protoc-jar-maven-plugin`; you do not need a system install.

To audit the runtime dependency tree (it must stay minimal):

```
mvn dependency:tree
```

## CLI usage

`onde-verify` is the standalone verifier entry point. After
`mvn package`, the jar in `target/` carries an executable manifest:

```
java -jar target/onde-verify-0.1.0-SNAPSHOT.jar payments-2026.owp
```

Flags:

- `--public-key <file>` — pin a producer key (PEM SubjectPublicKeyInfo).
  Without this flag, the verifier extracts the key from the proof's
  `ProducerIdentity` and accepts any fingerprint.
- `--verbose` — print attribution detail for the failing check.
- `--json` — machine-parseable verification report on stdout.
- `--strict` — exit non-zero on any T31 advisory warning.

Exit codes: `0` VERIFIED, `1` verification failed, `2` usage error,
`3` file error.

## Native image

`OndeVerifyCli` is designed to compile to a static native binary
under GraalVM. With a GraalVM 21+ JDK on the path:

```
mvn package
native-image \
  --no-fallback \
  -jar target/onde-verify-0.1.0-SNAPSHOT.jar \
  -H:Name=onde-verify \
  -H:IncludeResources=".*\\.proto$" \
  --initialize-at-build-time=org.bouncycastle
./onde-verify file.owp
```

The resulting binary runs without a JVM. Reachability metadata for
protobuf and BouncyCastle is the only configuration required; picocli
emits its own at compile time when `picocli-codegen` is on the
annotation-processor path. WASM compilation lands in prompt 05.05.

## License

Apache 2.0 — see [LICENSE](LICENSE).
