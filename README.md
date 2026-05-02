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

Adding any other runtime dependency requires a hard justification, since
the verifier is intended to be compiled to native and WASM. CI enforces
this with a dependency-tree audit; see `.github/workflows/ci.yml`.

For proof generation from external event sources, see
[Onde Witness](https://github.com/aryamind-tech/onde-witness). For the
full producer-owned event store, see Onde Store.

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

## License

Apache 2.0 — see [LICENSE](LICENSE).
