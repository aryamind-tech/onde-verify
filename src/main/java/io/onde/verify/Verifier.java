package io.onde.verify;

/**
 * Placeholder entry point for the standalone .owp verifier.
 *
 * <p>Scope contract: this class — and this module — must never depend on server-side libraries
 * (RocksDB, gRPC, etcd, Spring, etc). The verifier is the lowest layer of trust in Onde and is
 * intended to be compiled to native and WASM, which only succeeds if its dependency tree stays
 * minimal.
 */
public final class Verifier {
    private Verifier() {}
}
