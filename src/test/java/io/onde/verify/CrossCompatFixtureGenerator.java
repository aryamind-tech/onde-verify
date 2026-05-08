/*
 * Copyright (c) 2026 Aryamind SARL
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.onde.verify;

import io.onde.verify.spec.OndeWitnessProof;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

/**
 * Cross-compatibility fixture generator for the Rust/WASM verifier in {@code onde-verify-wasm}. Run
 * on demand by setting {@code ONDE_GENERATE_WASM_FIXTURES=1}; the test then writes a known-good
 * proof and a known-bad proof under {@code ~/projects/onde-verify-wasm/tests/fixtures/} and prints
 * the embedded keypair's PEM-encoded public key (so the Rust test can pin it).
 *
 * <p>The fixtures are deterministic in shape (single-leaf, full-audit) but the keypair is fresh per
 * run; the Rust test does not pin the key, so the fixture rotation is invisible to the cross-compat
 * test.
 *
 * <p>Triggered manually with:
 *
 * <pre>
 *   ONDE_GENERATE_WASM_FIXTURES=1 mvn -pl onde-verify -Dtest=CrossCompatFixtureGenerator test
 * </pre>
 */
class CrossCompatFixtureGenerator {

    @Test
    @EnabledIfEnvironmentVariable(named = "ONDE_GENERATE_WASM_FIXTURES", matches = ".+")
    void generate() throws Exception {
        Path outDir =
                Path.of(
                        System.getProperty("user.home"),
                        "projects",
                        "onde-verify-wasm",
                        "tests",
                        "fixtures");
        Files.createDirectories(outDir);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();

        // Vector A — single-leaf, full-audit. Should verify under the WASM
        // verifier byte-for-byte identically to OwpVerifierTest's vector-A
        // assertion.
        byte[] leaf = OwpFixture.sha256("vector-a-leaf".getBytes());
        OndeWitnessProof good =
                OwpFixture.buildSignedProof(kp, leaf, "vector-a", "acme/payments", 1);
        Files.write(outDir.resolve("vector_a.owp"), OwpFixture.frame(good));

        // Tampered: flip the last byte of proof_signature, re-frame so the
        // CBOR header's payload SHA-256 stays consistent (and the verifier
        // therefore reaches the cryptographic step before failing).
        byte[] sig = good.getProofSignature().toByteArray();
        sig[sig.length - 1] ^= 0x01;
        OndeWitnessProof bad =
                good.toBuilder()
                        .setProofSignature(com.google.protobuf.ByteString.copyFrom(sig))
                        .build();
        Files.write(outDir.resolve("vector_b_signature_tampered.owp"), OwpFixture.frame(bad));

        // Tampered: flip a payload byte inside the protobuf, then DO NOT
        // re-frame — preserves the original header.h, so the verifier fails
        // at the hash step rather than the signature step.
        byte[] frame = OwpFixture.frame(good);
        byte[] flipped = Arrays.copyOf(frame, frame.length);
        flipped[flipped.length - 8] ^= 0x01;
        Files.write(outDir.resolve("vector_b_payload_tampered.owp"), flipped);

        System.out.println("Wrote fixtures to " + outDir);
    }
}
