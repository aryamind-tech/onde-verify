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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.onde.verify.spec.OndeWitnessProof;
import java.security.KeyPair;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

/**
 * End-to-end tests for {@link OwpFileReader} + {@link OwpVerifier}: build a known-good {@code .owp}
 * via {@link OwpFixture}, verify it, then run a battery of tamper variants, each pinpointing the
 * attribution that should fail. Includes the OWP_SPECIFICATION §8 vectors (single-leaf vector A and
 * a tampered variant matching vector B).
 */
class OwpVerifierTest {

    @Test
    void roundTripVerifiesUnderEmbeddedKey() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        byte[] leaf = repeated((byte) 0x42);
        OndeWitnessProof proof = OwpFixture.buildSignedProof(kp, leaf, "test", "test/producer", 5);
        byte[] file = OwpFixture.frame(proof);

        OwpFile parsed = OwpFileReader.parse(file);
        VerificationReport report = OwpVerifier.verify(parsed);

        assertEquals(VerificationReport.Result.VERIFIED, report.result());
        assertEquals(VerificationReport.CheckStatus.PASS, report.checks().get("signature"));
        assertEquals(VerificationReport.CheckStatus.PASS, report.checks().get("chain_integrity"));
        assertEquals(VerificationReport.CheckStatus.PASS, report.checks().get("merkle_inclusion"));
        assertEquals(VerificationReport.CheckStatus.PASS, report.checks().get("schema_references"));
        assertEquals(1, report.eventsVerified());
    }

    /** OWP_SPECIFICATION §8.1 — Vector A: single-leaf full-audit proof verifies. */
    @Test
    void vectorAOwpSpecSingleLeaf() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        byte[] leaf = OwpFixture.sha256("vector-a-leaf".getBytes());
        OndeWitnessProof proof =
                OwpFixture.buildSignedProof(kp, leaf, "vector-a", "acme/payments", 1);
        byte[] file = OwpFixture.frame(proof);

        OwpFile parsed = OwpFileReader.parse(file);
        VerificationReport report = OwpVerifier.verify(parsed);
        assertEquals(VerificationReport.Result.VERIFIED, report.result());
    }

    /** OWP_SPECIFICATION §8.2 — Vector B: tampering a payload byte breaks the SHA-256 in header. */
    @Test
    void vectorBOwpSpecTamperedPayloadBreaksHeaderHash() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        byte[] leaf = OwpFixture.sha256("vector-b-leaf".getBytes());
        OndeWitnessProof proof =
                OwpFixture.buildSignedProof(kp, leaf, "vector-b", "acme/payments", 1);
        byte[] file = OwpFixture.frame(proof);

        // Mutate a byte well into the protobuf payload (past the magic + cbor header).
        byte[] tampered = file.clone();
        int target = tampered.length - 8;
        tampered[target] ^= 0x01;

        // The header.h SHA-256 check must catch this before any cryptographic step runs.
        OwpParseException thrown = catchParse(tampered);
        assertNotNull(thrown);
        assertEquals("header.h", thrown.attribution());
    }

    @Test
    void tamperedSignatureFails() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        byte[] leaf = repeated((byte) 0x11);
        OndeWitnessProof proof = OwpFixture.buildSignedProof(kp, leaf, "tamper", "x", 7);
        // Flip the last byte of the signature, then re-frame so the file's header SHA-256
        // matches the new (tampered) payload — this isolates the cryptographic check.
        OndeWitnessProof tamperedSignatureProof = mutateSignatureLastByte(proof);
        byte[] file = OwpFixture.frame(tamperedSignatureProof);

        OwpFile parsed = OwpFileReader.parse(file);
        VerificationReport report = OwpVerifier.verify(parsed);
        assertEquals(VerificationReport.Result.FAILED, report.result());
        assertNotNull(report.failure());
        assertEquals("signature", report.failure().check());
        assertEquals("OndeWitnessProof.proof_signature", report.failure().attribution());
    }

    @Test
    void tamperedSubjectToHashBreaksChainIntegrity() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        byte[] leaf = repeated((byte) 0x22);
        OndeWitnessProof proof = OwpFixture.buildSignedProof(kp, leaf, "tamper", "x", 9);
        // Mutate subject.to_hash so it no longer matches anchors[-1]. We rebuild with a
        // different to_hash — the signature was over the original subject, so the chain check
        // catches the mismatch (and the signature also no longer matches afterwards, but the
        // chain check runs first and reports its attribution).
        byte[] otherRoot = repeated((byte) 0x55);
        OndeWitnessProof mutated =
                proof.toBuilder()
                        .setSubject(
                                proof.getSubject().toBuilder()
                                        .setToHash(
                                                com.google.protobuf.ByteString.copyFrom(otherRoot)))
                        .build();
        byte[] file = OwpFixture.frame(mutated);

        OwpFile parsed = OwpFileReader.parse(file);
        VerificationReport report = OwpVerifier.verify(parsed);
        assertEquals(VerificationReport.Result.FAILED, report.result());
        assertEquals("chain_integrity", report.failure().check());
        assertEquals("ProofSubject.to_hash", report.failure().attribution());
    }

    @Test
    void tamperedFingerprintFailsProducerIdentity() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        byte[] leaf = repeated((byte) 0x33);
        OndeWitnessProof proof = OwpFixture.buildSignedProof(kp, leaf, "tamper", "x", 11);
        // Build a proof where key_fingerprint is wrong — the verifier recomputes it from the
        // embedded SPKI and rejects mismatch.
        OndeWitnessProof mutated =
                proof.toBuilder()
                        .setProducer(
                                proof.getProducer().toBuilder().setKeyFingerprint("00".repeat(32)))
                        .build();
        byte[] file = OwpFixture.frame(mutated);

        OwpFile parsed = OwpFileReader.parse(file);
        VerificationReport report = OwpVerifier.verify(parsed);
        // F-4(a): public Result is 2-state (VERIFIED/FAILED). Pre-collapse this surfaced as ERROR
        // because producer_identity is a structural pre-flight check, not a crypto check —
        // attribution preserves the distinction.
        assertEquals(VerificationReport.Result.FAILED, report.result());
        assertEquals("producer_identity", report.failure().check());
        assertEquals("ProducerIdentity.key_fingerprint", report.failure().attribution());
    }

    @Test
    void unknownTrustedFingerprintRejectsOtherwiseValidProof() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        byte[] leaf = repeated((byte) 0x44);
        OndeWitnessProof proof = OwpFixture.buildSignedProof(kp, leaf, "trust", "x", 13);
        byte[] file = OwpFixture.frame(proof);

        OwpFile parsed = OwpFileReader.parse(file);
        // Pin a trust set that does NOT contain the producer's fingerprint.
        VerificationReport report =
                OwpVerifier.verify(parsed, null, java.util.Set.of("00".repeat(32)));
        // F-4(a): trust-set rejection collapses to FAILED; check() identifies the axis.
        assertEquals(VerificationReport.Result.FAILED, report.result());
        assertEquals("producer_identity", report.failure().check());
    }

    @Test
    void badMagicTriggersParseFailureAtFileScope() {
        byte[] notOwp = new byte[] {0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03};
        OwpParseException ex = catchParse(notOwp);
        assertNotNull(ex);
        assertEquals("file", ex.attribution());
        assertTrue(ex.getMessage().contains("bad magic"));
    }

    @Test
    void truncatedFileTriggersParseFailureAtFileScope() {
        OwpParseException ex = catchParse(new byte[] {0x4F, 0x57});
        assertNotNull(ex);
        assertEquals("file", ex.attribution());
    }

    @Test
    void pinnedKeyOverridesEmbeddedKey() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        byte[] leaf = repeated((byte) 0x55);
        OndeWitnessProof proof = OwpFixture.buildSignedProof(kp, leaf, "pin", "x", 17);
        byte[] file = OwpFixture.frame(proof);

        OwpFile parsed = OwpFileReader.parse(file);
        // Pin the same key — verification still succeeds (and the pin path is exercised).
        VerificationReport report = OwpVerifier.verify(parsed, kp.getPublic(), null);
        assertEquals(VerificationReport.Result.VERIFIED, report.result());
    }

    @Test
    void warningsListIsEmptyWhenNoCausalLinks() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        OndeWitnessProof proof =
                OwpFixture.buildSignedProof(kp, repeated((byte) 0x66), "ok", "x", 19);
        OwpFile parsed = OwpFileReader.parse(OwpFixture.frame(proof));
        VerificationReport report = OwpVerifier.verify(parsed);
        assertEquals(VerificationReport.Result.VERIFIED, report.result());
        assertTrue(report.warnings().isEmpty());
    }

    @Test
    void chainAlgorithmRejectsNonSha256() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        byte[] leaf = repeated((byte) 0x77);
        OndeWitnessProof proof = OwpFixture.buildSignedProof(kp, leaf, "alg", "x", 21);
        OndeWitnessProof mutated =
                proof.toBuilder()
                        .setChainProof(proof.getChainProof().toBuilder().setAlgorithm("BLAKE3"))
                        .build();
        OwpFile parsed = OwpFileReader.parse(OwpFixture.frame(mutated));
        VerificationReport report = OwpVerifier.verify(parsed);
        assertEquals(VerificationReport.Result.FAILED, report.result());
        assertEquals("chain_integrity", report.failure().check());
    }

    @Test
    void anchorPathCountMismatchFailsChainIntegrity() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        OndeWitnessProof proof =
                OwpFixture.buildSignedProof(kp, repeated((byte) 0x88), "anchor", "x", 23);
        // Mutate to add an extra anchor without an extra path.
        OndeWitnessProof mutated =
                proof.toBuilder()
                        .setChainProof(
                                proof.getChainProof().toBuilder()
                                        .addAnchors(
                                                com.google.protobuf.ByteString.copyFrom(
                                                        repeated((byte) 0x99))))
                        .build();
        OwpFile parsed = OwpFileReader.parse(OwpFixture.frame(mutated));
        VerificationReport report = OwpVerifier.verify(parsed);
        assertEquals(VerificationReport.Result.FAILED, report.result());
        assertEquals("chain_integrity", report.failure().check());
    }

    // ----- D43.8 multi-segment tests -----

    /**
     * D43.8 / D43.5 — a 1-segment build of buildMultiSegmentSignedProof should produce the same
     * shape as the legacy single-segment encoding (anchors=[genesis, root], paths=[empty]).
     */
    @Test
    void multiSegmentSingleSegmentDegeneratesToLegacyShape() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        OndeWitnessProof proof =
                OwpFixture.buildMultiSegmentSignedProof(
                        kp, /* segmentCount= */ 1, /* leavesPerSegment= */ 4, "ms", "ms/p", 11);
        OwpFile parsed = OwpFileReader.parse(OwpFixture.frame(proof));
        VerificationReport report = OwpVerifier.verify(parsed);
        assertEquals(VerificationReport.Result.VERIFIED, report.result());
        assertEquals(2, proof.getChainProof().getAnchorsCount());
        assertEquals(1, proof.getChainProof().getMerklePathsCount());
        assertTrue(
                proof.getChainProof().getMerklePaths(0).isEmpty(),
                "single-segment path must remain empty (D43.5 compatibility)");
    }

    /**
     * D43.8 — a 2-segment build emits anchors=[genesis, root_0, root_1] with merkle_paths[0]
     * non-empty (boundary event of segment 0 + inclusion path) and merkle_paths[1] empty.
     */
    @Test
    void multiSegmentTwoSegmentVerifiesWithLeafPrefixedPath() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        OndeWitnessProof proof =
                OwpFixture.buildMultiSegmentSignedProof(kp, 2, 5, "ms", "ms/p", 12);
        assertEquals(3, proof.getChainProof().getAnchorsCount());
        assertEquals(2, proof.getChainProof().getMerklePathsCount());
        byte[] firstPath = proof.getChainProof().getMerklePaths(0).toByteArray();
        byte[] secondPath = proof.getChainProof().getMerklePaths(1).toByteArray();
        assertTrue(firstPath.length >= 32, "first path must contain at least the leaf prefix");
        assertEquals(0, secondPath.length, "last segment's path must be empty (full-audit)");

        OwpFile parsed = OwpFileReader.parse(OwpFixture.frame(proof));
        VerificationReport report = OwpVerifier.verify(parsed);
        assertEquals(VerificationReport.Result.VERIFIED, report.result());
        assertEquals(VerificationReport.CheckStatus.PASS, report.checks().get("merkle_inclusion"));
    }

    /** D43.8 — 3- and 5-segment proofs verify cleanly (more boundary events to cross). */
    @Test
    void multiSegmentThreeAndFiveSegmentVerify() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        for (int segCount : new int[] {3, 5}) {
            OndeWitnessProof proof =
                    OwpFixture.buildMultiSegmentSignedProof(kp, segCount, 7, "ms", "ms/p", 13);
            assertEquals(segCount + 1, proof.getChainProof().getAnchorsCount());
            assertEquals(segCount, proof.getChainProof().getMerklePathsCount());
            OwpFile parsed = OwpFileReader.parse(OwpFixture.frame(proof));
            VerificationReport report = OwpVerifier.verify(parsed);
            assertEquals(
                    VerificationReport.Result.VERIFIED,
                    report.result(),
                    "segCount=" + segCount + " must verify");
        }
    }

    /**
     * D43.8 — flipping a byte inside the leaf prefix of a multi-segment path must FAIL with
     * merkle_inclusion. The leaf no longer matches its sibling path's root.
     */
    @Test
    void multiSegmentTamperedLeafFailsAtMerkleReconstruct() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        OndeWitnessProof proof =
                OwpFixture.buildMultiSegmentSignedProof(kp, 2, 5, "ms", "ms/p", 14);
        // Flip a byte in merkle_paths[0]'s leaf prefix (first 32 bytes).
        byte[] tamperedPath = proof.getChainProof().getMerklePaths(0).toByteArray();
        tamperedPath[3] ^= (byte) 0xFF;
        OndeWitnessProof tampered =
                proof.toBuilder()
                        .setChainProof(
                                proof.getChainProof().toBuilder()
                                        .setMerklePaths(
                                                0,
                                                com.google.protobuf.ByteString.copyFrom(
                                                        tamperedPath))
                                        .build())
                        .build();
        OwpFile parsed = OwpFileReader.parse(OwpFixture.frame(tampered));
        VerificationReport report = OwpVerifier.verify(parsed);
        assertEquals(VerificationReport.Result.FAILED, report.result());
        assertEquals("merkle_inclusion", report.failure().check());
    }

    /** D43.8 — flipping a byte inside the SIBLING portion of a multi-segment path must FAIL. */
    @Test
    void multiSegmentTamperedSiblingFailsAtMerkleReconstruct() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        OndeWitnessProof proof =
                OwpFixture.buildMultiSegmentSignedProof(kp, 2, 5, "ms", "ms/p", 15);
        // Flip a byte well inside the steps portion (index 32 + 5 = 37, inside the first sibling).
        byte[] tamperedPath = proof.getChainProof().getMerklePaths(0).toByteArray();
        assertTrue(tamperedPath.length > 37, "path must have at least one sibling step");
        tamperedPath[37] ^= (byte) 0xFF;
        OndeWitnessProof tampered =
                proof.toBuilder()
                        .setChainProof(
                                proof.getChainProof().toBuilder()
                                        .setMerklePaths(
                                                0,
                                                com.google.protobuf.ByteString.copyFrom(
                                                        tamperedPath))
                                        .build())
                        .build();
        OwpFile parsed = OwpFileReader.parse(OwpFixture.frame(tampered));
        VerificationReport report = OwpVerifier.verify(parsed);
        assertEquals(VerificationReport.Result.FAILED, report.result());
        assertEquals("merkle_inclusion", report.failure().check());
    }

    /**
     * D43.8 — a path shorter than 32 bytes (truncated leaf prefix) must FAIL with the malformed-
     * path attribution rather than silently passing.
     */
    @Test
    void multiSegmentTruncatedLeafPrefixFailsAtMalformedPath() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        OndeWitnessProof proof =
                OwpFixture.buildMultiSegmentSignedProof(kp, 2, 5, "ms", "ms/p", 16);
        byte[] tamperedPath = proof.getChainProof().getMerklePaths(0).toByteArray();
        byte[] truncated = Arrays.copyOf(tamperedPath, 16); // half the leaf prefix
        OndeWitnessProof tampered =
                proof.toBuilder()
                        .setChainProof(
                                proof.getChainProof().toBuilder()
                                        .setMerklePaths(
                                                0,
                                                com.google.protobuf.ByteString.copyFrom(truncated))
                                        .build())
                        .build();
        OwpFile parsed = OwpFileReader.parse(OwpFixture.frame(tampered));
        VerificationReport report = OwpVerifier.verify(parsed);
        assertEquals(VerificationReport.Result.FAILED, report.result());
        assertEquals("merkle_inclusion", report.failure().check());
        assertTrue(
                report.failure().reason().contains("shorter than the 32-byte leaf prefix"),
                "reason: " + report.failure().reason());
    }

    // ----- helpers -----

    private static byte[] repeated(byte b) {
        byte[] out = new byte[32];
        Arrays.fill(out, b);
        return out;
    }

    private static OwpParseException catchParse(byte[] bytes) {
        try {
            OwpFileReader.parse(bytes);
            return null;
        } catch (OwpParseException e) {
            return e;
        }
    }

    private static OndeWitnessProof mutateSignatureLastByte(OndeWitnessProof proof) {
        byte[] sig = proof.getProofSignature().toByteArray();
        assertFalse(sig.length == 0, "signature must not be empty");
        sig[sig.length - 1] ^= 0x01;
        return proof.toBuilder()
                .setProofSignature(com.google.protobuf.ByteString.copyFrom(sig))
                .build();
    }
}
