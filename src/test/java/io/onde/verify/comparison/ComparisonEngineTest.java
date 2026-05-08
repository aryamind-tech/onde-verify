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
package io.onde.verify.comparison;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.protobuf.ByteString;
import io.onde.verify.OwpFile;
import io.onde.verify.OwpFileReader;
import io.onde.verify.OwpFixture;
import io.onde.verify.OwpVerifier;
import io.onde.verify.VerificationReport;
import io.onde.verify.spec.OndeWitnessProof;
import java.security.KeyPair;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

/**
 * End-to-end tests for {@link ComparisonEngine} covering the 9 cases in Phase 6.1 of the comparison
 * prompt. Each test builds two synthetic {@code .owp} files via {@link OwpFixture}, parses them,
 * and runs the engine. Per SPEC_DECISIONS.md D30, comparison is proof-level (counts, Merkle root,
 * time window, integrity), so the assertions check those fields rather than per-event indexes.
 */
class ComparisonEngineTest {

    private final ComparisonEngine engine = new ComparisonEngine();

    @Test
    void equivalentStreams_sameProofBytes() throws Exception {
        // Two parsed copies of the same .owp file: identical event_count,
        // identical Merkle root, identical time window. Engine returns
        // EQUIVALENT.
        KeyPair kp = OwpFixture.newKeyPair();
        byte[] leaf = repeated((byte) 0x42);
        OndeWitnessProof proof =
                OwpFixture.buildSignedProof(kp, leaf, "payments", "acme/payments", 100);
        byte[] frame = OwpFixture.frame(proof);

        OwpFile sourceFile = OwpFileReader.parse(frame);
        OwpFile targetFile = OwpFileReader.parse(frame);
        VerificationReport sourceVerify = OwpVerifier.verify(sourceFile);
        VerificationReport targetVerify = OwpVerifier.verify(targetFile);

        ComparisonReport report =
                engine.compare(sourceFile, sourceVerify, targetFile, targetVerify);

        assertEquals(ComparisonResult.EQUIVALENT, report.result());
        assertTrue(report.isEquivalent());
        assertEquals(1, report.sourceEventCount());
        assertEquals(1, report.targetEventCount());
        assertTrue(report.sourceIntegrityVerified());
        assertTrue(report.targetIntegrityVerified());
        assertTrue(report.summary().contains("Equivalent"));
    }

    @Test
    void sourceHasMore_eventCountMismatchOnSourceSide() throws Exception {
        // Source claims event_count = 2, target claims event_count = 1.
        // Both are valid proofs (we generate them with different counts);
        // the engine should report SOURCE_HAS_MORE.
        KeyPair kp = OwpFixture.newKeyPair();
        OwpFile source =
                parseFreshProof(kp, repeated((byte) 0x11), "payments", 100, /* count= */ 2);
        OwpFile target =
                parseFreshProof(kp, repeated((byte) 0x11), "payments", 100, /* count= */ 1);
        ComparisonReport report =
                engine.compare(
                        source, OwpVerifier.verify(source), target, OwpVerifier.verify(target));

        // The proofs have different to_hash because event_count entered the
        // ProofSubject Protobuf encoding (and signing) differently. We
        // built each side with a single-leaf merkle root but a fabricated
        // event_count, so the engine sees a count mismatch + a root match
        // (since both used the same leaf). Either way, SOURCE_HAS_MORE
        // is the expected category.
        assertEquals(ComparisonResult.SOURCE_HAS_MORE, report.result());
        assertEquals(2, report.sourceEventCount());
        assertEquals(1, report.targetEventCount());
        assertTrue(report.summary().contains("Source has more"));
    }

    @Test
    void targetHasMore_eventCountMismatchOnTargetSide() throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        OwpFile source =
                parseFreshProof(kp, repeated((byte) 0x22), "payments", 100, /* count= */ 1);
        OwpFile target =
                parseFreshProof(kp, repeated((byte) 0x22), "payments", 100, /* count= */ 5);
        ComparisonReport report =
                engine.compare(
                        source, OwpVerifier.verify(source), target, OwpVerifier.verify(target));
        assertEquals(ComparisonResult.TARGET_HAS_MORE, report.result());
        assertEquals(1, report.sourceEventCount());
        assertEquals(5, report.targetEventCount());
    }

    @Test
    void eventsDiffer_sameCountDifferentRoot() throws Exception {
        // Same event_count, different Merkle root → EVENTS_DIFFER.
        KeyPair kp = OwpFixture.newKeyPair();
        OwpFile source =
                parseFreshProof(kp, repeated((byte) 0xAA), "payments", 100, /* count= */ 1);
        OwpFile target =
                parseFreshProof(kp, repeated((byte) 0xBB), "payments", 100, /* count= */ 1);
        ComparisonReport report =
                engine.compare(
                        source, OwpVerifier.verify(source), target, OwpVerifier.verify(target));
        assertEquals(ComparisonResult.EVENTS_DIFFER, report.result());
        assertEquals(report.sourceEventCount(), report.targetEventCount());
    }

    @Test
    void orderingViolated_hlcRangeShifted() throws Exception {
        // Same event_count, same Merkle root, but different time windows.
        // Engine reports ORDERING_VIOLATED with one finding describing the
        // window misalignment.
        KeyPair kp = OwpFixture.newKeyPair();
        byte[] leaf = repeated((byte) 0x77);
        OwpFile source = parseFreshProof(kp, leaf, "payments", /* hlc= */ 100, /* count= */ 1);
        OwpFile target = parseFreshProof(kp, leaf, "payments", /* hlc= */ 200, /* count= */ 1);
        ComparisonReport report =
                engine.compare(
                        source, OwpVerifier.verify(source), target, OwpVerifier.verify(target));
        assertEquals(ComparisonResult.ORDERING_VIOLATED, report.result());
        assertEquals(1, report.orderingViolations().size());
    }

    @Test
    void integrityFailed_sourceTampered() throws Exception {
        // Tamper the source signature so OwpVerifier returns FAILED on
        // source. Engine returns INTEGRITY_FAILED before any field-level
        // comparison runs.
        KeyPair kp = OwpFixture.newKeyPair();
        OndeWitnessProof goodProof =
                OwpFixture.buildSignedProof(kp, repeated((byte) 0x33), "payments", "acme", 100);
        byte[] sig = goodProof.getProofSignature().toByteArray();
        sig[sig.length - 1] ^= 0x01;
        OndeWitnessProof tamperedProof =
                goodProof.toBuilder().setProofSignature(ByteString.copyFrom(sig)).build();
        OwpFile sourceFile = OwpFileReader.parse(OwpFixture.frame(tamperedProof));
        OwpFile targetFile = OwpFileReader.parse(OwpFixture.frame(goodProof));

        ComparisonReport report =
                engine.compare(
                        sourceFile,
                        OwpVerifier.verify(sourceFile),
                        targetFile,
                        OwpVerifier.verify(targetFile));
        assertEquals(ComparisonResult.INTEGRITY_FAILED, report.result());
        assertFalse(report.sourceIntegrityVerified());
        assertTrue(report.targetIntegrityVerified());
    }

    @Test
    void multipleIssues_countAndRootMismatch() throws Exception {
        // Source has a different leaf AND a different event_count from
        // target. Two categories of difference → MULTIPLE_ISSUES.
        KeyPair kp = OwpFixture.newKeyPair();
        OwpFile source =
                parseFreshProof(kp, repeated((byte) 0xAA), "payments", 100, /* count= */ 5);
        OwpFile target =
                parseFreshProof(kp, repeated((byte) 0xBB), "payments", 200, /* count= */ 3);
        ComparisonReport report =
                engine.compare(
                        source, OwpVerifier.verify(source), target, OwpVerifier.verify(target));
        assertEquals(ComparisonResult.MULTIPLE_ISSUES, report.result());
        assertEquals(5, report.sourceEventCount());
        assertEquals(3, report.targetEventCount());
        assertTrue(report.summary().contains("Multiple"));
    }

    @Test
    void emptyStreams_zeroEventsBothSides() throws Exception {
        // Both proofs claim event_count = 0 with the same (zeros) Merkle
        // root and the same time window → EQUIVALENT.
        KeyPair kp = OwpFixture.newKeyPair();
        byte[] leaf = repeated((byte) 0x00);
        OwpFile source = parseFreshProof(kp, leaf, "payments", 100, /* count= */ 0);
        OwpFile target = parseFreshProof(kp, leaf, "payments", 100, /* count= */ 0);
        ComparisonReport report =
                engine.compare(
                        source, OwpVerifier.verify(source), target, OwpVerifier.verify(target));
        assertEquals(ComparisonResult.EQUIVALENT, report.result());
        assertEquals(0, report.sourceEventCount());
        assertEquals(0, report.targetEventCount());
    }

    @Test
    void multiPartition_documentedAsOutOfScopeForV1() throws Exception {
        // The v1 .owp schema has a single subject.log (one "partition" in
        // the comparison report). Multi-partition comparison is the v2
        // path noted in D30. This test pins the v1 contract: per-partition
        // stats has exactly one entry keyed by subject.log.
        KeyPair kp = OwpFixture.newKeyPair();
        byte[] leaf = repeated((byte) 0x42);
        OwpFile source = parseFreshProof(kp, leaf, "payments", 100, /* count= */ 1);
        OwpFile target = parseFreshProof(kp, leaf, "payments", 100, /* count= */ 1);
        ComparisonReport report =
                engine.compare(
                        source, OwpVerifier.verify(source), target, OwpVerifier.verify(target));
        assertEquals(1, report.perPartitionStats().size());
        assertEquals(1L, report.perPartitionStats().values().iterator().next().sourceCount());
    }

    // ----- helpers -----

    private static byte[] repeated(byte b) {
        byte[] out = new byte[32];
        Arrays.fill(out, b);
        return out;
    }

    /**
     * Build a signed proof with a fabricated event_count so we can exercise each comparison branch.
     * The Merkle root is the supplied leaf (single-leaf tree). The whole proof is signed afresh
     * with {@code kp}, so it verifies cryptographically even though the event_count is fabricated.
     */
    private static OwpFile parseFreshProof(
            KeyPair kp, byte[] leaf, String log, long hlc, long eventCount) throws Exception {
        OndeWitnessProof base = OwpFixture.buildSignedProof(kp, leaf, log, "acme/" + log, hlc);
        // Override event_count and re-sign so the proof remains valid.
        OndeWitnessProof reBuilt =
                base.toBuilder()
                        .setSubject(base.getSubject().toBuilder().setEventCount(eventCount))
                        .build();
        OndeWitnessProof signed = reSign(reBuilt, kp);
        return OwpFileReader.parse(OwpFixture.frame(signed));
    }

    private static OndeWitnessProof reSign(OndeWitnessProof proof, KeyPair kp) throws Exception {
        OndeWitnessProof unsigned = proof.toBuilder().clearProofSignature().build();
        java.security.Signature s = java.security.Signature.getInstance("SHA256withECDSA");
        s.initSign(kp.getPrivate());
        s.update(unsigned.toByteArray());
        byte[] sig = s.sign();
        return unsigned.toBuilder().setProofSignature(ByteString.copyFrom(sig)).build();
    }
}
