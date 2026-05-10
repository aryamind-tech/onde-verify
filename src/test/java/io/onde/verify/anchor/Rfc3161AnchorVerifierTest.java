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
package io.onde.verify.anchor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.onde.protocol.lifecycle.ExternalTimeAnchorCodec;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;

/**
 * Tests for {@link Rfc3161AnchorVerifier} per D50.4 acceptance criteria:
 *
 * <ul>
 *   <li>valid anchor passes
 *   <li>expired TSA cert fails
 *   <li>hash mismatch fails
 *   <li>malformed token fails
 *   <li>HLC consistency window enforced
 * </ul>
 *
 * <p>Tokens are produced by {@link TestTsa} (an in-process Bouncy-Castle-backed TSA) so the tests
 * are hermetic — no network, no real TSA dependency. The integration code under test is the same
 * code path that would parse a token from DigiCert / FreeTSA / a customer TSA; only the cert chain
 * anchoring differs.
 *
 * <p>Manual verification recipe against a real TSA (FreeTSA) is documented in EXECUTION_NOTES.md.
 */
class Rfc3161AnchorVerifierTest {

    @Test
    void validAnchorPasses() throws Exception {
        TestTsa tsa = TestTsa.create();
        TsaTrustStore trust = TsaTrustStore.empty().addCertificate(tsa.cert());
        Rfc3161AnchorVerifier verifier = new Rfc3161AnchorVerifier(trust);

        byte[] chainHead = sha256("chain-head-bytes-for-test".getBytes());
        byte[] token = tsa.tokenFor(chainHead);
        byte[] payload = ExternalTimeAnchorCodec.encode(chainHead, token, "Test TSA", 12345L);

        AnchorVerificationResult r = verifier.verify(payload);
        assertTrue(r.verified(), "expected verified, got " + r);
        AnchorVerificationResult.Verified v =
                assertInstanceOf(AnchorVerificationResult.Verified.class, r);
        assertEquals("Test TSA", v.tsaIdentity());
        assertEquals(tsa.genTime(), v.genTime());
    }

    @Test
    void hashMismatchFails() throws Exception {
        TestTsa tsa = TestTsa.create();
        TsaTrustStore trust = TsaTrustStore.empty().addCertificate(tsa.cert());
        Rfc3161AnchorVerifier verifier = new Rfc3161AnchorVerifier(trust);

        byte[] realHash = sha256("real-chain-head".getBytes());
        byte[] differentHash = sha256("different-chain-head".getBytes());
        // TSA timestamps the REAL hash, but the anchor claims a DIFFERENT hash.
        byte[] token = tsa.tokenFor(realHash);
        byte[] payload = ExternalTimeAnchorCodec.encode(differentHash, token, "Test TSA", 1L);

        AnchorVerificationResult r = verifier.verify(payload);
        assertFalse(r.verified());
        AnchorVerificationResult.Failed f =
                assertInstanceOf(AnchorVerificationResult.Failed.class, r);
        assertEquals(
                AnchorVerificationResult.AttributionCode.EXTERNAL_TIME_ANCHOR_HASH_MISMATCH,
                f.code());
    }

    @Test
    void malformedTokenFails() throws Exception {
        TsaTrustStore trust = TsaTrustStore.empty();
        Rfc3161AnchorVerifier verifier = new Rfc3161AnchorVerifier(trust);

        byte[] chainHead = sha256("anything".getBytes());
        byte[] junkToken = new byte[] {0x30, 0x05, 0x00, 0x01, 0x02, 0x03}; // not a valid CMS
        byte[] payload = ExternalTimeAnchorCodec.encode(chainHead, junkToken, "Bogus TSA", 1L);

        AnchorVerificationResult r = verifier.verify(payload);
        assertFalse(r.verified());
        AnchorVerificationResult.Failed f =
                assertInstanceOf(AnchorVerificationResult.Failed.class, r);
        assertEquals(
                AnchorVerificationResult.AttributionCode.EXTERNAL_TIME_ANCHOR_MALFORMED, f.code());
    }

    @Test
    void garbagePayloadFails() {
        TsaTrustStore trust = TsaTrustStore.empty();
        Rfc3161AnchorVerifier verifier = new Rfc3161AnchorVerifier(trust);
        byte[] junkPayload = new byte[] {(byte) 0xff, (byte) 0xff, (byte) 0xff};
        AnchorVerificationResult r = verifier.verify(junkPayload);
        assertFalse(r.verified());
        AnchorVerificationResult.Failed f =
                assertInstanceOf(AnchorVerificationResult.Failed.class, r);
        assertEquals(
                AnchorVerificationResult.AttributionCode.EXTERNAL_TIME_ANCHOR_MALFORMED, f.code());
    }

    @Test
    void expiredTsaCertFails() throws Exception {
        TestTsa expiredTsa = TestTsa.createExpired();
        TsaTrustStore trust = TsaTrustStore.empty().addCertificate(expiredTsa.cert());
        Rfc3161AnchorVerifier verifier = new Rfc3161AnchorVerifier(trust);

        byte[] chainHead = sha256("chain".getBytes());
        byte[] token = expiredTsa.tokenFor(chainHead);
        byte[] payload = ExternalTimeAnchorCodec.encode(chainHead, token, "Expired Test TSA", 1L);

        AnchorVerificationResult r = verifier.verify(payload);
        assertFalse(r.verified());
        AnchorVerificationResult.Failed f =
                assertInstanceOf(AnchorVerificationResult.Failed.class, r);
        assertEquals(
                AnchorVerificationResult.AttributionCode.EXTERNAL_TIME_ANCHOR_CERT_EXPIRED,
                f.code());
    }

    @Test
    void unknownTsaFails() throws Exception {
        // Generate a token, but trust an unrelated TSA cert.
        TestTsa goodTsa = TestTsa.create();
        TestTsa unrelatedTsa =
                TestTsa.create("CN=Unrelated TSA, O=Other", Instant.parse("2026-05-09T12:00:00Z"));
        TsaTrustStore trust = TsaTrustStore.empty().addCertificate(unrelatedTsa.cert());
        Rfc3161AnchorVerifier verifier = new Rfc3161AnchorVerifier(trust);

        byte[] chainHead = sha256("chain".getBytes());
        byte[] token = goodTsa.tokenFor(chainHead);
        byte[] payload = ExternalTimeAnchorCodec.encode(chainHead, token, "Some TSA", 1L);

        AnchorVerificationResult r = verifier.verify(payload);
        assertFalse(r.verified());
        AnchorVerificationResult.Failed f =
                assertInstanceOf(AnchorVerificationResult.Failed.class, r);
        assertEquals(
                AnchorVerificationResult.AttributionCode.EXTERNAL_TIME_ANCHOR_UNKNOWN_TSA,
                f.code());
    }

    @Test
    void hlcConsistencyInsideWindowPasses() {
        Rfc3161AnchorVerifier verifier = new Rfc3161AnchorVerifier(TsaTrustStore.empty());
        Instant genTime = Instant.parse("2026-05-09T12:00:00Z");
        Instant parent = genTime.minus(Duration.ofSeconds(30));
        Instant next = genTime.plus(Duration.ofSeconds(30));
        AnchorVerificationResult r =
                verifier.verifyHlcConsistency(
                        genTime, parent, next, Rfc3161AnchorVerifier.DEFAULT_HLC_SKEW);
        assertTrue(r.verified());
    }

    @Test
    void hlcConsistencyOutsideWindowFails() {
        Rfc3161AnchorVerifier verifier = new Rfc3161AnchorVerifier(TsaTrustStore.empty());
        Instant genTime = Instant.parse("2026-05-09T12:00:00Z");
        // genTime is 1 hour after the next event's HLC even with default 5-min skew.
        Instant parent = genTime.minus(Duration.ofHours(2));
        Instant next = genTime.minus(Duration.ofHours(1));
        AnchorVerificationResult r =
                verifier.verifyHlcConsistency(
                        genTime, parent, next, Rfc3161AnchorVerifier.DEFAULT_HLC_SKEW);
        assertFalse(r.verified());
        AnchorVerificationResult.Failed f =
                assertInstanceOf(AnchorVerificationResult.Failed.class, r);
        assertEquals(
                AnchorVerificationResult.AttributionCode.EXTERNAL_TIME_ANCHOR_HLC_INCONSISTENT,
                f.code());
    }

    @Test
    void hlcConsistencyHandlesUnboundedSentinels() {
        Rfc3161AnchorVerifier verifier = new Rfc3161AnchorVerifier(TsaTrustStore.empty());
        Instant genTime = Instant.parse("2026-05-09T12:00:00Z");
        // Sentinel MIN/MAX → no bound; any genTime passes.
        AnchorVerificationResult r =
                verifier.verifyHlcConsistency(
                        genTime, Instant.MIN, Instant.MAX, Rfc3161AnchorVerifier.DEFAULT_HLC_SKEW);
        assertTrue(r.verified());
    }

    private static byte[] sha256(byte[] in) throws Exception {
        return java.security.MessageDigest.getInstance("SHA-256").digest(in);
    }
}
