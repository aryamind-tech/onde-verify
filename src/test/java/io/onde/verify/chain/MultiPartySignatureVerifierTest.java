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
package io.onde.verify.chain;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.onde.protocol.chain.HashComputer;
import io.onde.protocol.crypto.KeyFingerprint;
import io.onde.protocol.event.EventHash;
import io.onde.protocol.event.MultiPartyMode;
import io.onde.protocol.event.OndeEvent;
import io.onde.verify.chain.MultiPartySignatureVerifier.MultiPartyVerificationResult;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class MultiPartySignatureVerifierTest {

    private record Signer(PublicKey pub, PrivateKey priv, byte[] fingerprint) {}

    private static Signer newSigner() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair kp = kpg.generateKeyPair();
            byte[] fp = KeyFingerprint.fingerprint(kp.getPublic());
            return new Signer(kp.getPublic(), kp.getPrivate(), fp);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static byte[] sign(PrivateKey priv, byte[] preimage) {
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(priv);
            s.update(preimage);
            return s.sign();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static String hex(byte[] b) {
        return HexFormat.of().formatHex(b);
    }

    private static java.util.function.Function<byte[], PublicKey> registry(Signer... signers) {
        Map<String, PublicKey> m = new HashMap<>();
        for (Signer s : signers) {
            m.put(hex(s.fingerprint), s.pub);
        }
        return fp -> m.get(hex(fp));
    }

    /** Single-party event verifies via NONE path — regression for D43.5 byte-identity. */
    @Test
    void singlePartyVerifies() {
        Signer s = newSigner();
        byte[] schema = new byte[32];
        byte[] payload = "data".getBytes();
        byte[] preimage =
                HashComputer.preimage(
                        EventHash.GENESIS, 1L, schema, s.fingerprint, payload, List.of());
        byte[] sig = sign(s.priv, preimage);
        EventHash h =
                HashComputer.computeHash(
                        EventHash.GENESIS, 1L, schema, s.fingerprint, payload, List.of());
        OndeEvent ev =
                new OndeEvent(
                        h, EventHash.GENESIS, 1L, schema, s.fingerprint, payload, sig, List.of());
        MultiPartyVerificationResult r =
                MultiPartySignatureVerifier.verify(ev, registry(s));
        assertTrue(r.verified(), "single-party signature must verify");
    }

    @Test
    void requiredAllAllValidVerifies() {
        Signer primary = newSigner();
        Signer co1 = newSigner();
        Signer co2 = newSigner();
        byte[] schema = new byte[32];
        byte[] payload = "data".getBytes();
        List<byte[]> additional = List.of(co1.fingerprint, co2.fingerprint);
        byte[] preimage =
                HashComputer.preimageMultiParty(
                        EventHash.GENESIS,
                        1L,
                        schema,
                        primary.fingerprint,
                        MultiPartyMode.REQUIRED_ALL,
                        additional,
                        0,
                        payload,
                        List.of());
        byte[] sigP = sign(primary.priv, preimage);
        byte[] sigC1 = sign(co1.priv, preimage);
        byte[] sigC2 = sign(co2.priv, preimage);
        EventHash h =
                HashComputer.computeHashMultiParty(
                        EventHash.GENESIS,
                        1L,
                        schema,
                        primary.fingerprint,
                        MultiPartyMode.REQUIRED_ALL,
                        additional,
                        0,
                        payload,
                        List.of());
        OndeEvent ev =
                new OndeEvent(
                        h,
                        EventHash.GENESIS,
                        1L,
                        schema,
                        primary.fingerprint,
                        payload,
                        sigP,
                        List.of(),
                        MultiPartyMode.REQUIRED_ALL,
                        additional,
                        List.of(sigP, sigC1, sigC2),
                        0);
        MultiPartyVerificationResult r =
                MultiPartySignatureVerifier.verify(ev, registry(primary, co1, co2));
        assertTrue(r.verified());
    }

    @Test
    void requiredAllOneBadSignatureFails() {
        Signer primary = newSigner();
        Signer co1 = newSigner();
        Signer co2 = newSigner();
        Signer attacker = newSigner();
        byte[] schema = new byte[32];
        byte[] payload = "data".getBytes();
        List<byte[]> additional = List.of(co1.fingerprint, co2.fingerprint);
        byte[] preimage =
                HashComputer.preimageMultiParty(
                        EventHash.GENESIS,
                        1L,
                        schema,
                        primary.fingerprint,
                        MultiPartyMode.REQUIRED_ALL,
                        additional,
                        0,
                        payload,
                        List.of());
        byte[] sigP = sign(primary.priv, preimage);
        byte[] sigC1Bad = sign(attacker.priv, preimage); // signed by wrong key
        byte[] sigC2 = sign(co2.priv, preimage);
        EventHash h =
                HashComputer.computeHashMultiParty(
                        EventHash.GENESIS,
                        1L,
                        schema,
                        primary.fingerprint,
                        MultiPartyMode.REQUIRED_ALL,
                        additional,
                        0,
                        payload,
                        List.of());
        OndeEvent ev =
                new OndeEvent(
                        h,
                        EventHash.GENESIS,
                        1L,
                        schema,
                        primary.fingerprint,
                        payload,
                        sigP,
                        List.of(),
                        MultiPartyMode.REQUIRED_ALL,
                        additional,
                        List.of(sigP, sigC1Bad, sigC2),
                        0);
        MultiPartyVerificationResult r =
                MultiPartySignatureVerifier.verify(ev, registry(primary, co1, co2));
        assertFalse(r.verified(), "bad signature in REQUIRED_ALL must fail");
        MultiPartyVerificationResult.Failed f =
                assertInstanceOf(MultiPartyVerificationResult.Failed.class, r);
        assertEquals(1, f.signatureIndex());
    }

    /** THRESHOLD with exactly threshold valid signatures passes. */
    @Test
    void thresholdExactlyM_passes() {
        Signer p = newSigner();
        Signer s2 = newSigner();
        Signer s3 = newSigner();
        Signer s4 = newSigner();
        Signer s5 = newSigner();
        byte[] schema = new byte[32];
        byte[] payload = "vote".getBytes();
        List<byte[]> additional =
                List.of(s2.fingerprint, s3.fingerprint, s4.fingerprint, s5.fingerprint);
        int required = 3;
        byte[] preimage =
                HashComputer.preimageMultiParty(
                        EventHash.GENESIS,
                        1L,
                        schema,
                        p.fingerprint,
                        MultiPartyMode.THRESHOLD,
                        additional,
                        required,
                        payload,
                        List.of());
        EventHash h =
                HashComputer.computeHashMultiParty(
                        EventHash.GENESIS,
                        1L,
                        schema,
                        p.fingerprint,
                        MultiPartyMode.THRESHOLD,
                        additional,
                        required,
                        payload,
                        List.of());
        // Primary, s2, s3 sign. s4, s5 do not.
        byte[] sigP = sign(p.priv, preimage);
        byte[] sig2 = sign(s2.priv, preimage);
        byte[] sig3 = sign(s3.priv, preimage);
        OndeEvent ev =
                new OndeEvent(
                        h,
                        EventHash.GENESIS,
                        1L,
                        schema,
                        p.fingerprint,
                        payload,
                        sigP,
                        List.of(),
                        MultiPartyMode.THRESHOLD,
                        additional,
                        List.of(sigP, sig2, sig3),
                        required);
        MultiPartyVerificationResult r =
                MultiPartySignatureVerifier.verify(ev, registry(p, s2, s3, s4, s5));
        assertTrue(r.verified(), "3 of 5 valid signatures meets threshold");
    }

    /**
     * THRESHOLD with one fewer than required signatures present should be rejected at the
     * OndeEvent constructor level (signatures.size() < threshold). Confirms the canonical
     * constructor invariant covers this case so the verifier never sees an under-quorum event.
     */
    @Test
    void thresholdMinusOneRejectedAtConstruction() {
        Signer p = newSigner();
        Signer s2 = newSigner();
        Signer s3 = newSigner();
        byte[] schema = new byte[32];
        byte[] payload = "vote".getBytes();
        List<byte[]> additional = List.of(s2.fingerprint, s3.fingerprint);
        int required = 3; // would need primary + s2 + s3 = 3 sigs
        byte[] preimage =
                HashComputer.preimageMultiParty(
                        EventHash.GENESIS,
                        1L,
                        schema,
                        p.fingerprint,
                        MultiPartyMode.THRESHOLD,
                        additional,
                        required,
                        payload,
                        List.of());
        byte[] sigP = sign(p.priv, preimage);
        byte[] sig2 = sign(s2.priv, preimage);
        EventHash h =
                HashComputer.computeHashMultiParty(
                        EventHash.GENESIS,
                        1L,
                        schema,
                        p.fingerprint,
                        MultiPartyMode.THRESHOLD,
                        additional,
                        required,
                        payload,
                        List.of());
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () ->
                        new OndeEvent(
                                h,
                                EventHash.GENESIS,
                                1L,
                                schema,
                                p.fingerprint,
                                payload,
                                sigP,
                                List.of(),
                                MultiPartyMode.THRESHOLD,
                                additional,
                                List.of(sigP, sig2),
                                required));
    }

    /** Unknown signer fingerprint => verification failure. */
    @Test
    void unknownSignerFails() {
        Signer p = newSigner();
        byte[] schema = new byte[32];
        byte[] payload = "data".getBytes();
        byte[] preimage =
                HashComputer.preimage(
                        EventHash.GENESIS, 1L, schema, p.fingerprint, payload, List.of());
        byte[] sig = sign(p.priv, preimage);
        EventHash h =
                HashComputer.computeHash(
                        EventHash.GENESIS, 1L, schema, p.fingerprint, payload, List.of());
        OndeEvent ev =
                new OndeEvent(
                        h, EventHash.GENESIS, 1L, schema, p.fingerprint, payload, sig, List.of());
        MultiPartyVerificationResult r =
                MultiPartySignatureVerifier.verify(ev, fp -> null); // empty registry
        assertFalse(r.verified());
    }
}
