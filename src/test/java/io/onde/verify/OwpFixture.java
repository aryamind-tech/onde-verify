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

import com.google.protobuf.ByteString;
import io.onde.verify.gen.OwpFileWriter;
import io.onde.verify.spec.ChainProof;
import io.onde.verify.spec.OndeWitnessProof;
import io.onde.verify.spec.ProducerIdentity;
import io.onde.verify.spec.ProofSubject;
import io.onde.verify.spec.SchemaRegistry;
import io.onde.verify.spec.VerificationResult;
import io.onde.verify.spec.VerificationStatus;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Test fixture for {@code .owp} verification: builds a small but conforming {@link
 * OndeWitnessProof}, signs it, and frames it via {@link OwpFileWriter}. Lives in onde-verify's test
 * classpath so verifier tests stay free of any cross-repo (onde-store) dependency — keeping the
 * verifier's standalone-operation guarantee testable from this module alone.
 *
 * <p>The fixture mirrors the algorithm in {@code io.onde.store.witness.NativeProofGenerator} but
 * re-implements the relevant subset here. The two implementations producing byte-identical proofs
 * is itself a cross-implementation conformance check that the verifier exercises indirectly.
 */
public final class OwpFixture {

    private OwpFixture() {}

    public static KeyPair newKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
            return kpg.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException("EC key generation failed", e);
        }
    }

    /**
     * Build a single-leaf, full-audit witness proof signed by {@code keyPair}'s private key. The
     * leaf is the supplied {@code chainHash}; for a single-leaf tree the Merkle root equals the
     * leaf, matching OWP_SPECIFICATION §8.1 (Vector A).
     */
    public static OndeWitnessProof buildSignedProof(
            KeyPair keyPair, byte[] chainHash, String log, String producerId, long generatedAtHlc) {
        byte[] root = chainHash.clone();
        byte[] genesis = new byte[32];

        ProducerIdentity producer = buildProducerIdentity(keyPair.getPublic());
        ProofSubject subject =
                ProofSubject.newBuilder()
                        .setLog(log)
                        .setProducerId(producerId)
                        .setEventCount(1)
                        .setFromHash(ByteString.copyFrom(genesis))
                        .setToHash(ByteString.copyFrom(root))
                        .setFromHlc(generatedAtHlc - 1)
                        .setToHlc(generatedAtHlc)
                        .build();
        ChainProof chain =
                ChainProof.newBuilder()
                        .addAnchors(ByteString.copyFrom(genesis))
                        .addAnchors(ByteString.copyFrom(root))
                        .addMerklePaths(ByteString.EMPTY)
                        .setAlgorithm("SHA256")
                        .setFullAudit(true)
                        .build();
        VerificationResult verification =
                VerificationResult.newBuilder()
                        .setIntegrity(VerificationStatus.VERIFIED)
                        .setOrdering(VerificationStatus.VERIFIED)
                        .setAuthenticity(VerificationStatus.VERIFIED)
                        .setCompleteness(VerificationStatus.VERIFIED)
                        .build();

        OndeWitnessProof unsigned =
                OndeWitnessProof.newBuilder()
                        .setVersion(1 << 16)
                        .setGeneratedAtHlc(generatedAtHlc)
                        .setSubject(subject)
                        .setChainProof(chain)
                        .setProducer(producer)
                        .setVerification(verification)
                        .setSchemas(SchemaRegistry.getDefaultInstance())
                        .build();

        byte[] signature = sign(keyPair.getPrivate(), unsigned.toByteArray());
        return unsigned.toBuilder().setProofSignature(ByteString.copyFrom(signature)).build();
    }

    public static ProducerIdentity buildProducerIdentity(PublicKey publicKey) {
        byte[] spki = publicKey.getEncoded();
        byte[] fingerprint = sha256(spki);
        return ProducerIdentity.newBuilder()
                .setPublicKeyPem(ByteString.copyFrom(pemEncode(spki)))
                .setKeyFingerprint(HexFormat.of().formatHex(fingerprint))
                .setValidFromHlc(0L)
                .build();
    }

    public static byte[] frame(OndeWitnessProof proof) {
        try {
            return OwpFileWriter.encode(proof);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] sign(PrivateKey privateKey, byte[] toSign) {
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(privateKey);
            s.update(toSign);
            return s.sign();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] pemEncode(byte[] spkiDer) {
        StringBuilder sb = new StringBuilder();
        sb.append("-----BEGIN PUBLIC KEY-----\n");
        String b64 = Base64.getEncoder().encodeToString(spkiDer);
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(i + 64, b64.length())).append('\n');
        }
        sb.append("-----END PUBLIC KEY-----\n");
        return sb.toString().getBytes(StandardCharsets.US_ASCII);
    }
}
