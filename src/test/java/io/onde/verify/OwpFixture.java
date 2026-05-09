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
import java.nio.ByteBuffer;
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
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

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

    /**
     * Build a multi-segment witness proof per D43.8: anchors = [genesis, segment_root_0, ...,
     * segment_root_{N-1}], with leaf-prefixed inclusion paths for each non-final segment and an
     * empty path for the last segment. Uses synthetic deterministic leaves — no CasStore required.
     *
     * <p>{@code segmentCount}: number of segments in the proof's range (≥ 1; {@code segmentCount=1}
     * is equivalent to {@link #buildSignedProof}). {@code leavesPerSegment}: each segment will have
     * this many leaves, with the LAST leaf treated as the boundary event whose inclusion path is
     * proved.
     */
    public static OndeWitnessProof buildMultiSegmentSignedProof(
            KeyPair keyPair,
            int segmentCount,
            int leavesPerSegment,
            String log,
            String producerId,
            long generatedAtHlc) {
        if (segmentCount < 1) {
            throw new IllegalArgumentException("segmentCount must be ≥ 1");
        }
        if (leavesPerSegment < 1) {
            throw new IllegalArgumentException("leavesPerSegment must be ≥ 1");
        }
        byte[] genesis = new byte[32];
        ChainProof.Builder cb = ChainProof.newBuilder().setAlgorithm("SHA256").setFullAudit(true);
        cb.addAnchors(ByteString.copyFrom(genesis));

        // Build each segment's leaves + root + path-for-last-leaf, with deterministic content.
        byte[] lastSegmentRoot = null;
        for (int s = 0; s < segmentCount; s++) {
            List<byte[]> leaves = new ArrayList<>(leavesPerSegment);
            for (int i = 0; i < leavesPerSegment; i++) {
                // Deterministic distinct leaf hashes.
                ByteBuffer seed = ByteBuffer.allocate(8);
                seed.putInt(s);
                seed.putInt(i);
                leaves.add(sha256(seed.array()));
            }
            byte[] segRoot = inMemoryComputeRoot(leaves);
            cb.addAnchors(ByteString.copyFrom(segRoot));

            if (s < segmentCount - 1) {
                // Non-final segment: emit leaf-prefixed inclusion path for the LAST leaf.
                int boundaryIdx = leavesPerSegment - 1;
                byte[] boundaryLeaf = leaves.get(boundaryIdx);
                List<byte[]> siblings = inMemoryInclusionPath(leaves, boundaryIdx);
                byte[] encoded = encodeOwpPath(boundaryLeaf, siblings, boundaryIdx);
                cb.addMerklePaths(ByteString.copyFrom(encoded));
            } else {
                // Final segment: empty path (full-audit).
                cb.addMerklePaths(ByteString.EMPTY);
                lastSegmentRoot = segRoot;
            }
        }

        ProducerIdentity producer = buildProducerIdentity(keyPair.getPublic());
        ProofSubject subject =
                ProofSubject.newBuilder()
                        .setLog(log)
                        .setProducerId(producerId)
                        .setEventCount(segmentCount * leavesPerSegment)
                        .setFromHash(ByteString.copyFrom(genesis))
                        .setToHash(ByteString.copyFrom(lastSegmentRoot))
                        .setFromHlc(generatedAtHlc - 1)
                        .setToHlc(generatedAtHlc)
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
                        .setChainProof(cb.build())
                        .setProducer(producer)
                        .setVerification(verification)
                        .setSchemas(SchemaRegistry.getDefaultInstance())
                        .build();
        byte[] signature = sign(keyPair.getPrivate(), unsigned.toByteArray());
        return unsigned.toBuilder().setProofSignature(ByteString.copyFrom(signature)).build();
    }

    /** In-memory equivalent of {@link MerkleTree#computeRoot}. Same algorithm, no surprises. */
    private static byte[] inMemoryComputeRoot(List<byte[]> leaves) {
        return MerkleTree.computeRoot(leaves);
    }

    /**
     * In-memory inclusion path: returns the sibling-only path for {@code leafIndex} in a tree built
     * per OWP §5.2 (duplicate-last for odd levels). Mirrors {@code
     * SegmentMerkleTree.inclusionPathForEvent} but operates on in-memory leaves so OwpFixture stays
     * free of any CasStore dependency.
     */
    private static List<byte[]> inMemoryInclusionPath(List<byte[]> leaves, int leafIndex) {
        if (leafIndex < 0 || leafIndex >= leaves.size()) {
            throw new IllegalArgumentException("leafIndex out of range: " + leafIndex);
        }
        List<byte[]> path = new ArrayList<>();
        // Build levels bottom-up, capturing siblings of the running index along the way.
        List<byte[]> current = new ArrayList<>(leaves);
        int idx = leafIndex;
        while (current.size() > 1) {
            int siblingIdx;
            if ((idx & 1) == 1) {
                siblingIdx = idx - 1;
            } else if (idx + 1 < current.size()) {
                siblingIdx = idx + 1;
            } else {
                siblingIdx = idx; // duplicate-last edge case
            }
            path.add(current.get(siblingIdx).clone());
            // Build the next level.
            List<byte[]> next = new ArrayList<>((current.size() + 1) / 2);
            for (int i = 0; i < current.size(); i += 2) {
                byte[] left = current.get(i);
                byte[] right = (i + 1 < current.size()) ? current.get(i + 1) : current.get(i);
                next.add(hashPair(left, right));
            }
            current = next;
            idx >>>= 1;
        }
        return path;
    }

    private static byte[] hashPair(byte[] left, byte[] right) {
        try {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            d.update(left);
            d.update(right);
            return d.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Encode a within-segment inclusion path per OWP §5.2 + D43.8: 32-byte leaf prefix followed by
     * 33-byte sibling steps. Mirrors {@code NativeProofGenerator.encodeOwpPath}.
     */
    public static byte[] encodeOwpPath(byte[] leafHash, List<byte[]> siblings, long leafIndex) {
        if (leafHash.length != 32) {
            throw new IllegalArgumentException("leaf must be 32 bytes");
        }
        ByteBuffer buf = ByteBuffer.allocate(32 + siblings.size() * 33);
        buf.put(leafHash);
        long idx = leafIndex;
        for (byte[] sibling : siblings) {
            // 0x00 = LEFT (sibling on left of running hash) when our index is ODD;
            // 0x01 = RIGHT (sibling on right) when our index is EVEN.
            buf.put((idx & 1L) == 1L ? (byte) 0x00 : (byte) 0x01);
            buf.put(sibling);
            idx >>>= 1;
        }
        return buf.array();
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
