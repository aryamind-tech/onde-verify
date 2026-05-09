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

import io.onde.verify.crypto.SignatureVerifier;
import io.onde.verify.spec.CausalAssessment;
import io.onde.verify.spec.CausalLink;
import io.onde.verify.spec.ChainProof;
import io.onde.verify.spec.OndeWitnessProof;
import io.onde.verify.spec.ProducerIdentity;
import io.onde.verify.spec.ProofSubject;
import io.onde.verify.spec.SchemaEntry;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Set;

/**
 * Runs the cryptographic verification algorithm in OWP_SPECIFICATION §7 against a parsed {@link
 * OwpFile}. Produces a {@link VerificationReport} whose checks correspond to the named groups in
 * the CLI text output:
 *
 * <ul>
 *   <li>{@code signature} — §7 step 16, ECDSA P-256 signature over canonical fields 1–8
 *   <li>{@code chain_integrity} — §7 steps 11, 12, 14: ChainProof.algorithm, anchor count, subject
 *       endpoints
 *   <li>{@code merkle_inclusion} — §7 step 13, Merkle path reconstruction. v1's full-audit base
 *       case (empty {@code merkle_paths[0]} per SPEC_DECISIONS.md D26) is structural and passes
 *       without reconstruction
 *   <li>{@code schema_references} — §7 step 10, recompute SchemaEntry hashes
 * </ul>
 *
 * <p>The verifier never throws on a cryptographic failure — failures populate {@link
 * VerificationReport#failure()} so the CLI can render attribution and exit with code 1.
 *
 * <p>Trust handling: the caller can pin a public key (overrides the embedded {@code
 * ProducerIdentity.public_key_pem}); supply a set of acceptable lowercase-hex fingerprints (must
 * include {@code key_fingerprint}); or pass {@code null} for both, in which case the verifier
 * extracts the embedded key and accepts any fingerprint. PKI-style trust roots are out of scope per
 * OWP §10.
 */
public final class OwpVerifier {

    /** Step-pair length on the wire for sibling-paths per OWP §5.2. */
    private static final int WIRE_STEP_BYTES = 33;

    private static final int HASH_LENGTH = 32;

    private OwpVerifier() {}

    /** Verify with no pinned key and a wildcard trust set. Convenience for the common case. */
    public static VerificationReport verify(OwpFile file) {
        return verify(file, null, null);
    }

    /**
     * Verify {@code file}. If {@code pinnedKey} is non-null, that key replaces the one in the
     * file's {@link ProducerIdentity}. If {@code trustedFingerprints} is non-null, the embedded (or
     * pinned) key's lowercase-hex SHA-256 fingerprint MUST be a member or the report fails with
     * attribution {@code ProducerIdentity}.
     */
    public static VerificationReport verify(
            OwpFile file, PublicKey pinnedKey, Set<String> trustedFingerprints) {
        Objects.requireNonNull(file, "file");
        VerificationReport.Builder rb = new VerificationReport.Builder();
        OndeWitnessProof proof = file.proof();
        rb.fromProof(proof);

        // §7 step 7 — version major must be 1.
        int versionMajor = (proof.getVersion() >>> 16) & 0xFF;
        if (versionMajor != 1) {
            return rb.buildAsError(
                    "version",
                    "unsupported major version: " + versionMajor + " (verifier supports 1)",
                    "OndeWitnessProof.version");
        }

        // §7 step 8 — recompute fingerprint of the embedded key, compare with declared.
        ProducerIdentity producer = proof.getProducer();
        if (producer.getPublicKeyPem().isEmpty()) {
            return rb.buildAsError(
                    "producer_identity",
                    "ProducerIdentity.public_key_pem is empty",
                    "ProducerIdentity.public_key_pem");
        }
        PublicKey embeddedKey;
        byte[] spkiDer;
        try {
            spkiDer = pemToDer(producer.getPublicKeyPem().toStringUtf8());
            embeddedKey = derToPublicKey(spkiDer);
        } catch (IllegalArgumentException | GeneralSecurityRuntimeException e) {
            return rb.buildAsError(
                    "producer_identity",
                    "could not decode public_key_pem: " + e.getMessage(),
                    "ProducerIdentity.public_key_pem");
        }
        String computedFingerprint = HexFormat.of().formatHex(sha256(spkiDer));
        if (!computedFingerprint.equalsIgnoreCase(producer.getKeyFingerprint())) {
            return rb.buildAsError(
                    "producer_identity",
                    "key_fingerprint does not match SHA-256 of embedded SPKI DER",
                    "ProducerIdentity.key_fingerprint");
        }

        // §7 step 9 — trust check.
        if (trustedFingerprints != null
                && !trustedFingerprints.isEmpty()
                && !trustedFingerprints.contains(computedFingerprint.toLowerCase())) {
            return rb.buildAsError(
                    "producer_identity",
                    "key_fingerprint " + computedFingerprint + " is not in the trusted set",
                    "ProducerIdentity.key_fingerprint");
        }

        PublicKey verifyingKey = pinnedKey != null ? pinnedKey : embeddedKey;

        // §7 step 10 — recompute schema hashes.
        int schemaIndex = 0;
        for (SchemaEntry entry : proof.getSchemas().getSchemasList()) {
            byte[] declared = entry.getHash().toByteArray();
            byte[] recomputed = sha256(entry.getProtoBytes().toByteArray());
            if (!Arrays.equals(declared, recomputed)) {
                rb.fail(
                        "schema_references",
                        "schema hash mismatch at index " + schemaIndex,
                        "SchemaEntry[" + schemaIndex + "].hash");
                return rb.build();
            }
            schemaIndex++;
        }
        rb.pass("schema_references");

        // §7 step 11–12, 14 — ChainProof structural checks.
        ChainProof chain = proof.getChainProof();
        if (!"SHA256".equals(chain.getAlgorithm())) {
            rb.fail(
                    "chain_integrity",
                    "unsupported chain algorithm: " + chain.getAlgorithm(),
                    "ChainProof.algorithm");
            return rb.build();
        }
        if (chain.getAnchorsCount() < 2) {
            rb.fail(
                    "chain_integrity",
                    "ChainProof must declare at least 2 anchors (got "
                            + chain.getAnchorsCount()
                            + ")",
                    "ChainProof.anchors");
            return rb.build();
        }
        if (chain.getMerklePathsCount() != chain.getAnchorsCount() - 1) {
            rb.fail(
                    "chain_integrity",
                    "anchor/path count mismatch: anchors="
                            + chain.getAnchorsCount()
                            + " paths="
                            + chain.getMerklePathsCount(),
                    "ChainProof");
            return rb.build();
        }
        ProofSubject subject = proof.getSubject();
        byte[] firstAnchor = chain.getAnchors(0).toByteArray();
        byte[] lastAnchor = chain.getAnchors(chain.getAnchorsCount() - 1).toByteArray();
        if (!Arrays.equals(firstAnchor, subject.getFromHash().toByteArray())) {
            rb.fail(
                    "chain_integrity",
                    "subject.from_hash does not match anchors[0]",
                    "ProofSubject.from_hash");
            return rb.build();
        }
        if (!Arrays.equals(lastAnchor, subject.getToHash().toByteArray())) {
            rb.fail(
                    "chain_integrity",
                    "subject.to_hash does not match anchors[-1]",
                    "ProofSubject.to_hash");
            return rb.build();
        }
        rb.pass("chain_integrity");

        // §7 step 13 — Merkle path reconstruction.
        //
        // Two encoding shapes per OWP §5.2 + D43.8 (multi-segment leaf-prefix):
        //   - Empty path: SKIP reconstruction (single-segment full-audit base case per
        //     SPEC_DECISIONS.md D26 / D43.5; signature binding is sufficient).
        //   - Non-empty path: [32-byte leaf hash][33-byte sibling step]*. Parse the leaf prefix,
        //     walk the steps, compare against anchors[i] (= segment_root for the segment whose
        //     boundary event the leaf names, per D43.2 R3).
        boolean inclusionOk = true;
        for (int i = 1; i < chain.getAnchorsCount(); i++) {
            byte[] path = chain.getMerklePaths(i - 1).toByteArray();
            if (path.length == 0) {
                // Full-audit base case. No reconstruction; signature binding is sufficient.
                continue;
            }
            // D43.8 wire format: at least 32 bytes (leaf prefix), then step bytes that MUST be a
            // multiple of 33.
            if (path.length < HASH_LENGTH) {
                rb.fail(
                        "merkle_inclusion",
                        "merkle_paths["
                                + (i - 1)
                                + "] length "
                                + path.length
                                + " is shorter than the 32-byte leaf prefix required by D43.8",
                        "ChainProof.merkle_paths[" + (i - 1) + "]");
                return rb.build();
            }
            int stepBytes = path.length - HASH_LENGTH;
            if (stepBytes % WIRE_STEP_BYTES != 0) {
                rb.fail(
                        "merkle_inclusion",
                        "merkle_paths["
                                + (i - 1)
                                + "] step bytes "
                                + stepBytes
                                + " (after the 32-byte leaf prefix) is not a multiple of 33",
                        "ChainProof.merkle_paths[" + (i - 1) + "]");
                return rb.build();
            }
            byte[] leaf = Arrays.copyOfRange(path, 0, HASH_LENGTH);
            byte[] steps = Arrays.copyOfRange(path, HASH_LENGTH, path.length);
            byte[] anchor = chain.getAnchors(i).toByteArray();
            byte[] reconstructed;
            try {
                reconstructed = walk(leaf, steps);
            } catch (IllegalArgumentException e) {
                rb.fail(
                        "merkle_inclusion",
                        "malformed sibling path step: " + e.getMessage(),
                        "ChainProof.merkle_paths[" + (i - 1) + "]");
                return rb.build();
            }
            if (!Arrays.equals(reconstructed, anchor)) {
                rb.fail(
                        "merkle_inclusion",
                        "merkle_paths[" + (i - 1) + "] does not reconstruct anchors[" + i + "]",
                        "ChainProof.anchors[" + i + "]");
                inclusionOk = false;
                break;
            }
        }
        if (inclusionOk) {
            rb.pass("merkle_inclusion");
        } else {
            return rb.build();
        }

        // §7 step 16 — verify the ECDSA signature over canonical fields 1–8.
        OndeWitnessProof unsigned = proof.toBuilder().clearProofSignature().build();
        byte[] toVerify = unsigned.toByteArray();
        SignatureVerifier signatureVerifier = new SignatureVerifier(verifyingKey);
        boolean signatureOk =
                signatureVerifier.verify(toVerify, proof.getProofSignature().toByteArray());
        if (!signatureOk) {
            rb.fail(
                    "signature",
                    "ECDSA P-256 signature does not verify under the producer's public key",
                    "OndeWitnessProof.proof_signature");
            return rb.build();
        }
        rb.pass("signature");

        // T31 advisory: surface causal-link concerns as warnings without affecting the verdict.
        for (CausalLink link : chain.getCausalLinksList()) {
            if (link.getAssessment() == CausalAssessment.SUSPICIOUS
                    || link.getAssessment() == CausalAssessment.IMPOSSIBLE) {
                rb.warn(
                        "T31 causal-link assessment "
                                + link.getAssessment().name()
                                + ": "
                                + (link.getNote().isEmpty() ? "(no note)" : link.getNote()));
            }
        }

        return rb.build();
    }

    private static byte[] walk(byte[] seed, byte[] path) {
        byte[] current = seed.clone();
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        for (int offset = 0; offset < path.length; offset += WIRE_STEP_BYTES) {
            int pos = path[offset] & 0xFF;
            byte[] sibling = Arrays.copyOfRange(path, offset + 1, offset + WIRE_STEP_BYTES);
            digest.reset();
            if (pos == 0x00) {
                digest.update(sibling);
                digest.update(current);
            } else if (pos == 0x01) {
                digest.update(current);
                digest.update(sibling);
            } else {
                throw new IllegalArgumentException(
                        "sibling path position byte must be 0x00 or 0x01, got " + pos);
            }
            current = digest.digest();
        }
        return current;
    }

    /**
     * Decode a PEM "PUBLIC KEY" block to its DER SubjectPublicKeyInfo bytes. Tolerates CRLF and
     * surrounding whitespace; rejects anything not framed by the standard PEM markers.
     */
    static byte[] pemToDer(String pem) {
        Objects.requireNonNull(pem, "pem");
        String trimmed = pem.trim();
        String begin = "-----BEGIN PUBLIC KEY-----";
        String end = "-----END PUBLIC KEY-----";
        int beginIdx = trimmed.indexOf(begin);
        int endIdx = trimmed.indexOf(end);
        if (beginIdx < 0 || endIdx < 0 || endIdx <= beginIdx) {
            throw new IllegalArgumentException("missing PEM PUBLIC KEY framing");
        }
        String body = trimmed.substring(beginIdx + begin.length(), endIdx);
        String compact = body.replaceAll("\\s+", "");
        try {
            return Base64.getDecoder().decode(compact);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("invalid base64 inside PEM body: " + e.getMessage());
        }
    }

    private static PublicKey derToPublicKey(byte[] spkiDer) {
        try {
            X509EncodedKeySpec spec = new X509EncodedKeySpec(spkiDer);
            KeyFactory factory = KeyFactory.getInstance("EC");
            return factory.generatePublic(spec);
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new GeneralSecurityRuntimeException(
                    "could not parse SPKI DER as EC public key: " + e.getMessage(), e);
        }
    }

    private static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Internal unchecked wrapper so {@link #verify} stays exception-free at the API boundary. */
    private static final class GeneralSecurityRuntimeException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        GeneralSecurityRuntimeException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
