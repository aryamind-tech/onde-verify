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

import io.onde.protocol.chain.HashComputer;
import io.onde.protocol.event.MultiPartyMode;
import io.onde.protocol.event.OndeEvent;
import io.onde.verify.crypto.SignatureVerifier;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;

/**
 * Verifies the signatures on an {@link OndeEvent} per D49.5. Per-mode behaviour:
 *
 * <ul>
 *   <li>{@link MultiPartyMode#NONE}: validate the single {@link OndeEvent#producerSignature()}
 *       against {@link OndeEvent#producerKeyFingerprint()} (existing v3.0.7 behavior).
 *   <li>{@link MultiPartyMode#REQUIRED_ALL}: validate ALL signatures in {@link
 *       OndeEvent#signatures()} — index 0 against {@link OndeEvent#producerKeyFingerprint()},
 *       index {@code i+1} against {@link OndeEvent#additionalSigners()}{@code .get(i)}.
 *   <li>{@link MultiPartyMode#THRESHOLD}: validate that at least {@link
 *       OndeEvent#thresholdRequired()} signatures are present, each from a distinct fingerprint
 *       in {@code [primary] ∪ additionalSigners}, each valid against its claimed fingerprint.
 *       Signatures are matched to signers in canonical order: signatures.get(i) corresponds to
 *       the i-th signer in {@code [primary] ∪ additionalSigners} that DID sign — the verifier
 *       attempts each candidate signer in order; if a signature does not validate against its
 *       presumed signer, verification fails.
 * </ul>
 *
 * <p>Any signature failure returns a {@link MultiPartyVerificationResult.Failed} with the index
 * of the first failing signature and the fingerprint it was attempted against. Per D49.5 there is
 * no partial-validity verdict — a chain that contains any non-verifying signature is invalid.
 */
public final class MultiPartySignatureVerifier {

    private MultiPartySignatureVerifier() {}

    /**
     * Verify the signatures on a single event.
     *
     * @param event the event to verify
     * @param publicKeyByFingerprint a function that resolves a 32-byte fingerprint to the
     *     corresponding {@link PublicKey} (typically a lookup into a {@link Map} keyed by hex
     *     fingerprint). MUST return {@code null} for unknown fingerprints — those are reported as
     *     "unknown signer" failures.
     */
    public static MultiPartyVerificationResult verify(
            OndeEvent event, Function<byte[], PublicKey> publicKeyByFingerprint) {
        Objects.requireNonNull(event, "event");
        Objects.requireNonNull(publicKeyByFingerprint, "publicKeyByFingerprint");
        // Recompute the canonical preimage that every signer signed (same bytes for every
        // signer of the same event).
        byte[] preimage =
                event.multiPartyMode() == MultiPartyMode.NONE
                        ? HashComputer.preimage(
                                event.parentHash(),
                                event.hlc(),
                                event.schemaHash(),
                                event.producerKeyFingerprint(),
                                event.payload(),
                                event.intendedAfter())
                        : HashComputer.preimageMultiParty(
                                event.parentHash(),
                                event.hlc(),
                                event.schemaHash(),
                                event.producerKeyFingerprint(),
                                event.multiPartyMode(),
                                event.additionalSigners(),
                                event.thresholdRequired(),
                                event.payload(),
                                event.intendedAfter());

        switch (event.multiPartyMode()) {
            case NONE:
                return verifyOne(
                        preimage,
                        event.producerSignature(),
                        event.producerKeyFingerprint(),
                        0,
                        publicKeyByFingerprint);
            case REQUIRED_ALL:
                return verifyRequiredAll(event, preimage, publicKeyByFingerprint);
            case THRESHOLD:
                return verifyThreshold(event, preimage, publicKeyByFingerprint);
            default:
                throw new IllegalStateException("unhandled mode: " + event.multiPartyMode());
        }
    }

    private static MultiPartyVerificationResult verifyRequiredAll(
            OndeEvent event,
            byte[] preimage,
            Function<byte[], PublicKey> publicKeyByFingerprint) {
        List<byte[]> sigs = event.signatures();
        List<byte[]> additional = event.additionalSigners();
        int expectedSigs = 1 + additional.size();
        if (sigs.size() != expectedSigs) {
            return MultiPartyVerificationResult.failed(
                    -1,
                    null,
                    "REQUIRED_ALL signature count "
                            + sigs.size()
                            + " != 1 + additionalSigners ("
                            + expectedSigs
                            + ")");
        }
        // Index 0 = primary; indices 1..N = additionalSigners[0..N-1] in order.
        MultiPartyVerificationResult primary =
                verifyOne(
                        preimage,
                        sigs.get(0),
                        event.producerKeyFingerprint(),
                        0,
                        publicKeyByFingerprint);
        if (!primary.verified()) return primary;
        for (int i = 0; i < additional.size(); i++) {
            MultiPartyVerificationResult r =
                    verifyOne(
                            preimage,
                            sigs.get(i + 1),
                            additional.get(i),
                            i + 1,
                            publicKeyByFingerprint);
            if (!r.verified()) return r;
        }
        return MultiPartyVerificationResult.verified(sigs.size());
    }

    private static MultiPartyVerificationResult verifyThreshold(
            OndeEvent event,
            byte[] preimage,
            Function<byte[], PublicKey> publicKeyByFingerprint) {
        List<byte[]> sigs = event.signatures();
        int required = event.thresholdRequired();
        if (sigs.size() < required) {
            return MultiPartyVerificationResult.failed(
                    -1,
                    null,
                    "THRESHOLD has "
                            + sigs.size()
                            + " signature(s) but "
                            + required
                            + " required");
        }
        // Build the ordered candidate signer list: primary first, then each additionalSigner.
        List<byte[]> additional = event.additionalSigners();
        byte[][] candidates = new byte[1 + additional.size()][];
        candidates[0] = event.producerKeyFingerprint();
        for (int i = 0; i < additional.size(); i++) {
            candidates[i + 1] = additional.get(i);
        }
        // Walk signatures in order; for each, find the next un-used candidate that
        // verifies. This implements canonical-order signing: signers always sign in the
        // canonical [primary, additional[0], additional[1], ...] order, and the i-th
        // signature comes from the i-th signer in that order who signed.
        Set<Integer> usedCandidates = new HashSet<>();
        int validCount = 0;
        int candidateCursor = 0;
        for (int sigIdx = 0; sigIdx < sigs.size(); sigIdx++) {
            boolean matched = false;
            for (int c = candidateCursor; c < candidates.length; c++) {
                if (usedCandidates.contains(c)) continue;
                MultiPartyVerificationResult attempt =
                        verifyOne(
                                preimage,
                                sigs.get(sigIdx),
                                candidates[c],
                                sigIdx,
                                publicKeyByFingerprint);
                if (attempt.verified()) {
                    matched = true;
                    usedCandidates.add(c);
                    candidateCursor = c + 1;
                    validCount++;
                    break;
                }
            }
            if (!matched) {
                return MultiPartyVerificationResult.failed(
                        sigIdx,
                        null,
                        "THRESHOLD signature["
                                + sigIdx
                                + "] did not verify against any remaining listed signer");
            }
        }
        if (validCount < required) {
            return MultiPartyVerificationResult.failed(
                    -1,
                    null,
                    "THRESHOLD valid signatures "
                            + validCount
                            + " < required "
                            + required);
        }
        return MultiPartyVerificationResult.verified(validCount);
    }

    private static MultiPartyVerificationResult verifyOne(
            byte[] preimage,
            byte[] signature,
            byte[] signerFingerprint,
            int index,
            Function<byte[], PublicKey> publicKeyByFingerprint) {
        PublicKey key = publicKeyByFingerprint.apply(signerFingerprint);
        if (key == null) {
            return MultiPartyVerificationResult.failed(
                    index,
                    signerFingerprint,
                    "no public key registered for signer fingerprint at index " + index);
        }
        SignatureVerifier verifier = new SignatureVerifier(key);
        if (!verifier.verify(preimage, signature)) {
            return MultiPartyVerificationResult.failed(
                    index,
                    signerFingerprint,
                    "signature["
                            + index
                            + "] failed ECDSA verification against signer fingerprint");
        }
        return MultiPartyVerificationResult.verified(1);
    }

    /** Result of {@link MultiPartySignatureVerifier#verify}. */
    public sealed interface MultiPartyVerificationResult {

        boolean verified();

        static MultiPartyVerificationResult verified(int signatureCount) {
            return new Verified(signatureCount);
        }

        static MultiPartyVerificationResult failed(int index, byte[] fingerprint, String reason) {
            return new Failed(index, fingerprint == null ? null : fingerprint.clone(), reason);
        }

        record Verified(int signatureCount) implements MultiPartyVerificationResult {
            @Override
            public boolean verified() {
                return true;
            }
        }

        record Failed(int signatureIndex, byte[] signerFingerprint, String reason)
                implements MultiPartyVerificationResult {
            @Override
            public boolean verified() {
                return false;
            }

            @Override
            public boolean equals(Object o) {
                if (this == o) return true;
                if (!(o instanceof Failed f)) return false;
                return signatureIndex == f.signatureIndex
                        && Arrays.equals(signerFingerprint, f.signerFingerprint)
                        && Objects.equals(reason, f.reason);
            }

            @Override
            public int hashCode() {
                return Objects.hash(signatureIndex, reason)
                        + 31 * Arrays.hashCode(signerFingerprint);
            }
        }
    }
}
