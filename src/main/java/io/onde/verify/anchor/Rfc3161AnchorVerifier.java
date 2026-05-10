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

import io.onde.protocol.lifecycle.ExternalTimeAnchorCodec;
import io.onde.protocol.lifecycle.proto.ExternalTimeAnchor;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collection;
import java.util.Objects;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenInfo;
import org.bouncycastle.util.CollectionStore;
import org.bouncycastle.util.Selector;
import org.bouncycastle.util.Store;

/**
 * Verifies a single {@code ExternalTimeAnchor} payload against a {@link TsaTrustStore} per D50.4
 * (prompt 09.14).
 *
 * <p>Validation steps performed, in order:
 *
 * <ol>
 *   <li>Decode the {@code ExternalTimeAnchor} proto from the supplied payload bytes. Malformed
 *       payload → {@link AnchorVerificationResult.AttributionCode#EXTERNAL_TIME_ANCHOR_MALFORMED}.
 *   <li>Parse the embedded RFC 3161 token bytes into a Bouncy Castle {@link TimeStampToken}.
 *       Malformed token → {@code EXTERNAL_TIME_ANCHOR_MALFORMED}.
 *   <li>Compare the token's {@code messageImprint.hashedMessage} to {@code anchored_chain_hash}
 *       byte-for-byte. Mismatch → {@code EXTERNAL_TIME_ANCHOR_HASH_MISMATCH}.
 *   <li>Locate the TSA signing cert: prefer a cert embedded in the token's {@code certificates}
 *       structure that matches the SignerInfo; fall back to a trusted cert with matching subject
 *       and serial; if none match, {@code EXTERNAL_TIME_ANCHOR_UNKNOWN_TSA}.
 *   <li>Validate the cert's notBefore/notAfter against the token's {@code genTime}. Out-of-window →
 *       {@code EXTERNAL_TIME_ANCHOR_CERT_EXPIRED}.
 *   <li>Verify the token's CMS signature against the located cert. Failure → {@code
 *       EXTERNAL_TIME_ANCHOR_INVALID_SIGNATURE}.
 *   <li>Optional HLC consistency check ({@link #verifyHlcConsistency}): the token's genTime must
 *       fall within {@code [parentHlcInstant - skew, nextHlcInstant + skew]}. Out-of-bounds →
 *       {@code EXTERNAL_TIME_ANCHOR_HLC_INCONSISTENT}. Default skew = ±5 minutes (D50.4).
 * </ol>
 *
 * <p>One bad anchor invalidates only itself — per D50.4, anchor failure is event-level FAIL with an
 * attribution code. Other anchors on the same chain are verified independently.
 */
public final class Rfc3161AnchorVerifier {

    /** Default ±5 minute skew window for HLC-vs-genTime sanity check (D50.4). */
    public static final Duration DEFAULT_HLC_SKEW = Duration.ofMinutes(5);

    private final TsaTrustStore trustStore;

    public Rfc3161AnchorVerifier(TsaTrustStore trustStore) {
        this.trustStore = Objects.requireNonNull(trustStore, "trustStore");
    }

    /**
     * Verify the payload bytes of an {@code ExternalTimeAnchor} event. Does NOT perform the HLC
     * consistency check — caller invokes {@link #verifyHlcConsistency} separately if surrounding
     * HLC bounds are available.
     */
    public AnchorVerificationResult verify(byte[] payload) {
        Objects.requireNonNull(payload, "payload");
        return ExternalTimeAnchorCodec.tryDecode(payload)
                .map(this::verify)
                .orElseGet(
                        () ->
                                AnchorVerificationResult.failed(
                                        AnchorVerificationResult.AttributionCode
                                                .EXTERNAL_TIME_ANCHOR_MALFORMED,
                                        "ExternalTimeAnchor payload bytes did not parse"));
    }

    /** Verify a parsed {@code ExternalTimeAnchor} message. */
    public AnchorVerificationResult verify(ExternalTimeAnchor anchor) {
        Objects.requireNonNull(anchor, "anchor");
        TimeStampToken token;
        try {
            token = parseToken(anchor.getRfc3161Token().toByteArray());
        } catch (Exception e) {
            return AnchorVerificationResult.failed(
                    AnchorVerificationResult.AttributionCode.EXTERNAL_TIME_ANCHOR_MALFORMED,
                    "RFC 3161 token bytes did not parse: " + e.getMessage());
        }
        TimeStampTokenInfo info = token.getTimeStampInfo();
        byte[] tokenImprint = info.getMessageImprintDigest();
        byte[] expectedHash = anchor.getAnchoredChainHash().toByteArray();
        if (!Arrays.equals(tokenImprint, expectedHash)) {
            return AnchorVerificationResult.failed(
                    AnchorVerificationResult.AttributionCode.EXTERNAL_TIME_ANCHOR_HASH_MISMATCH,
                    "RFC 3161 token messageImprint does not match anchored_chain_hash");
        }
        Instant genTime = info.getGenTime().toInstant();

        X509CertificateHolder signerCert = locateSignerCert(token);
        if (signerCert == null) {
            return AnchorVerificationResult.failed(
                    AnchorVerificationResult.AttributionCode.EXTERNAL_TIME_ANCHOR_UNKNOWN_TSA,
                    "no trusted TSA cert matched the token's signerInfo");
        }
        if (genTime.isBefore(signerCert.getNotBefore().toInstant())
                || genTime.isAfter(signerCert.getNotAfter().toInstant())) {
            return AnchorVerificationResult.failed(
                    AnchorVerificationResult.AttributionCode.EXTERNAL_TIME_ANCHOR_CERT_EXPIRED,
                    "TSA signing cert was not valid at token genTime " + genTime);
        }
        try {
            SignerInformationVerifier sigVerifier =
                    new JcaSimpleSignerInfoVerifierBuilder().build(signerCert);
            token.validate(sigVerifier);
        } catch (Exception e) {
            return AnchorVerificationResult.failed(
                    AnchorVerificationResult.AttributionCode.EXTERNAL_TIME_ANCHOR_INVALID_SIGNATURE,
                    "RFC 3161 token signature did not validate: " + e.getMessage());
        }
        return AnchorVerificationResult.verified(anchor.getTsaIdentity(), genTime);
    }

    /**
     * After a successful {@link #verify} call, cross-check the TSA-attested {@code genTime} against
     * the surrounding chain HLC bounds (D50.4 step 3).
     *
     * @param genTime the {@code Instant} returned in {@link AnchorVerificationResult.Verified}
     * @param parentHlcInstant the wall-clock {@link Instant} corresponding to the previous chain
     *     event's HLC physical part; if unavailable, callers may pass {@link Instant#MIN}.
     * @param nextHlcInstant the wall-clock {@link Instant} corresponding to the next chain event's
     *     HLC physical part (or the chain head's HLC for the last anchor); if unavailable, callers
     *     may pass {@link Instant#MAX}.
     * @param skew tolerance window absorbed on both sides; pass {@link #DEFAULT_HLC_SKEW} for the
     *     spec default.
     * @return verified result if {@code genTime} falls within {@code [parent-skew, next+skew]};
     *     failed result with {@code EXTERNAL_TIME_ANCHOR_HLC_INCONSISTENT} otherwise.
     */
    public AnchorVerificationResult verifyHlcConsistency(
            Instant genTime, Instant parentHlcInstant, Instant nextHlcInstant, Duration skew) {
        Objects.requireNonNull(genTime, "genTime");
        Objects.requireNonNull(parentHlcInstant, "parentHlcInstant");
        Objects.requireNonNull(nextHlcInstant, "nextHlcInstant");
        Objects.requireNonNull(skew, "skew");
        Instant lowerBound =
                parentHlcInstant.equals(Instant.MIN) ? Instant.MIN : parentHlcInstant.minus(skew);
        Instant upperBound =
                nextHlcInstant.equals(Instant.MAX) ? Instant.MAX : nextHlcInstant.plus(skew);
        if (genTime.isBefore(lowerBound) || genTime.isAfter(upperBound)) {
            return AnchorVerificationResult.failed(
                    AnchorVerificationResult.AttributionCode.EXTERNAL_TIME_ANCHOR_HLC_INCONSISTENT,
                    "genTime "
                            + genTime
                            + " outside HLC window ["
                            + lowerBound
                            + ", "
                            + upperBound
                            + "]");
        }
        return AnchorVerificationResult.verified("hlc-consistent", genTime);
    }

    private static TimeStampToken parseToken(byte[] tokenBytes) throws Exception {
        // The token bytes are the DER-encoded TimeStampToken (RFC 3161 §2.4.2) — a CMS
        // SignedData. Bouncy Castle parses it directly; the constructor throws on malformed
        // input.
        org.bouncycastle.cms.CMSSignedData cms = new org.bouncycastle.cms.CMSSignedData(tokenBytes);
        return new TimeStampToken(cms);
    }

    /**
     * Locate the cert that signed the token: prefer one embedded in the token's certificates
     * structure that matches the SignerInfo (typical shape — TSAs include their signing cert in the
     * token); fall back to scanning the trust store for a matching subject + serial.
     */
    private X509CertificateHolder locateSignerCert(TimeStampToken token) {
        SignerInformation signer =
                token.toCMSSignedData().getSignerInfos().getSigners().iterator().next();
        Store<X509CertificateHolder> embedded = token.getCertificates();
        @SuppressWarnings("unchecked")
        Selector<X509CertificateHolder> sel = (Selector<X509CertificateHolder>) signer.getSID();
        Collection<X509CertificateHolder> matches = embedded.getMatches(sel);
        if (matches != null && !matches.isEmpty()) {
            X509CertificateHolder embeddedCert = matches.iterator().next();
            // For an embedded cert to be trusted, its issuer chain must end at a trusted root we
            // know about — we approximate by accepting the embedded cert if either (a) it matches
            // a trusted cert directly, or (b) the trust store contains its issuer. For v0.1.0
            // simplicity we accept (a) and (b) as either-or; full path-building lands in v0.2.0.
            for (X509Certificate trusted : trustStore.certificates()) {
                try {
                    X509CertificateHolder trustedHolder = new JcaX509CertificateHolder(trusted);
                    if (trustedHolder.equals(embeddedCert)
                            || trustedHolder.getSubject().equals(embeddedCert.getIssuer())) {
                        return embeddedCert;
                    }
                } catch (Exception ignore) {
                    // try the next trusted cert
                }
            }
            // No trusted root matched; surface as unknown TSA.
            return null;
        }
        // No embedded cert; scan trust store directly.
        try {
            Store<X509CertificateHolder> trustStoreView = trustHolders();
            Collection<X509CertificateHolder> trustedMatches = trustStoreView.getMatches(sel);
            if (trustedMatches != null && !trustedMatches.isEmpty()) {
                return trustedMatches.iterator().next();
            }
        } catch (Exception ignore) {
            // Fall through to null below.
        }
        return null;
    }

    private Store<X509CertificateHolder> trustHolders() throws Exception {
        java.util.List<X509CertificateHolder> holders = new java.util.ArrayList<>();
        for (X509Certificate c : trustStore.certificates()) {
            holders.add(new JcaX509CertificateHolder(c));
        }
        return new CollectionStore<>(holders);
    }
}
