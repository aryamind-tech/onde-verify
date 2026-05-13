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
package io.onde.verify.evidence;

import io.onde.verify.OwpFile;
import io.onde.verify.VerificationReport;
import io.onde.verify.spec.OndeWitnessProof;
import io.onde.verify.spec.ProducerIdentity;
import io.onde.verify.spec.ProofSubject;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * D53.1 — Evidence summary as a parallel verifier output. A {@link VerificationReport} is the
 * developer-facing record; this {@code EvidenceSummary} is the same verification data projected for
 * non-developer audiences (forensic accountants, attorneys, auditors). It carries the full D53.2
 * content surface (header, chain of custody, cryptographic checks, event manifest, trust model,
 * footer) as plain Java records so any renderer ({@link EvidenceSummaryRenderer} for HTML, {@link
 * EvidenceSummaryPdfRenderer} for PDF, downstream JSON / DOCX builders) consumes one canonical
 * structure.
 *
 * <p>The summary is constructed via {@link #of(VerificationReport, OwpFile, RenderContext)} so the
 * data flow is: {@code (report, file, context) → EvidenceSummary → renderer → bytes}. No
 * presentation logic lives in this record.
 */
public record EvidenceSummary(
        Header header,
        ChainOfCustody chainOfCustody,
        CryptographicChecks cryptographicChecks,
        List<ManifestEntry> eventManifest,
        TrustModel trustModel,
        Footer footer) {

    public EvidenceSummary {
        Objects.requireNonNull(header, "header");
        Objects.requireNonNull(chainOfCustody, "chainOfCustody");
        Objects.requireNonNull(cryptographicChecks, "cryptographicChecks");
        Objects.requireNonNull(eventManifest, "eventManifest");
        Objects.requireNonNull(trustModel, "trustModel");
        Objects.requireNonNull(footer, "footer");
        eventManifest = List.copyOf(eventManifest);
    }

    /** Verdict surfaced in the header banner. Mirrors {@link VerificationReport.Result}. */
    public enum Verdict {
        VERIFIED,
        FAILED
    }

    /** D53.2 §1 — header. */
    public record Header(
            String fileName,
            String fileSha256Hex,
            Instant generatedAt,
            String verifierIdentity,
            Verdict verdict,
            String verdictDetail) {
        public Header {
            Objects.requireNonNull(fileName, "fileName");
            Objects.requireNonNull(fileSha256Hex, "fileSha256Hex");
            Objects.requireNonNull(generatedAt, "generatedAt");
            Objects.requireNonNull(verifierIdentity, "verifierIdentity");
            Objects.requireNonNull(verdict, "verdict");
            Objects.requireNonNull(verdictDetail, "verdictDetail");
        }
    }

    /** D53.2 §2 — chain of custody. */
    public record ChainOfCustody(
            String producerKeyFingerprintHex,
            String producerKeyFingerprintShortHex,
            String producerId,
            String log,
            long eventCount,
            long fromHlc,
            long toHlc,
            String fromHlcUtc,
            String toHlcUtc) {
        public ChainOfCustody {
            Objects.requireNonNull(producerKeyFingerprintHex, "producerKeyFingerprintHex");
            Objects.requireNonNull(
                    producerKeyFingerprintShortHex, "producerKeyFingerprintShortHex");
            Objects.requireNonNull(producerId, "producerId");
            Objects.requireNonNull(log, "log");
            Objects.requireNonNull(fromHlcUtc, "fromHlcUtc");
            Objects.requireNonNull(toHlcUtc, "toHlcUtc");
        }
    }

    /** D53.2 §3 — per-axis cryptographic verdicts pulled from the {@link VerificationReport}. */
    public record CryptographicChecks(
            Map<String, Status> checks, String firstFailureCheck, String firstFailureAttribution) {
        public CryptographicChecks {
            Objects.requireNonNull(checks, "checks");
            checks = new LinkedHashMap<>(checks);
        }

        public enum Status {
            PASS,
            FAIL,
            SKIP
        }

        @Override
        public Map<String, Status> checks() {
            return new LinkedHashMap<>(checks);
        }
    }

    /** D53.2 §4 — one row per anchor / segment-boundary event in the event manifest. */
    public record ManifestEntry(int index, String anchorHashHex, String merklePathSummary) {
        public ManifestEntry {
            Objects.requireNonNull(anchorHashHex, "anchorHashHex");
            Objects.requireNonNull(merklePathSummary, "merklePathSummary");
        }
    }

    /**
     * D53.2 §5 — trust-model statement. Static text per spec; carried in the record so it can be
     * inspected and golden-tested.
     */
    public record TrustModel(String statement, String repositoryUrl, String verifierSiteUrl) {
        public TrustModel {
            Objects.requireNonNull(statement, "statement");
            Objects.requireNonNull(repositoryUrl, "repositoryUrl");
            Objects.requireNonNull(verifierSiteUrl, "verifierSiteUrl");
        }
    }

    /** D53.2 §6 — footer. */
    public record Footer(
            String verifierVersion,
            String cryptographicSuite,
            String owpSpecVersion,
            String technicalSpecVersion) {
        public Footer {
            Objects.requireNonNull(verifierVersion, "verifierVersion");
            Objects.requireNonNull(cryptographicSuite, "cryptographicSuite");
            Objects.requireNonNull(owpSpecVersion, "owpSpecVersion");
            Objects.requireNonNull(technicalSpecVersion, "technicalSpecVersion");
        }
    }

    /**
     * Per-render context capturing the volatile inputs (filename, generation timestamp, verifier
     * identity) the summary needs but the {@link VerificationReport} doesn't carry. Pulled out of
     * the summary itself so callers can supply them deterministically — golden-file tests pin
     * {@link #generatedAt} to a fixed instant.
     */
    public record RenderContext(
            String fileName, Instant generatedAt, String verifierIdentity, byte[] fileBytes) {
        public RenderContext {
            Objects.requireNonNull(fileName, "fileName");
            Objects.requireNonNull(generatedAt, "generatedAt");
            Objects.requireNonNull(verifierIdentity, "verifierIdentity");
            Objects.requireNonNull(fileBytes, "fileBytes");
        }
    }

    /** Project a {@link VerificationReport} + {@link OwpFile} into a structured summary. */
    public static EvidenceSummary of(VerificationReport report, OwpFile file, RenderContext ctx) {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(file, "file");
        Objects.requireNonNull(ctx, "ctx");

        byte[] fileSha = sha256(ctx.fileBytes());
        OndeWitnessProof proof = file.proof();
        ProducerIdentity producer = proof.getProducer();
        ProofSubject subject = proof.getSubject();

        Verdict verdict =
                report.result() == VerificationReport.Result.VERIFIED
                        ? Verdict.VERIFIED
                        : Verdict.FAILED;
        String verdictDetail =
                verdict == Verdict.VERIFIED
                        ? "All cryptographic checks passed."
                        : (report.failure() != null
                                ? report.failure().reason()
                                : "Verification failed.");

        Header header =
                new Header(
                        ctx.fileName(),
                        HexFormat.of().formatHex(fileSha),
                        ctx.generatedAt(),
                        ctx.verifierIdentity(),
                        verdict,
                        verdictDetail);

        String fpHex = producer.getKeyFingerprint();
        String fpShort = fpHex.length() >= 8 ? fpHex.substring(0, 8) : fpHex;
        ChainOfCustody custody =
                new ChainOfCustody(
                        fpHex,
                        fpShort,
                        subject.getProducerId(),
                        subject.getLog(),
                        subject.getEventCount(),
                        subject.getFromHlc(),
                        subject.getToHlc(),
                        formatHlc(subject.getFromHlc()),
                        formatHlc(subject.getToHlc()));

        Map<String, CryptographicChecks.Status> checks = new LinkedHashMap<>();
        for (Map.Entry<String, VerificationReport.CheckStatus> e : report.checks().entrySet()) {
            checks.put(e.getKey(), CryptographicChecks.Status.valueOf(e.getValue().name()));
        }
        VerificationReport.Failure f = report.failure();
        CryptographicChecks crypto =
                new CryptographicChecks(
                        checks, f != null ? f.check() : null, f != null ? f.attribution() : null);

        List<ManifestEntry> manifest = new ArrayList<>();
        for (int i = 0; i < proof.getChainProof().getAnchorsCount(); i++) {
            byte[] anchor = proof.getChainProof().getAnchors(i).toByteArray();
            String pathSummary;
            if (i == 0) {
                pathSummary = "(genesis anchor)";
            } else {
                int pathIdx = i - 1;
                int pathLen = proof.getChainProof().getMerklePaths(pathIdx).size();
                pathSummary =
                        pathLen == 0
                                ? "full-audit (no inclusion proof required)"
                                : pathLen + "-byte inclusion path";
            }
            manifest.add(new ManifestEntry(i, HexFormat.of().formatHex(anchor), pathSummary));
        }

        TrustModel trustModel =
                new TrustModel(
                        "This evidence summary verifies that the records in the analyzed file"
                                + " have not been altered since they were originally signed by the"
                                + " producer. Verification uses cryptographic chain integrity and"
                                + " ECDSA P-256 signature validation against the producer's public"
                                + " key. This attests record integrity since signing; it does not"
                                + " attest to the accuracy or completeness of the records' content,"
                                + " which remains the responsibility of the producer system."
                                + " The Onde verifier is open source (Apache 2.0); this summary"
                                + " can be reproduced by anyone with access to the source .owp file"
                                + " using the onde-verify CLI or the verify.aryamind.ma browser"
                                + " verifier.",
                        "https://github.com/aryamind-tech/onde-verify",
                        "https://verify.aryamind.ma");

        Footer footer =
                new Footer(
                        ctx.verifierIdentity(),
                        "ECDSA-P256-SHA256",
                        "OWP_SPEC v1.1.2",
                        "onde technical spec v3.1.1");

        return new EvidenceSummary(header, custody, crypto, manifest, trustModel, footer);
    }

    /** Render a 32-byte hex hash with 4-byte groups separated by spaces (D53.3). */
    public static String groupHex(String hex) {
        Objects.requireNonNull(hex, "hex");
        StringBuilder sb = new StringBuilder(hex.length() + hex.length() / 8);
        for (int i = 0; i < hex.length(); i++) {
            if (i > 0 && i % 8 == 0) {
                sb.append(' ');
            }
            sb.append(hex.charAt(i));
        }
        return sb.toString();
    }

    private static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String formatHlc(long hlc) {
        // hlc=0 is the canonical "unset" marker; hlc=1 appears in synthetic single-leaf
        // test corpora (e.g. V01 vector-a) and renders as 1970-01-01T00:00:00.001Z without
        // this guard, which looks like a verifier bug in Discovery demos.
        if (hlc <= 1L) {
            return "(unset)";
        }
        try {
            return Instant.ofEpochMilli(hlc).toString();
        } catch (Exception e) {
            return Long.toString(hlc);
        }
    }
}
