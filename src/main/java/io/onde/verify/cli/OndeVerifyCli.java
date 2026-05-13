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
package io.onde.verify.cli;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.onde.verify.OwpFile;
import io.onde.verify.OwpFileReader;
import io.onde.verify.OwpParseException;
import io.onde.verify.OwpVerifier;
import io.onde.verify.VerificationReport;
import io.onde.verify.analysis.AnalysisInterpreter;
import io.onde.verify.analysis.AnalysisSummary;
import io.onde.verify.evidence.EvidenceSummary;
import io.onde.verify.evidence.EvidenceSummaryPdfRenderer;
import io.onde.verify.evidence.EvidenceSummaryRenderer;
import io.onde.verify.spec.OndeWitnessProof;
import io.onde.verify.spec.ProofSubject;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

/**
 * {@code onde-verify} — standalone CLI verifier for {@code .owp} files.
 *
 * <p>Per spec v2.3 §"Onde Modular Architecture", verification MUST work without any Onde
 * infrastructure. This CLI's runtime dependencies are deliberately minimal — protobuf-java,
 * jackson-cbor, BouncyCastle, picocli, plus onde-protocol's preimage/event types — all in
 * onde-verify's compile classpath. There is no transitive dependency on Onde Store, Onde Witness,
 * or any commercial Onde module.
 *
 * <p>Exit codes: {@code 0} VERIFIED, {@code 1} verification failed, {@code 2} usage error, {@code
 * 3} file error.
 */
@Command(
        name = "onde-verify",
        description = "Verify an .owp (Onde Witness Proof) file. Exit 0 = VERIFIED, 1 = FAILED.",
        mixinStandardHelpOptions = true,
        version = "onde-verify 0.1.0")
public final class OndeVerifyCli implements Callable<Integer> {

    // PDFBox + OpenHTMLToPDF emit cosmetic WARNING/INFO chatter on every PDF render
    // (font fallback to LiberationSans for the standard 14 base fonts, CSS word-break
    // unrecognized-property notices) routed to System.err. PDFBox goes through
    // java.util.logging directly; OpenHTMLToPDF goes through its own XRLog framework
    // which sets explicit levels on per-facility child loggers (parent inheritance is
    // not enough). A strong reference to the PDFBox Logger is required because
    // java.util.logging.Logger objects without a held reference can be GC'd, dropping
    // their level configuration. XRLog has its own kill-switch API.
    private static final java.util.logging.Logger PDFBOX_LOGGER =
            java.util.logging.Logger.getLogger("org.apache.pdfbox");

    static {
        PDFBOX_LOGGER.setLevel(java.util.logging.Level.SEVERE);
        com.openhtmltopdf.util.XRLog.setLoggingEnabled(false);
    }

    @Spec CommandLine.Model.CommandSpec spec;

    @Parameters(
            index = "0",
            arity = "0..1",
            description = "Path to the .owp file to verify (required unless a subcommand is used).")
    Path owpFile;

    @Option(
            names = "--public-key",
            description =
                    "Optional pinned producer public key (PEM SubjectPublicKeyInfo). When omitted,"
                            + " the verifier extracts the key from the .owp's ProducerIdentity.")
    Path publicKeyFile;

    @Option(names = "--verbose", description = "Print every check and its detailed attribution.")
    boolean verbose;

    @Option(names = "--json", description = "Emit the verification report as JSON to stdout.")
    boolean json;

    @Option(
            names = "--strict",
            description =
                    "Fail (exit 1) on any T31 advisory warning. Default is to print warnings"
                            + " and continue with whatever the cryptographic checks return.")
    boolean strict;

    @Option(
            names = "--metadata-only",
            description =
                    "Print the .owp header + ProofSubject metadata (event count, HLC range,"
                            + " producer, log) WITHOUT running cryptographic verification."
                            + " Exit 0 on parse success, 3 on file error. NOTE: success here"
                            + " means the bytes parsed, NOT that the proof verified — use"
                            + " full verification (omit this flag) for evidence-grade checks.")
    boolean metadataOnly;

    /** D53.1 / 09.17 Phase 3 — opt-in evidence-summary rendering. */
    enum SummaryFormat {
        none,
        html,
        pdf,
        both
    }

    @Option(
            names = "--summary",
            description =
                    "Emit an evidence summary alongside the plain verification result. Modes:"
                            + " none (default — unchanged behaviour), html (HTML to --summary-out or"
                            + " stdout), pdf (PDF bytes to --summary-out, required), both (writes"
                            + " <prefix>.html and <prefix>.pdf to --summary-out).",
            defaultValue = "none")
    SummaryFormat summary;

    @Option(
            names = "--summary-out",
            description =
                    "Output path for --summary. Required for pdf / both modes; optional for html"
                            + " (defaults to stdout).")
    Path summaryOut;

    /** Exit codes per the §"Acceptance criteria" of prompt 05.03. */
    public static final int EXIT_VERIFIED = 0;

    public static final int EXIT_FAILED = 1;
    public static final int EXIT_USAGE = 2;
    public static final int EXIT_FILE_ERROR = 3;

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();

        if (owpFile == null) {
            spec.commandLine().usage(err);
            return EXIT_USAGE;
        }
        if (!Files.isRegularFile(owpFile)) {
            err.println("error: file not found or not readable: " + owpFile);
            return EXIT_FILE_ERROR;
        }

        OwpFile parsed;
        try {
            parsed = OwpFileReader.read(owpFile);
        } catch (OwpParseException e) {
            return emitParseFailure(out, err, e);
        } catch (IOException e) {
            err.println("error: could not read " + owpFile + ": " + e.getMessage());
            return EXIT_FILE_ERROR;
        }

        if (metadataOnly) {
            return emitMetadataOnly(out, parsed);
        }

        PublicKey pinnedKey = null;
        if (publicKeyFile != null) {
            try {
                pinnedKey = loadPublicKey(publicKeyFile);
            } catch (Exception e) {
                err.println(
                        "error: could not load --public-key "
                                + publicKeyFile
                                + ": "
                                + e.getMessage());
                return EXIT_USAGE;
            }
        }

        VerificationReport report = OwpVerifier.verify(parsed, pinnedKey, /* trusted= */ null);

        if (json) {
            out.println(toJson(parsed, report));
        } else {
            renderText(out, parsed, report);
        }

        // D53.1 / 09.17 Phase 3 — opt-in evidence summary. The summary is a SEPARATE artefact
        // from the plain text/JSON output above; it does not replace it. Default --summary=none
        // preserves all pre-09.17 behaviour byte-for-byte.
        if (summary != null && summary != SummaryFormat.none) {
            try {
                emitSummary(parsed, report, err);
            } catch (IOException e) {
                err.println("error: could not write evidence summary: " + e.getMessage());
                return EXIT_FILE_ERROR;
            }
        }

        if (report.result() == VerificationReport.Result.VERIFIED) {
            if (strict && !report.warnings().isEmpty()) {
                return EXIT_FAILED;
            }
            return EXIT_VERIFIED;
        }
        return EXIT_FAILED;
    }

    /**
     * Resolve the "verification time" stamped onto the rendered evidence summary. By default this
     * is the wall clock at the moment {@code emitSummary} runs. The {@code
     * ONDE_VERIFY_NOW_OVERRIDE} environment variable forces a specific value (interpreted as Unix
     * seconds since epoch); the override exists for long-archive forensic-replay testing — see
     * {@code onde/docs/test-plans/e2e/scenarios/06-long-archive-replay/}. The override affects ONLY
     * the rendered summary's "verification time" metadata; no verdict-affecting code path consults
     * this value (chain integrity / signature / Merkle / schema verification are all
     * time-independent in v0.1.0; per F-15-PARTIAL framework, anchor cert-chain validation is
     * deferred and equally time-independent here).
     */
    private static Instant resolveVerificationTime() {
        String override = System.getenv("ONDE_VERIFY_NOW_OVERRIDE");
        if (override != null && !override.isBlank()) {
            try {
                long epochSec = Long.parseLong(override.trim());
                return Instant.ofEpochSecond(epochSec);
            } catch (NumberFormatException nfe) {
                System.err.println(
                        "warning: ignoring malformed ONDE_VERIFY_NOW_OVERRIDE='"
                                + override
                                + "' (expected Unix epoch seconds); falling back to system clock");
            }
        }
        return Instant.now(Clock.systemUTC());
    }

    /**
     * Render and write the evidence summary in the requested format. Errors propagate to the caller
     * so the CLI can map them to exit code {@link #EXIT_FILE_ERROR}.
     */
    private void emitSummary(OwpFile parsed, VerificationReport report, PrintWriter err)
            throws IOException {
        byte[] fileBytes = Files.readAllBytes(owpFile);
        EvidenceSummary.RenderContext ctx =
                new EvidenceSummary.RenderContext(
                        owpFile.getFileName().toString(),
                        resolveVerificationTime(),
                        "onde-verify 0.1.0",
                        fileBytes);
        EvidenceSummary es = EvidenceSummary.of(report, parsed, ctx);

        switch (summary) {
            case html -> {
                String html = EvidenceSummaryRenderer.render(es);
                if (summaryOut == null) {
                    System.out.print(html);
                } else {
                    Files.writeString(summaryOut, html, StandardCharsets.UTF_8);
                }
            }
            case pdf -> {
                if (summaryOut == null) {
                    err.println("error: --summary pdf requires --summary-out <file>");
                    throw new IOException("--summary pdf requires --summary-out");
                }
                Files.write(summaryOut, EvidenceSummaryPdfRenderer.render(es));
            }
            case both -> {
                if (summaryOut == null) {
                    err.println("error: --summary both requires --summary-out <prefix>");
                    throw new IOException("--summary both requires --summary-out");
                }
                String prefix = summaryOut.toString();
                if (prefix.toLowerCase(Locale.ROOT).endsWith(".html")
                        || prefix.toLowerCase(Locale.ROOT).endsWith(".pdf")) {
                    prefix = prefix.substring(0, prefix.lastIndexOf('.'));
                }
                Path htmlOut = summaryOut.getFileSystem().getPath(prefix + ".html");
                Path pdfOut = summaryOut.getFileSystem().getPath(prefix + ".pdf");
                Files.writeString(
                        htmlOut, EvidenceSummaryRenderer.render(es), StandardCharsets.UTF_8);
                Files.write(pdfOut, EvidenceSummaryPdfRenderer.render(es));
            }
            case none -> {
                /* unreachable due to caller guard */
            }
        }
    }

    /**
     * F-STORE-QUERY-ERGONOMICS item 10 — render parsed header + subject metadata without running
     * cryptographic verification. Exit code 0 means the bytes parsed; it does NOT mean the
     * proof verified. The {@code metadata only} banner makes this contract explicit so an
     * operator never mistakes a successful parse for a successful verification.
     */
    private int emitMetadataOnly(PrintWriter out, OwpFile parsed) {
        var subject = parsed.proof().getSubject();
        var producer = parsed.proof().getProducer();
        if (json) {
            out.println(toJsonMetadata(parsed, subject, producer));
        } else {
            out.println("Onde Proof Metadata (no cryptographic verification performed)");
            out.println("============================================================");
            out.println("File:           " + owpFile);
            out.println("Header version: " + parsed.headerVersion());
            out.println("Payload size:   " + parsed.payloadLength() + " bytes");
            out.println("Content type:   " + parsed.contentType());
            out.println("Encoding:       " + parsed.encoding());
            out.println("Hash alg:       " + parsed.hashAlgorithm());
            out.println("Producer:       " + subject.getProducerId());
            out.println("Producer key:   " + producer.getKeyFingerprint());
            out.println("Log:            " + subject.getLog());
            out.println("Event count:    " + subject.getEventCount());
            out.println("HLC range:      " + formatHlc(subject.getFromHlc())
                            + " .. " + formatHlc(subject.getToHlc()));
            out.println();
            out.println("NOTE: --metadata-only skips cryptographic verification. To verify");
            out.println("the proof's integrity, re-run without --metadata-only.");
        }
        return EXIT_VERIFIED;
    }

    /** Compact JSON encoding for --metadata-only --json. */
    private static String toJsonMetadata(
            OwpFile parsed,
            io.onde.verify.spec.ProofSubject subject,
            io.onde.verify.spec.ProducerIdentity producer) {
        StringBuilder sb = new StringBuilder(256);
        sb.append("{");
        sb.append("\"metadata_only\":true,");
        sb.append("\"header_version\":").append(parsed.headerVersion()).append(",");
        sb.append("\"payload_size\":").append(parsed.payloadLength()).append(",");
        sb.append("\"content_type\":\"").append(escapeJson(parsed.contentType())).append("\",");
        sb.append("\"encoding\":\"").append(escapeJson(parsed.encoding())).append("\",");
        sb.append("\"hash_alg\":\"").append(escapeJson(parsed.hashAlgorithm())).append("\",");
        sb.append("\"producer_id\":\"").append(escapeJson(subject.getProducerId())).append("\",");
        sb.append("\"producer_key_fingerprint\":\"")
                .append(escapeJson(producer.getKeyFingerprint())).append("\",");
        sb.append("\"log\":\"").append(escapeJson(subject.getLog())).append("\",");
        sb.append("\"event_count\":").append(subject.getEventCount()).append(",");
        sb.append("\"from_hlc\":").append(subject.getFromHlc()).append(",");
        sb.append("\"to_hlc\":").append(subject.getToHlc());
        sb.append("}");
        return sb.toString();
    }

    private static String escapeJson(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private int emitParseFailure(PrintWriter out, PrintWriter err, OwpParseException e) {
        // Render a compact failing report using the parse exception so JSON / text output is
        // consistent with cryptographic failures.
        VerificationReport.Builder rb = new VerificationReport.Builder();
        rb.fail("file_format", e.getMessage(), e.attribution());
        VerificationReport report = rb.build();

        OwpFile placeholder =
                new OwpFile(
                        0,
                        0,
                        "",
                        new byte[0],
                        "",
                        "",
                        new byte[0],
                        OndeWitnessProof.getDefaultInstance());

        if (json) {
            out.println(toJson(placeholder, report));
        } else {
            out.println("Onde Proof Verification");
            out.println("========================");
            out.println("File: " + owpFile);
            out.println();
            out.println("Verifying file format ........... FAIL");
            if (verbose) {
                out.println("  attribution: " + e.attribution());
                out.println("  reason:      " + e.getMessage());
            }
            out.println();
            out.println("Result: VERIFICATION FAILED");
            out.println(
                    "Reason: " + e.getMessage() + " (attribution: " + e.attribution() + ")");
        }
        return EXIT_FAILED;
    }

    private void renderText(PrintWriter out, OwpFile parsed, VerificationReport report) {
        OndeWitnessProof proof = parsed.proof();
        ProofSubject subject = proof.getSubject();

        out.println("Onde Proof Verification");
        out.println("========================");
        out.println("File: " + owpFile);
        out.println("Producer: " + subject.getProducerId());
        out.println("Log: " + subject.getLog());
        out.println(
                "Time range: "
                        + formatHlc(subject.getFromHlc())
                        + " .. "
                        + formatHlc(subject.getToHlc()));
        out.println("Events covered: " + subject.getEventCount());
        out.println("Producer key fingerprint: " + proof.getProducer().getKeyFingerprint());
        out.println("Schema version: " + describeSchemaCount(proof));
        out.println();

        for (Map.Entry<String, VerificationReport.CheckStatus> entry : report.checks().entrySet()) {
            String label = entry.getKey();
            String status = entry.getValue().name();
            out.printf("Verifying %-26s %s%n", label.replace('_', ' '), status);
            if (verbose
                    && entry.getValue() == VerificationReport.CheckStatus.FAIL
                    && report.failure() != null
                    && report.failure().check().equals(label)) {
                out.println("  attribution: " + report.failure().attribution());
                out.println("  reason:      " + report.failure().reason());
            }
        }

        AnalysisSummary analysis = AnalysisInterpreter.project(proof);
        java.util.List<String> analysisWarnings = AnalysisInterpreter.warnings(analysis);

        if (verbose && analysis.hasAny()) {
            out.println();
            out.print(AnalysisInterpreter.renderText(analysis));
        }

        if (!report.warnings().isEmpty() || !analysisWarnings.isEmpty()) {
            out.println();
            out.println("Warnings:");
            for (String w : report.warnings()) {
                out.println("  - " + w);
            }
            for (String w : analysisWarnings) {
                out.println("  - " + w);
            }
        }

        out.println();
        if (report.result() == VerificationReport.Result.VERIFIED) {
            out.println("Result: VERIFIED");
        } else {
            out.println("Result: VERIFICATION FAILED");
            if (report.failure() != null) {
                out.println(
                        "Reason: "
                                + report.failure().reason()
                                + " (attribution: "
                                + report.failure().attribution()
                                + ")");
            }
        }
    }

    private String toJson(OwpFile parsed, VerificationReport report) {
        ObjectMapper mapper = new ObjectMapper();
        mapper.enable(SerializationFeature.INDENT_OUTPUT);
        ObjectNode root = mapper.createObjectNode();
        root.put("file", owpFile.toString());
        root.put("result", report.result().name());

        ObjectNode checks = root.putObject("checks");
        for (Map.Entry<String, VerificationReport.CheckStatus> entry : report.checks().entrySet()) {
            checks.put(entry.getKey(), entry.getValue().name());
        }

        ObjectNode subject = root.putObject("subject");
        ProofSubject ps = parsed.proof().getSubject();
        subject.put("producer_id", ps.getProducerId());
        subject.put("log", ps.getLog());
        subject.put("from_hlc", ps.getFromHlc());
        subject.put("to_hlc", ps.getToHlc());
        subject.put("event_count", ps.getEventCount());

        root.put("events_verified", report.eventsVerified());

        AnalysisSummary analysis = AnalysisInterpreter.project(parsed.proof());
        if (analysis.hasAny()) {
            root.set("analysis", AnalysisInterpreter.renderJson(analysis, mapper));
        }

        ArrayNode warnings = root.putArray("warnings");
        for (String w : report.warnings()) {
            warnings.add(w);
        }
        for (String w : AnalysisInterpreter.warnings(analysis)) {
            warnings.add(w);
        }

        if (report.failure() != null) {
            ObjectNode failure = root.putObject("failure");
            failure.put("check", report.failure().check());
            failure.put("reason", report.failure().reason());
            failure.put("attribution", report.failure().attribution());
        }

        try {
            return mapper.writeValueAsString(root);
        } catch (Exception e) {
            return "{\"error\":\"json serialisation failed: " + e.getMessage() + "\"}";
        }
    }

    private static String describeSchemaCount(OndeWitnessProof proof) {
        int count = proof.getSchemas().getSchemasCount();
        if (count == 0) {
            return "(none)";
        }
        if (count == 1) {
            return proof.getSchemas().getSchemas(0).getEventType()
                    + " v"
                    + proof.getSchemas().getSchemas(0).getVersion();
        }
        return count + " schemas";
    }

    private static String formatHlc(long hlc) {
        if (hlc == 0L) {
            return "0";
        }
        try {
            return Instant.ofEpochMilli(hlc).toString();
        } catch (DateTimeException e) {
            return Long.toString(hlc);
        }
    }

    static PublicKey loadPublicKey(Path file) throws IOException, InvalidKeySpecException {
        String pem = Files.readString(file);
        String compact =
                pem.replace("-----BEGIN PUBLIC KEY-----", "")
                        .replace("-----END PUBLIC KEY-----", "")
                        .replaceAll("\\s+", "");
        byte[] der = Base64.getDecoder().decode(compact);
        try {
            return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("EC key factory must be available", e);
        }
    }

    /** CLI main entry point. */
    public static void main(String[] args) {
        CommandLine cmd = new CommandLine(new OndeVerifyCli());
        cmd.addSubcommand("verify-content", new VerifyContentCommand());
        int exit = cmd.execute(args);
        System.exit(exit);
    }
}
