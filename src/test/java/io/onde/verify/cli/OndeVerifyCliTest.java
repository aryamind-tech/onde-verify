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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.onde.verify.OwpFixture;
import io.onde.verify.spec.OndeWitnessProof;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * CLI-level tests: invoke {@code onde-verify <file>} via picocli's in-process executor and assert
 * on exit codes, text output structure, JSON validity, and the {@code --strict} / {@code
 * --public-key} flag behaviour. These run alongside the lower-level {@link
 * io.onde.verify.OwpVerifierTest} to cover the surface a user actually sees.
 */
class OndeVerifyCliTest {

    @TempDir Path tempDir;

    @Test
    void verifiedFileExitsZeroAndPrintsResult(@TempDir Path tmp) throws Exception {
        Path owp = tmp.resolve("ok.owp");
        writeFixture(owp);

        CommandLine cmd = new CommandLine(new OndeVerifyCli());
        StringWriter sw = new StringWriter();
        cmd.setOut(new PrintWriter(sw));
        cmd.setErr(new PrintWriter(new StringWriter()));
        int exit = cmd.execute(owp.toString());

        assertEquals(OndeVerifyCli.EXIT_VERIFIED, exit);
        String out = sw.toString();
        assertTrue(out.contains("Result: VERIFIED"), "expected VERIFIED, got: " + out);
        assertTrue(out.contains("Verifying signature"), "expected signature check line");
    }

    @Test
    void verifiedFileWithJsonFlagEmitsValidJson() throws Exception {
        Path owp = tempDir.resolve("json.owp");
        writeFixture(owp);

        CommandLine cmd = new CommandLine(new OndeVerifyCli());
        StringWriter sw = new StringWriter();
        cmd.setOut(new PrintWriter(sw));
        cmd.setErr(new PrintWriter(new StringWriter()));
        int exit = cmd.execute("--json", owp.toString());

        assertEquals(OndeVerifyCli.EXIT_VERIFIED, exit);

        ObjectMapper mapper = new ObjectMapper();
        JsonNode parsed = mapper.readTree(sw.toString());
        assertEquals("VERIFIED", parsed.get("result").asText());
        assertEquals("PASS", parsed.get("checks").get("signature").asText());
        assertNotNull(parsed.get("subject"));
        assertEquals(1L, parsed.get("events_verified").asLong());
        assertEquals(0, parsed.get("warnings").size());
    }

    @Test
    void tamperedFileExitsOneWithFailureAttribution() throws Exception {
        // Tamper the signature so the cryptographic check fails (vs. the parse-level
        // header.h check that's exercised by the lower-level OwpVerifierTest).
        KeyPair kp = OwpFixture.newKeyPair();
        OndeWitnessProof proof =
                OwpFixture.buildSignedProof(kp, fill((byte) 0x11), "tamper", "x", 99);
        byte[] sig = proof.getProofSignature().toByteArray();
        sig[sig.length - 1] ^= 0x01;
        OndeWitnessProof tampered =
                proof.toBuilder()
                        .setProofSignature(com.google.protobuf.ByteString.copyFrom(sig))
                        .build();
        Path owp = tempDir.resolve("tampered.owp");
        Files.write(owp, OwpFixture.frame(tampered));

        CommandLine cmd = new CommandLine(new OndeVerifyCli());
        StringWriter sw = new StringWriter();
        cmd.setOut(new PrintWriter(sw));
        cmd.setErr(new PrintWriter(new StringWriter()));
        int exit = cmd.execute("--verbose", owp.toString());

        assertEquals(OndeVerifyCli.EXIT_FAILED, exit);
        String out = sw.toString();
        assertTrue(out.contains("VERIFICATION FAILED"), out);
        assertTrue(out.contains("signature"), out);
    }

    @Test
    void missingFileExitsThree() {
        CommandLine cmd = new CommandLine(new OndeVerifyCli());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(new StringWriter()));
        int exit = cmd.execute(tempDir.resolve("nope.owp").toString());
        assertEquals(OndeVerifyCli.EXIT_FILE_ERROR, exit);
    }

    @Test
    void badMagicExitsOneWithFileFormatFailure() throws Exception {
        Path file = tempDir.resolve("not-an-owp.bin");
        Files.write(file, new byte[] {0, 0, 0, 0, 1, 2, 3, 4});
        CommandLine cmd = new CommandLine(new OndeVerifyCli());
        StringWriter out = new StringWriter();
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(new StringWriter()));
        int exit = cmd.execute(file.toString());
        assertEquals(OndeVerifyCli.EXIT_FAILED, exit);
        assertTrue(out.toString().contains("VERIFICATION FAILED"));
        assertTrue(
                out.toString().contains("(attribution: file)"),
                "expected footer attribution suffix: " + out);
    }

    @Test
    void summaryHtmlWritesEvidenceHtmlToOutput() throws Exception {
        Path owp = tempDir.resolve("summary.owp");
        writeFixture(owp);
        Path htmlOut = tempDir.resolve("summary.html");

        CommandLine cmd = new CommandLine(new OndeVerifyCli());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(new StringWriter()));
        int exit =
                cmd.execute(
                        "--summary", "html", "--summary-out", htmlOut.toString(), owp.toString());

        assertEquals(OndeVerifyCli.EXIT_VERIFIED, exit);
        assertTrue(Files.exists(htmlOut));
        String html = Files.readString(htmlOut);
        assertTrue(html.contains("Cryptographic Evidence Summary"), html);
        assertTrue(html.contains("VERIFIED"), html);
    }

    @Test
    void summaryPdfWritesValidPdfToOutput() throws Exception {
        Path owp = tempDir.resolve("summary-pdf.owp");
        writeFixture(owp);
        Path pdfOut = tempDir.resolve("summary.pdf");

        CommandLine cmd = new CommandLine(new OndeVerifyCli());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(new StringWriter()));
        int exit =
                cmd.execute("--summary", "pdf", "--summary-out", pdfOut.toString(), owp.toString());

        assertEquals(OndeVerifyCli.EXIT_VERIFIED, exit);
        assertTrue(Files.exists(pdfOut));
        byte[] pdf = Files.readAllBytes(pdfOut);
        assertTrue(pdf.length > 1024, "PDF should be > 1KB");
        assertTrue(new String(pdf, 0, 8).startsWith("%PDF-1."), "PDF magic missing");
    }

    @Test
    void summaryBothEmitsHtmlAndPdf() throws Exception {
        Path owp = tempDir.resolve("both.owp");
        writeFixture(owp);
        Path prefix = tempDir.resolve("evidence");

        CommandLine cmd = new CommandLine(new OndeVerifyCli());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(new StringWriter()));
        int exit =
                cmd.execute(
                        "--summary", "both", "--summary-out", prefix.toString(), owp.toString());

        assertEquals(OndeVerifyCli.EXIT_VERIFIED, exit);
        assertTrue(Files.exists(tempDir.resolve("evidence.html")));
        assertTrue(Files.exists(tempDir.resolve("evidence.pdf")));
    }

    @Test
    void summaryNoneIsDefaultAndPreservesPlainOutput() throws Exception {
        // Same assertion surface as verifiedFileExitsZeroAndPrintsResult — the --summary opt-in
        // must not perturb default behaviour when omitted.
        Path owp = tempDir.resolve("default.owp");
        writeFixture(owp);
        CommandLine cmd = new CommandLine(new OndeVerifyCli());
        StringWriter sw = new StringWriter();
        cmd.setOut(new PrintWriter(sw));
        cmd.setErr(new PrintWriter(new StringWriter()));
        int exit = cmd.execute(owp.toString());
        assertEquals(OndeVerifyCli.EXIT_VERIFIED, exit);
        assertTrue(sw.toString().contains("Result: VERIFIED"));
    }

    @Test
    void summaryPdfDoesNotLeakLibraryWarningsToStderr() throws Exception {
        // PDFBox + OpenHTMLToPDF route j.u.l. warnings directly to System.err, bypassing
        // picocli's err writer. Capture System.err for the duration of the invocation to
        // confirm the OndeVerifyCli static-init logger suppression keeps it clean.
        Path owp = tempDir.resolve("summary-clean.owp");
        writeFixture(owp);
        Path pdfOut = tempDir.resolve("summary-clean.pdf");

        PrintStream originalErr = System.err;
        ByteArrayOutputStream stderrBuf = new ByteArrayOutputStream();
        System.setErr(new PrintStream(stderrBuf, true, StandardCharsets.UTF_8));
        try {
            CommandLine cmd = new CommandLine(new OndeVerifyCli());
            cmd.setOut(new PrintWriter(new StringWriter()));
            cmd.setErr(new PrintWriter(new StringWriter()));
            int exit =
                    cmd.execute(
                            "--summary",
                            "pdf",
                            "--summary-out",
                            pdfOut.toString(),
                            owp.toString());
            assertEquals(OndeVerifyCli.EXIT_VERIFIED, exit);
            assertTrue(Files.exists(pdfOut), "expected PDF artifact at " + pdfOut);
            assertTrue(Files.size(pdfOut) > 0, "PDF artifact is empty");
        } finally {
            System.setErr(originalErr);
        }

        String stderr = stderrBuf.toString(StandardCharsets.UTF_8);
        // Sentinels from the pre-fix baseline (verified empirically with
        // mvn package + manual --summary pdf invocation):
        //   "Using fallback font ..."          → PDFBox font-fallback WARNING
        //   "is an unrecognized CSS property"  → OpenHTMLToPDF css-parse WARNING
        //   "INFO::"                           → OpenHTMLToPDF XRLog info chatter
        assertFalse(
                stderr.contains("Using fallback font"),
                "PDFBox font-fallback WARNING leaked to stderr:\n" + stderr);
        assertFalse(
                stderr.contains("is an unrecognized CSS property"),
                "OpenHTMLToPDF CSS WARNING leaked to stderr:\n" + stderr);
        assertFalse(
                stderr.contains("INFO::"),
                "OpenHTMLToPDF INFO chatter leaked to stderr:\n" + stderr);
    }

    @Test
    void unknownArgExitsTwoFromPicocli() {
        CommandLine cmd = new CommandLine(new OndeVerifyCli());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(new StringWriter()));
        int exit = cmd.execute("--no-such-flag", "anything.owp");
        // picocli's default unknown-arg exit code is 2, matching our EXIT_USAGE.
        assertEquals(OndeVerifyCli.EXIT_USAGE, exit);
    }

    // ----- helpers -----

    private static void writeFixture(Path target) throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        OndeWitnessProof proof =
                OwpFixture.buildSignedProof(kp, fill((byte) 0x42), "test", "test/producer", 5);
        Files.write(target, OwpFixture.frame(proof));
    }

    private static byte[] fill(byte b) {
        byte[] out = new byte[32];
        Arrays.fill(out, b);
        return out;
    }
}
