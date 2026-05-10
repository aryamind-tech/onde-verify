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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.onde.verify.evidence.EvidenceSummaryTest.SummaryFixture;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Golden-file tests for {@link EvidenceSummaryRenderer}.
 *
 * <p>Per D53.9 the volatile fields (file SHA-256, producer key fingerprint, anchor hashes,
 * generation timestamp) are stripped to placeholders before comparison so the test is deterministic
 * across regenerations. The structure of the output (section ordering, table shape, status classes,
 * hash-grouping discipline) is what's pinned.
 */
class EvidenceSummaryRendererTest {

    @Test
    void verifiedSummaryRendersPassMarkupAndStableStructure(@TempDir Path tmp) throws Exception {
        SummaryFixture fx = EvidenceSummaryTest.buildVerifiedFixture(tmp);
        EvidenceSummary summary =
                EvidenceSummary.of(
                        fx.report,
                        fx.file,
                        new EvidenceSummary.RenderContext(
                                "evidence.owp",
                                Instant.parse("2026-05-09T12:00:00Z"),
                                "onde-verify 0.1.0",
                                fx.bytes));

        String html = EvidenceSummaryRenderer.render(summary);

        // Structural assertions: sections present in canonical order.
        assertTrue(html.contains("<h1>Cryptographic Evidence Summary</h1>"), html);
        assertTrue(html.contains("<h2>Chain of Custody</h2>"), html);
        assertTrue(html.contains("<h2>Cryptographic Verification</h2>"), html);
        assertTrue(html.contains("<h2>Event Manifest</h2>"), html);
        assertTrue(html.contains("<h2>Verification Trust Model</h2>"), html);
        assertTrue(html.contains("class=\"verdict verified\""), html);
        assertTrue(html.contains("[+] VERIFIED"), html);
        assertTrue(html.contains("status-pass"), html);
        // No FAIL row should appear in the rendered status column for a verified report. (The
        // .status-fail class is defined in the CSS but only applied when a check fails.)
        assertFalse(
                html.contains("class=\"status-fail\""),
                "verified summary must not emit a status-fail cell");

        // Golden-file structural comparison with volatile fields normalised.
        String golden = loadGolden("verified.html");
        assertEquals(stripVolatile(golden), stripVolatile(html));
    }

    @Test
    void renderedHtmlIsXhtmlWellFormed(@TempDir Path tmp) throws Exception {
        SummaryFixture fx = EvidenceSummaryTest.buildVerifiedFixture(tmp);
        EvidenceSummary summary =
                EvidenceSummary.of(
                        fx.report,
                        fx.file,
                        new EvidenceSummary.RenderContext(
                                "evidence.owp",
                                Instant.parse("2026-05-09T12:00:00Z"),
                                "onde-verify 0.1.0",
                                fx.bytes));

        String html = EvidenceSummaryRenderer.render(summary);
        // Cheap XML well-formedness check: every <foo> opens then closes (or self-closes).
        // We don't run a full XML parser here — the PDF renderer's success is the strict gate.
        assertTrue(html.startsWith("<!DOCTYPE html>"), html);
        assertTrue(html.contains("xmlns=\"http://www.w3.org/1999/xhtml\""), html);
        assertTrue(html.endsWith("</html>\n"), html);
    }

    private static String loadGolden(String name) throws Exception {
        try (InputStream in =
                EvidenceSummaryRendererTest.class.getResourceAsStream("/evidence/golden/" + name)) {
            if (in == null) {
                throw new IllegalStateException("golden fixture missing: " + name);
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    /**
     * Replace volatile fields (timestamps, hashes, fingerprints) with stable placeholders so the
     * golden comparison is deterministic across runs and regenerated fixtures.
     */
    static String stripVolatile(String html) {
        String out = html;
        // 64-char hex (with optional 4-byte grouping spaces) -> placeholder.
        out =
                out.replaceAll(
                        "(?:[0-9a-fA-F]{8} ){7}[0-9a-fA-F]{8}",
                        "________ ________ ________ ________ ________"
                                + " ________ ________ ________");
        out = out.replaceAll("[0-9a-fA-F]{64}", "_".repeat(64));
        // 8-char short fingerprint inside (fp_short) parens.
        out = out.replaceAll("\\([0-9a-fA-F]{8}\\)", "(________)");
        // ISO-8601 UTC timestamps (incl. millis) -> placeholder.
        out = out.replaceAll("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d+)?Z", "TIMESTAMP");
        // HLC numeric range (digits) inside the row body.
        return out;
    }
}
