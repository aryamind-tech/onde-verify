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

import java.util.Map;

/**
 * Renders an {@link EvidenceSummary} into HTML following the D53.3 visual design discipline: serif
 * body type, conservative palette (status-only colour), tabular data in actual tables, grouped-hex
 * hash rendering, print-friendly layout (no background colours that disappear under print,
 * page-breaks at section boundaries via {@code page-break-before}).
 *
 * <p>The renderer is deliberately a single static method that emits a self-contained HTML document
 * with inline CSS — no external assets, no JavaScript, no internet dependency. The same HTML is
 * consumed unchanged by the PDF renderer (D53.8) and by the browser verifier site, so the two
 * outputs stay byte-identical in content.
 *
 * <p>Output is also XHTML-strict so OpenHTMLToPDF (which expects well-formed XML) can render it
 * without preprocessing — no unclosed tags, all attribute values quoted, lowercase tag names.
 */
public final class EvidenceSummaryRenderer {

    private EvidenceSummaryRenderer() {}

    /** Render a complete HTML document for the supplied summary. */
    public static String render(EvidenceSummary summary) {
        StringBuilder sb = new StringBuilder(8192);
        sb.append("<!DOCTYPE html>\n");
        sb.append("<html lang=\"en\" xmlns=\"http://www.w3.org/1999/xhtml\">\n");
        sb.append("<head>\n");
        sb.append("<meta charset=\"utf-8\"/>\n");
        sb.append("<title>Cryptographic Evidence Summary</title>\n");
        sb.append("<style>\n").append(css()).append("</style>\n");
        sb.append("</head>\n");
        sb.append("<body>\n");

        sb.append("<main class=\"evidence-summary\">\n");
        renderHeader(sb, summary);
        renderChainOfCustody(sb, summary);
        renderCryptographicChecks(sb, summary);
        renderEventManifest(sb, summary);
        renderTrustModel(sb, summary);
        renderFooter(sb, summary);
        sb.append("</main>\n");
        sb.append("</body>\n");
        sb.append("</html>\n");
        return sb.toString();
    }

    private static String css() {
        // D53.3: serif body, conservative palette, no gradients, no rounded corners, no shadows.
        // Status colours are reserved for verdict + per-check status only. Page-breaks at
        // section boundaries so PDF output paginates predictably.
        return "html, body { margin: 0; padding: 0; background: #ffffff; color: #1a1a1a; }\n"
                + "body { font-family: 'Georgia', 'Times New Roman', serif; font-size: 11pt;"
                + " line-height: 1.45; }\n"
                + "main.evidence-summary { max-width: 720px; margin: 0 auto; padding: 24pt; }\n"
                + "h1 { font-size: 18pt; margin: 0 0 4pt 0; font-weight: normal; }\n"
                + "h2 { font-size: 13pt; margin: 18pt 0 6pt 0; font-weight: bold;"
                + " border-bottom: 1px solid #1a1a1a; padding-bottom: 2pt; }\n"
                + "section.custody, section.checks, section.manifest, section.trust-model {"
                + " page-break-before: auto; }\n"
                + "section + section { margin-top: 18pt; }\n"
                + ".verdict { padding: 8pt 12pt; border: 2px solid #1a1a1a; margin: 8pt 0;"
                + " font-size: 12pt; }\n"
                + ".verdict.verified { border-color: #1e7c34; color: #1e7c34; }\n"
                + ".verdict.failed { border-color: #c5221f; color: #c5221f; }\n"
                + ".verdict-label { font-weight: bold; letter-spacing: 0.05em; }\n"
                + ".verdict-detail { display: block; margin-top: 4pt; font-size: 10pt;"
                + " color: #1a1a1a; }\n"
                + "table { width: 100%; border-collapse: collapse; margin-top: 4pt; }\n"
                + "th, td { padding: 4pt 6pt; text-align: left; vertical-align: top;"
                + " border-bottom: 1px solid #d0d0d0; font-size: 10pt; }\n"
                + "th { font-weight: normal; color: #555555; width: 35%; }\n"
                + ".hash, code, .mono { font-family: 'Courier New', 'Liberation Mono',"
                + " monospace; font-size: 10pt; word-break: break-all; }\n"
                + ".status-pass { color: #1e7c34; font-weight: bold; }\n"
                + ".status-fail { color: #c5221f; font-weight: bold; }\n"
                + ".status-skip { color: #555555; }\n"
                + ".attribution { margin-top: 6pt; padding: 6pt 8pt;"
                + " border-left: 3px solid #c5221f; font-size: 10pt; }\n"
                + "p.trust { font-size: 10pt; }\n"
                + "footer.spec-footer { margin-top: 24pt; padding-top: 8pt;"
                + " border-top: 1px solid #1a1a1a; font-size: 9pt; color: #555555; }\n"
                + "footer.spec-footer table th { color: #555555; }\n";
    }

    private static void renderHeader(StringBuilder sb, EvidenceSummary s) {
        EvidenceSummary.Header h = s.header();
        sb.append("<header class=\"summary-header\">\n");
        sb.append("<h1>Cryptographic Evidence Summary</h1>\n");
        String verdictClass =
                h.verdict() == EvidenceSummary.Verdict.VERIFIED ? "verified" : "failed";
        String verdictSymbol = h.verdict() == EvidenceSummary.Verdict.VERIFIED ? "[+]" : "[!]";
        sb.append("<div class=\"verdict ").append(verdictClass).append("\">\n");
        sb.append("<span class=\"verdict-label\">")
                .append(verdictSymbol)
                .append(' ')
                .append(h.verdict().name())
                .append("</span>\n");
        sb.append("<span class=\"verdict-detail\">")
                .append(escape(h.verdictDetail()))
                .append("</span>\n");
        sb.append("</div>\n");
        sb.append("<table>\n<tbody>\n");
        row(sb, "File analyzed", escape(h.fileName()));
        row(
                sb,
                "File SHA-256",
                "<span class=\"hash\">" + EvidenceSummary.groupHex(h.fileSha256Hex()) + "</span>");
        row(sb, "Generated (UTC)", escape(h.generatedAt().toString()));
        row(sb, "Verifier identity", escape(h.verifierIdentity()));
        sb.append("</tbody>\n</table>\n");
        sb.append("</header>\n");
    }

    private static void renderChainOfCustody(StringBuilder sb, EvidenceSummary s) {
        EvidenceSummary.ChainOfCustody c = s.chainOfCustody();
        sb.append("<section class=\"custody\">\n");
        sb.append("<h2>Chain of Custody</h2>\n");
        sb.append("<table>\n<tbody>\n");
        row(sb, "Producer identifier", escape(c.producerId()));
        row(sb, "Log identifier", escape(c.log()));
        row(
                sb,
                "Producer key fingerprint",
                "<span class=\"hash\">"
                        + EvidenceSummary.groupHex(c.producerKeyFingerprintHex())
                        + "</span><br/><span class=\"mono\">("
                        + escape(c.producerKeyFingerprintShortHex())
                        + ")</span>");
        row(sb, "Events covered", Long.toString(c.eventCount()));
        row(
                sb,
                "HLC range",
                escape(c.fromHlc() + " -> " + c.toHlc())
                        + "<br/>"
                        + escape(c.fromHlcUtc() + " -> " + c.toHlcUtc()));
        sb.append("</tbody>\n</table>\n");
        sb.append("</section>\n");
    }

    private static void renderCryptographicChecks(StringBuilder sb, EvidenceSummary s) {
        EvidenceSummary.CryptographicChecks c = s.cryptographicChecks();
        sb.append("<section class=\"checks\">\n");
        sb.append("<h2>Cryptographic Verification</h2>\n");
        sb.append("<table>\n<thead>\n<tr><th>Check</th><th>Status</th></tr>\n</thead>\n<tbody>\n");
        for (Map.Entry<String, EvidenceSummary.CryptographicChecks.Status> e :
                c.checks().entrySet()) {
            sb.append("<tr><td>")
                    .append(escape(humanise(e.getKey())))
                    .append("</td><td class=\"status-")
                    .append(e.getValue().name().toLowerCase())
                    .append("\">")
                    .append(statusSymbol(e.getValue()))
                    .append(' ')
                    .append(e.getValue().name())
                    .append("</td></tr>\n");
        }
        sb.append("</tbody>\n</table>\n");
        if (c.firstFailureCheck() != null) {
            sb.append("<div class=\"attribution\">\n");
            sb.append("<strong>First failure attribution.</strong> ");
            sb.append("Check: <span class=\"mono\">")
                    .append(escape(c.firstFailureCheck()))
                    .append("</span>; attributed to: <span class=\"mono\">")
                    .append(escape(c.firstFailureAttribution()))
                    .append("</span>.\n");
            sb.append("</div>\n");
        }
        sb.append("</section>\n");
    }

    private static void renderEventManifest(StringBuilder sb, EvidenceSummary s) {
        sb.append("<section class=\"manifest\">\n");
        sb.append("<h2>Event Manifest</h2>\n");
        sb.append(
                "<table>\n<thead>\n<tr><th>#</th><th>Anchor (SHA-256)</th>"
                        + "<th>Inclusion path</th></tr>\n</thead>\n<tbody>\n");
        for (EvidenceSummary.ManifestEntry m : s.eventManifest()) {
            sb.append("<tr><td>")
                    .append(m.index())
                    .append("</td><td class=\"hash\">")
                    .append(EvidenceSummary.groupHex(m.anchorHashHex()))
                    .append("</td><td>")
                    .append(escape(m.merklePathSummary()))
                    .append("</td></tr>\n");
        }
        sb.append("</tbody>\n</table>\n");
        sb.append("</section>\n");
    }

    private static void renderTrustModel(StringBuilder sb, EvidenceSummary s) {
        EvidenceSummary.TrustModel t = s.trustModel();
        sb.append("<section class=\"trust-model\">\n");
        sb.append("<h2>Verification Trust Model</h2>\n");
        sb.append("<p class=\"trust\">").append(escape(t.statement())).append("</p>\n");
        sb.append("<p class=\"trust\">Source: <span class=\"mono\">")
                .append(escape(t.repositoryUrl()))
                .append("</span><br/>Browser verifier: <span class=\"mono\">")
                .append(escape(t.verifierSiteUrl()))
                .append("</span></p>\n");
        sb.append("</section>\n");
    }

    private static void renderFooter(StringBuilder sb, EvidenceSummary s) {
        EvidenceSummary.Footer f = s.footer();
        sb.append("<footer class=\"spec-footer\">\n");
        sb.append("<table>\n<tbody>\n");
        row(sb, "Verifier version", escape(f.verifierVersion()));
        row(sb, "Cryptographic suite", escape(f.cryptographicSuite()));
        row(sb, "OWP specification", escape(f.owpSpecVersion()));
        row(sb, "Onde technical specification", escape(f.technicalSpecVersion()));
        sb.append("</tbody>\n</table>\n");
        sb.append("</footer>\n");
    }

    private static void row(StringBuilder sb, String label, String value) {
        sb.append("<tr><th>")
                .append(escape(label))
                .append("</th><td>")
                .append(value)
                .append("</td></tr>\n");
    }

    private static String humanise(String checkName) {
        return checkName.replace('_', ' ');
    }

    private static String statusSymbol(EvidenceSummary.CryptographicChecks.Status s) {
        return switch (s) {
            case PASS -> "[+]";
            case FAIL -> "[!]";
            case SKIP -> "[-]";
        };
    }

    private static String escape(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '&' -> out.append("&amp;");
                case '<' -> out.append("&lt;");
                case '>' -> out.append("&gt;");
                case '"' -> out.append("&quot;");
                case '\'' -> out.append("&#39;");
                default -> out.append(c);
            }
        }
        return out.toString();
    }
}
