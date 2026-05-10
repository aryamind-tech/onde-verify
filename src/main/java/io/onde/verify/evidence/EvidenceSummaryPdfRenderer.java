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

import com.openhtmltopdf.pdfboxout.PdfRendererBuilder;
import java.io.ByteArrayOutputStream;
import java.io.IOException;

/**
 * D53.8 — PDF rendering via OpenHTMLToPDF (PDFBox backend). Pure Java, no native deps. Takes the
 * same XHTML the {@link EvidenceSummaryRenderer} produces and feeds it to {@link
 * PdfRendererBuilder#run()}.
 *
 * <p>The renderer keeps the HTML &lt;-&gt; PDF flow byte-identical in content: only the page layout
 * differs. That single-source discipline means a regression in one renderer's golden test is caught
 * by the other's structural test, and any spec rewording flows through the same path to both
 * outputs.
 */
public final class EvidenceSummaryPdfRenderer {

    private EvidenceSummaryPdfRenderer() {}

    /** Render the summary as a self-contained PDF byte array. */
    public static byte[] render(EvidenceSummary summary) {
        String html = EvidenceSummaryRenderer.render(summary);
        return renderHtml(html);
    }

    /**
     * Render an arbitrary XHTML string as a PDF. Exposed so tests (and downstream tools) can
     * substitute a custom HTML source — useful when the bundling utility (D53.5) needs to render a
     * multi-file evidence summary that lives outside the single-file {@code EvidenceSummary}
     * record.
     */
    public static byte[] renderHtml(String xhtml) {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            PdfRendererBuilder builder = new PdfRendererBuilder();
            builder.useFastMode();
            builder.withHtmlContent(xhtml, /* baseUri= */ "https://verify.aryamind.ma/");
            builder.toStream(baos);
            builder.run();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("PDF rendering failed: " + e.getMessage(), e);
        }
    }
}
