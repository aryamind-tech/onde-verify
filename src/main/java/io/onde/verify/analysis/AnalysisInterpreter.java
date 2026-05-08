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
package io.onde.verify.analysis;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.onde.verify.spec.CausalAssessment;
import io.onde.verify.spec.CausalLink;
import io.onde.verify.spec.CommitmentTimingAnalysis;
import io.onde.verify.spec.CorroborationAnalysis;
import io.onde.verify.spec.OndeWitnessProof;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;

/**
 * Projects an {@link OndeWitnessProof} into a {@link AnalysisSummary}, runs internal consistency
 * checks, and emits human-readable / JSON renderings.
 *
 * <p>Per spec §T31 ("Onde Witness proves. These extensions interpret.") the interpreter does NOT:
 *
 * <ul>
 *   <li>Recompute the analyses — that requires Onde Store data and lives in {@code
 *       io.onde.store.witness.analysis} (BUSL).
 *   <li>Affect the cryptographic VERIFIED / FAILED outcome — every issue surfaces as a warning.
 * </ul>
 *
 * <p>Consistency checks performed (advisory):
 *
 * <ul>
 *   <li>Corroboration index ≥ 0; producer list size matches index when both are populated.
 *   <li>Commitment timing assessment matches the sign of {@code delta_ms}: {@code PRE_TRIGGER}
 *       expects {@code commitment_hlc < trigger_hlc}; {@code POST_TRIGGER} the reverse; {@code
 *       SIMULTANEOUS} expects {@code |delta_ms| < 1}. Inconsistencies raise a warning
 *       attribution-tagged at {@code CommitmentTimingAnalysis}.
 *   <li>Causal-link assessments enumerated as warnings when {@code SUSPICIOUS} or {@code
 *       IMPOSSIBLE}.
 * </ul>
 */
public final class AnalysisInterpreter {

    private AnalysisInterpreter() {}

    /**
     * Project the analysis fields out of {@code proof} into a single summary record. Always
     * non-null; missing components default to their proto default-instance and {@link
     * AnalysisSummary#hasAny()} reports {@code false}.
     */
    public static AnalysisSummary project(OndeWitnessProof proof) {
        Objects.requireNonNull(proof, "proof");
        CorroborationAnalysis corroboration =
                proof.hasChainProof()
                        ? proof.getChainProof().getCorroboration()
                        : CorroborationAnalysis.getDefaultInstance();
        CommitmentTimingAnalysis timing =
                proof.hasContract() && proof.getContract().hasCommitmentTimingAnalysis()
                        ? proof.getContract().getCommitmentTimingAnalysis()
                        : CommitmentTimingAnalysis.getDefaultInstance();
        List<CausalLink> causal =
                proof.hasChainProof() ? proof.getChainProof().getCausalLinksList() : List.of();
        return new AnalysisSummary(corroboration, timing, causal);
    }

    /**
     * Emit advisory warnings about analysis content that is internally inconsistent or that carries
     * low-confidence T31 findings. Returns an empty list when the summary is empty or uniformly
     * clean. Each warning is a single human-readable string suitable for CLI output.
     */
    public static List<String> warnings(AnalysisSummary summary) {
        Objects.requireNonNull(summary, "summary");
        List<String> out = new ArrayList<>();

        if (summary.hasCorroboration()) {
            CorroborationAnalysis c = summary.corroboration();
            if (c.getCorroborationIndex() < 0) {
                out.add(
                        "T31 corroboration_index is negative ("
                                + c.getCorroborationIndex()
                                + ") — analysis is internally inconsistent; treat as advisory");
            }
            if (c.getCorroborationIndex() > 0
                    && c.getCorroboratingProducersCount() > 0
                    && c.getCorroborationIndex() != c.getCorroboratingProducersCount()) {
                out.add(
                        "T31 corroboration_index ("
                                + c.getCorroborationIndex()
                                + ") does not match corroborating_producers list size ("
                                + c.getCorroboratingProducersCount()
                                + ")");
            }
        }

        if (summary.hasCommitmentTiming()) {
            CommitmentTimingAnalysis t = summary.commitmentTiming();
            switch (t.getAssessment()) {
                case PRE_TRIGGER:
                    if (t.getCommitmentHlc() >= t.getTriggerHlc()) {
                        out.add(
                                "T31 commitment_timing labelled PRE_TRIGGER but commitment_hlc ("
                                        + t.getCommitmentHlc()
                                        + ") is not before trigger_hlc ("
                                        + t.getTriggerHlc()
                                        + ")");
                    }
                    break;
                case POST_TRIGGER:
                    if (t.getCommitmentHlc() <= t.getTriggerHlc()) {
                        out.add(
                                "T31 commitment_timing labelled POST_TRIGGER but commitment_hlc ("
                                        + t.getCommitmentHlc()
                                        + ") is not after trigger_hlc ("
                                        + t.getTriggerHlc()
                                        + ")");
                    }
                    break;
                case SIMULTANEOUS:
                    if (Math.abs(t.getDeltaMs()) > 1) {
                        out.add(
                                "T31 commitment_timing labelled SIMULTANEOUS but delta_ms is "
                                        + t.getDeltaMs());
                    }
                    break;
                default:
                    // UNRECOGNIZED / unknown enum values: surface conservatively.
                    out.add("T31 commitment_timing.assessment is an unrecognised enum value");
                    break;
            }
        }

        for (CausalLink link : summary.causalLinks()) {
            if (link.getAssessment() == CausalAssessment.SUSPICIOUS
                    || link.getAssessment() == CausalAssessment.IMPOSSIBLE) {
                out.add(
                        "T31 causal-link "
                                + describeLink(link)
                                + " — "
                                + link.getAssessment().name()
                                + (link.getNote().isEmpty() ? "" : ": " + link.getNote()));
            }
        }
        return out;
    }

    /** Render a human-readable summary block. Empty string when no analysis is present. */
    public static String renderText(AnalysisSummary summary) {
        Objects.requireNonNull(summary, "summary");
        if (!summary.hasAny()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("Analysis (T31 advisory):\n");
        if (summary.hasCorroboration()) {
            CorroborationAnalysis c = summary.corroboration();
            sb.append("  corroboration_index: ").append(c.getCorroborationIndex());
            if (c.getCorroboratingProducersCount() > 0) {
                sb.append(" (")
                        .append(String.join(", ", c.getCorroboratingProducersList()))
                        .append(')');
            }
            sb.append("  confidence=").append(c.getConfidence().name());
            if (!c.getNote().isEmpty()) {
                sb.append(" — ").append(c.getNote());
            }
            sb.append('\n');
        }
        if (summary.hasCommitmentTiming()) {
            CommitmentTimingAnalysis t = summary.commitmentTiming();
            sb.append("  commitment_timing: ")
                    .append(t.getAssessment().name())
                    .append(" delta_ms=")
                    .append(t.getDeltaMs())
                    .append(" hlc_confidence=")
                    .append(t.getHlcConfidence().name())
                    .append('\n');
        }
        if (!summary.causalLinks().isEmpty()) {
            sb.append("  causal_links:\n");
            for (CausalLink link : summary.causalLinks()) {
                sb.append("    - ")
                        .append(link.getAssessment().name())
                        .append(' ')
                        .append(describeLink(link))
                        .append(" delta_ms=")
                        .append(link.getDeltaMs());
                if (!link.getNote().isEmpty()) {
                    sb.append(" — ").append(link.getNote());
                }
                sb.append('\n');
            }
        }
        return sb.toString();
    }

    /** Render the analysis as a JSON object suitable for embedding under an "analysis" key. */
    public static JsonNode renderJson(AnalysisSummary summary, ObjectMapper mapper) {
        Objects.requireNonNull(summary, "summary");
        Objects.requireNonNull(mapper, "mapper");
        ObjectNode root = mapper.createObjectNode();

        if (summary.hasCorroboration()) {
            CorroborationAnalysis c = summary.corroboration();
            ObjectNode cor = root.putObject("corroboration");
            cor.put("index", c.getCorroborationIndex());
            cor.put("confidence", c.getConfidence().name());
            if (c.getCorroboratingProducersCount() > 0) {
                ArrayNode producers = cor.putArray("producers");
                for (String p : c.getCorroboratingProducersList()) {
                    producers.add(p);
                }
            }
            if (!c.getNote().isEmpty()) {
                cor.put("note", c.getNote());
            }
        }

        if (summary.hasCommitmentTiming()) {
            CommitmentTimingAnalysis t = summary.commitmentTiming();
            ObjectNode timing = root.putObject("commitment_timing");
            timing.put("assessment", t.getAssessment().name());
            timing.put("delta_ms", t.getDeltaMs());
            timing.put("commitment_hlc", t.getCommitmentHlc());
            timing.put("trigger_hlc", t.getTriggerHlc());
            timing.put("hlc_confidence", t.getHlcConfidence().name());
        }

        if (!summary.causalLinks().isEmpty()) {
            ArrayNode links = root.putArray("causal_links");
            for (CausalLink link : summary.causalLinks()) {
                ObjectNode l = links.addObject();
                l.put("from", HexFormat.of().formatHex(link.getFrom().toByteArray()));
                l.put("to", HexFormat.of().formatHex(link.getTo().toByteArray()));
                l.put("assessment", link.getAssessment().name());
                l.put("delta_ms", link.getDeltaMs());
                if (!link.getNote().isEmpty()) {
                    l.put("note", link.getNote());
                }
            }
        }
        return root;
    }

    private static String describeLink(CausalLink link) {
        return HexFormat.of().formatHex(link.getFrom().toByteArray()).substring(0, 12)
                + "→"
                + HexFormat.of().formatHex(link.getTo().toByteArray()).substring(0, 12);
    }
}
