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

import io.onde.verify.spec.CausalLink;
import io.onde.verify.spec.CommitmentTimingAnalysis;
import io.onde.verify.spec.CorroborationAnalysis;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Java-side aggregator for the three T31 analysis extensions defined inline within {@code
 * OndeWitnessProof} per SPEC_DECISIONS.md D28:
 *
 * <ul>
 *   <li>{@link CorroborationAnalysis} — {@code chain_proof.corroboration} (T31 §36.1).
 *   <li>{@link CommitmentTimingAnalysis} — {@code contract.commitment_timing_analysis} (T31 §36.2).
 *   <li>{@link CausalLink} list — {@code chain_proof.causal_links} (T31 §36.3).
 * </ul>
 *
 * <p>Each component is optional. {@link #hasAny()} reports whether any analysis is present at all;
 * this lets the CLI suppress an empty analysis section in text output. {@link AnalysisInterpreter}
 * is responsible for projecting the proof into this record.
 *
 * <p>Per T31 these analyses are advisory only — they enhance interpretability and never affect the
 * cryptographic VERIFIED/FAILED outcome. {@link AnalysisInterpreter} consequently emits warnings,
 * never failures.
 */
public record AnalysisSummary(
        CorroborationAnalysis corroboration,
        CommitmentTimingAnalysis commitmentTiming,
        List<CausalLink> causalLinks) {

    public AnalysisSummary {
        Objects.requireNonNull(causalLinks, "causalLinks");
        causalLinks = List.copyOf(causalLinks);
    }

    /** Empty summary — used when the proof carries no analysis data at all. */
    public static AnalysisSummary empty() {
        return new AnalysisSummary(
                CorroborationAnalysis.getDefaultInstance(),
                CommitmentTimingAnalysis.getDefaultInstance(),
                Collections.emptyList());
    }

    /** True if any analysis component carries non-default content. */
    public boolean hasAny() {
        return hasCorroboration() || hasCommitmentTiming() || !causalLinks.isEmpty();
    }

    /** True if {@code corroboration} is non-default (some analyzer populated it). */
    public boolean hasCorroboration() {
        return !corroboration.equals(CorroborationAnalysis.getDefaultInstance());
    }

    /** True if {@code commitment_timing} is non-default. */
    public boolean hasCommitmentTiming() {
        return !commitmentTiming.equals(CommitmentTimingAnalysis.getDefaultInstance());
    }
}
