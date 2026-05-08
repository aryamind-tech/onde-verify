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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.protobuf.ByteString;
import io.onde.verify.spec.CausalAssessment;
import io.onde.verify.spec.CausalLink;
import io.onde.verify.spec.ChainProof;
import io.onde.verify.spec.CommitmentTimingAnalysis;
import io.onde.verify.spec.ContractProof;
import io.onde.verify.spec.CorroborationAnalysis;
import io.onde.verify.spec.CorroborationConfidence;
import io.onde.verify.spec.HlcConfidence;
import io.onde.verify.spec.OndeWitnessProof;
import io.onde.verify.spec.TimingAssessment;
import org.junit.jupiter.api.Test;

/**
 * Unit tests for {@link AnalysisInterpreter} covering projection, consistency-warning emission, and
 * text/JSON rendering. Each branch of the consistency rules is exercised; the underlying proto
 * messages are constructed inline (no real .owp file needed — the interpreter is a pure function of
 * the proto values).
 */
class AnalysisInterpreterTest {

    @Test
    void emptyProofProjectsToEmptySummary() {
        AnalysisSummary s = AnalysisInterpreter.project(OndeWitnessProof.getDefaultInstance());
        assertFalse(s.hasAny());
        assertEquals(0, s.causalLinks().size());
        assertTrue(AnalysisInterpreter.warnings(s).isEmpty());
        assertEquals("", AnalysisInterpreter.renderText(s));
    }

    @Test
    void corroborationProjectionAndRender() {
        OndeWitnessProof proof =
                OndeWitnessProof.newBuilder()
                        .setChainProof(
                                ChainProof.newBuilder()
                                        .setCorroboration(
                                                CorroborationAnalysis.newBuilder()
                                                        .setCorroborationIndex(2)
                                                        .addCorroboratingProducers("acme/risk")
                                                        .addCorroboratingProducers("globex/audit")
                                                        .setConfidence(
                                                                CorroborationConfidence
                                                                        .CORROBORATION_MEDIUM)))
                        .build();
        AnalysisSummary s = AnalysisInterpreter.project(proof);
        assertTrue(s.hasCorroboration());
        assertTrue(AnalysisInterpreter.warnings(s).isEmpty());
        String text = AnalysisInterpreter.renderText(s);
        assertTrue(text.contains("corroboration_index: 2"), text);
        assertTrue(text.contains("acme/risk"), text);
        assertTrue(text.contains("CORROBORATION_MEDIUM"), text);
    }

    @Test
    void corroborationWithMismatchedProducerListEmitsWarning() {
        OndeWitnessProof proof =
                OndeWitnessProof.newBuilder()
                        .setChainProof(
                                ChainProof.newBuilder()
                                        .setCorroboration(
                                                CorroborationAnalysis.newBuilder()
                                                        .setCorroborationIndex(3)
                                                        .addCorroboratingProducers("only/one")))
                        .build();
        AnalysisSummary s = AnalysisInterpreter.project(proof);
        assertTrue(s.hasCorroboration());
        assertEquals(1, AnalysisInterpreter.warnings(s).size());
    }

    @Test
    void corroborationWithNegativeIndexEmitsWarning() {
        OndeWitnessProof proof =
                OndeWitnessProof.newBuilder()
                        .setChainProof(
                                ChainProof.newBuilder()
                                        .setCorroboration(
                                                CorroborationAnalysis.newBuilder()
                                                        .setCorroborationIndex(-1)))
                        .build();
        AnalysisSummary s = AnalysisInterpreter.project(proof);
        assertEquals(1, AnalysisInterpreter.warnings(s).size());
        assertTrue(AnalysisInterpreter.warnings(s).get(0).contains("negative"));
    }

    @Test
    void commitmentTimingPreTriggerCoherent() {
        OndeWitnessProof proof =
                OndeWitnessProof.newBuilder()
                        .setContract(
                                ContractProof.newBuilder()
                                        .setCommitmentTimingAnalysis(
                                                CommitmentTimingAnalysis.newBuilder()
                                                        .setCommitmentHlc(100)
                                                        .setTriggerHlc(200)
                                                        .setDeltaMs(-100)
                                                        .setAssessment(TimingAssessment.PRE_TRIGGER)
                                                        .setHlcConfidence(HlcConfidence.HLC_HIGH)))
                        .build();
        AnalysisSummary s = AnalysisInterpreter.project(proof);
        assertTrue(s.hasCommitmentTiming());
        assertTrue(AnalysisInterpreter.warnings(s).isEmpty());
    }

    @Test
    void commitmentTimingPreTriggerLabelMismatchEmitsWarning() {
        OndeWitnessProof proof =
                OndeWitnessProof.newBuilder()
                        .setContract(
                                ContractProof.newBuilder()
                                        .setCommitmentTimingAnalysis(
                                                CommitmentTimingAnalysis.newBuilder()
                                                        .setCommitmentHlc(300) // not before
                                                        .setTriggerHlc(200)
                                                        .setDeltaMs(100)
                                                        .setAssessment(
                                                                TimingAssessment.PRE_TRIGGER)))
                        .build();
        AnalysisSummary s = AnalysisInterpreter.project(proof);
        assertEquals(1, AnalysisInterpreter.warnings(s).size());
        assertTrue(AnalysisInterpreter.warnings(s).get(0).contains("PRE_TRIGGER"));
    }

    @Test
    void causalLinkSuspiciousAssessmentEmitsWarning() {
        OndeWitnessProof proof =
                OndeWitnessProof.newBuilder()
                        .setChainProof(
                                ChainProof.newBuilder()
                                        .addCausalLinks(
                                                CausalLink.newBuilder()
                                                        .setFrom(ByteString.copyFrom(new byte[32]))
                                                        .setTo(ByteString.copyFrom(new byte[32]))
                                                        .setAssessment(CausalAssessment.SUSPICIOUS)
                                                        .setNote("clock skew")
                                                        .setDeltaMs(0)))
                        .build();
        AnalysisSummary s = AnalysisInterpreter.project(proof);
        assertEquals(1, s.causalLinks().size());
        assertEquals(1, AnalysisInterpreter.warnings(s).size());
        assertTrue(AnalysisInterpreter.warnings(s).get(0).contains("SUSPICIOUS"));
    }

    @Test
    void causalLinkCoherentEmitsNoWarning() {
        OndeWitnessProof proof =
                OndeWitnessProof.newBuilder()
                        .setChainProof(
                                ChainProof.newBuilder()
                                        .addCausalLinks(
                                                CausalLink.newBuilder()
                                                        .setAssessment(CausalAssessment.COHERENT)))
                        .build();
        AnalysisSummary s = AnalysisInterpreter.project(proof);
        assertEquals(1, s.causalLinks().size());
        assertTrue(AnalysisInterpreter.warnings(s).isEmpty());
    }

    @Test
    void renderJsonShapesAllThreeAnalyses() {
        ObjectMapper mapper = new ObjectMapper();
        AnalysisSummary s =
                new AnalysisSummary(
                        CorroborationAnalysis.newBuilder().setCorroborationIndex(2).build(),
                        CommitmentTimingAnalysis.newBuilder().setDeltaMs(50).build(),
                        java.util.List.of(
                                CausalLink.newBuilder()
                                        .setFrom(ByteString.copyFrom(new byte[32]))
                                        .setTo(ByteString.copyFrom(new byte[32]))
                                        .setAssessment(CausalAssessment.COHERENT)
                                        .build()));
        JsonNode json = AnalysisInterpreter.renderJson(s, mapper);
        assertTrue(json.has("corroboration"));
        assertTrue(json.has("commitment_timing"));
        assertTrue(json.has("causal_links"));
        assertEquals(2, json.get("corroboration").get("index").asInt());
        assertEquals(50, json.get("commitment_timing").get("delta_ms").asInt());
        assertEquals(1, json.get("causal_links").size());
    }
}
