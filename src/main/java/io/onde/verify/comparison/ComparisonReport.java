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
package io.onde.verify.comparison;

import io.onde.protocol.event.EventHash;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * Detailed report of a {@code .owp} comparison run. Designed to be JSON-serialisable for inclusion
 * in audit deliverables. Each entry refers to events / partitions by identifier strings or {@link
 * EventHash} so the report itself does not carry payload bytes — auditors verify against the
 * original {@code .owp} files.
 *
 * <p>Per SPEC_DECISIONS.md D30, the v1 schema does not carry leaves inline, so {@link
 * #missingFromTarget()} and {@link #extraneousInTarget()} are empty in proof-level comparisons (the
 * engine reports only count + Merkle root deltas). The lists become populated when callers supply
 * paired event lists alongside the {@code .owp}, or when a future schema variant carries leaves.
 *
 * @param result top-level outcome category
 * @param sourceEventCount {@code subject.event_count} of the source proof
 * @param targetEventCount {@code subject.event_count} of the target proof
 * @param missingFromTarget event hashes present in source, absent in target (empty in v1
 *     proof-level comparisons)
 * @param extraneousInTarget event hashes present in target, absent in source (empty in v1
 *     proof-level comparisons)
 * @param differingEvents leaf-level transformation findings (empty in v1 proof-level comparisons;
 *     populated when paired event lists are supplied)
 * @param orderingViolations per-leaf ordering findings (empty in v1 proof-level comparisons)
 * @param perPartitionStats keyed by partition identifier (the v1 default is {@code subject.log});
 *     always single-entry in v1
 * @param sourceIntegrityVerified whether the source side's {@link io.onde.verify.OwpVerifier} run
 *     returned {@code VERIFIED}
 * @param targetIntegrityVerified whether the target side's {@link io.onde.verify.OwpVerifier} run
 *     returned {@code VERIFIED}
 * @param reportTimestamp ISO-8601 instant when the report was generated
 * @param comparisonAlgorithmVersion semver string identifying the comparison algorithm version that
 *     produced this report
 */
public record ComparisonReport(
        ComparisonResult result,
        long sourceEventCount,
        long targetEventCount,
        List<EventHash> missingFromTarget,
        List<EventHash> extraneousInTarget,
        List<DifferingEvent> differingEvents,
        List<OrderingViolation> orderingViolations,
        Map<String, PartitionStats> perPartitionStats,
        boolean sourceIntegrityVerified,
        boolean targetIntegrityVerified,
        String reportTimestamp,
        String comparisonAlgorithmVersion) {

    /**
     * Comparison algorithm identifier — bumped if the comparison logic changes outcome semantics.
     */
    public static final String ALGORITHM_VERSION = "1.0.0";

    public ComparisonReport {
        Objects.requireNonNull(result, "result");
        Objects.requireNonNull(missingFromTarget, "missingFromTarget");
        Objects.requireNonNull(extraneousInTarget, "extraneousInTarget");
        Objects.requireNonNull(differingEvents, "differingEvents");
        Objects.requireNonNull(orderingViolations, "orderingViolations");
        Objects.requireNonNull(perPartitionStats, "perPartitionStats");
        Objects.requireNonNull(reportTimestamp, "reportTimestamp");
        Objects.requireNonNull(comparisonAlgorithmVersion, "comparisonAlgorithmVersion");
        // Defensive copies — the report is effectively immutable from the caller's POV.
        missingFromTarget = List.copyOf(missingFromTarget);
        extraneousInTarget = List.copyOf(extraneousInTarget);
        differingEvents = List.copyOf(differingEvents);
        orderingViolations = List.copyOf(orderingViolations);
        // TreeMap so JSON output is deterministic.
        perPartitionStats = Collections.unmodifiableMap(new TreeMap<>(perPartitionStats));
    }

    /** Whether the streams are equivalent — the only successful outcome. */
    public boolean isEquivalent() {
        return result == ComparisonResult.EQUIVALENT;
    }

    /** Single-line human-readable summary suitable for CLI / log output. */
    public String summary() {
        return switch (result) {
            case EQUIVALENT ->
                    "Equivalent: " + sourceEventCount + " events match (Merkle root agrees)";
            case SOURCE_HAS_MORE ->
                    "Source has more events: source="
                            + sourceEventCount
                            + " target="
                            + targetEventCount;
            case TARGET_HAS_MORE ->
                    "Target has more events: source="
                            + sourceEventCount
                            + " target="
                            + targetEventCount;
            case EVENTS_DIFFER ->
                    "Counts match but Merkle root differs ("
                            + sourceEventCount
                            + " events on each side)";
            case ORDERING_VIOLATED ->
                    "Time-window endpoints do not align ("
                            + orderingViolations.size()
                            + " ordering finding"
                            + (orderingViolations.size() == 1 ? "" : "s")
                            + ")";
            case INTEGRITY_FAILED ->
                    "Cryptographic integrity failed (source="
                            + (sourceIntegrityVerified ? "ok" : "fail")
                            + ", target="
                            + (targetIntegrityVerified ? "ok" : "fail")
                            + ")";
            case MULTIPLE_ISSUES -> "Multiple categories of difference; see report detail";
        };
    }

    /**
     * Per-leaf transformation finding — same partition / position, different hash. Populated only
     * when callers supply paired event lists; empty in v1 proof-level comparisons.
     */
    public record DifferingEvent(
            EventHash sourceHash, EventHash targetHash, String partition, long sourcePosition) {}

    /** Per-leaf ordering finding — empty in v1 proof-level comparisons. */
    public record OrderingViolation(
            EventHash event, String partition, long expectedPosition, long actualPosition) {}

    /** Per-partition counts and overlaps. */
    public record PartitionStats(
            long sourceCount,
            long targetCount,
            long matchingCount,
            long missingCount,
            long differingCount) {}
}
