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

import io.onde.verify.OwpFile;
import io.onde.verify.OwpFileReader;
import io.onde.verify.OwpParseException;
import io.onde.verify.OwpVerifier;
import io.onde.verify.VerificationReport;
import io.onde.verify.comparison.ComparisonReport.PartitionStats;
import io.onde.verify.spec.OndeWitnessProof;
import io.onde.verify.spec.ProofSubject;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Orchestrates comparison of two {@code .owp} streams.
 *
 * <p>v1 comparison is proof-level (per SPEC_DECISIONS.md D30): the engine reads both proofs via
 * {@link OwpFileReader}, runs {@link OwpVerifier} on each side independently, then compares the
 * {@link ProofSubject} fields and the trailing Merkle anchor. Cryptographic equivalence at the leaf
 * level reduces to a single 32-byte Merkle-root comparison since both sides commit to all events
 * through the root.
 *
 * <p>The class is thread-safe; each {@link #compare} run is sequential. For migrations of millions
 * of events the proof-level comparison is O(1) regardless of event count — we read two ~600-byte
 * messages and compare a handful of fields. Streaming optimisations matter only when the comparison
 * engine grows to consume an event archive alongside the {@code .owp}; that is the v2 path noted in
 * D30.
 */
public final class ComparisonEngine {

    private final EquivalenceChecker equivalenceChecker;
    private final OrderingChecker orderingChecker;

    public ComparisonEngine() {
        this.equivalenceChecker = new EquivalenceChecker();
        this.orderingChecker = new OrderingChecker();
    }

    /** Compare two {@code .owp} files at filesystem paths. */
    public ComparisonReport compare(Path source, Path target) throws IOException {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(target, "target");
        OwpReadOutcome sourceOutcome = readAndVerify(source);
        OwpReadOutcome targetOutcome = readAndVerify(target);
        return compareOutcomes(sourceOutcome, targetOutcome);
    }

    /** Compare two {@code .owp} streams from arbitrary {@link InputStream} sources. */
    public ComparisonReport compare(InputStream source, InputStream target) throws IOException {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(target, "target");
        OwpReadOutcome sourceOutcome = readAndVerify(source.readAllBytes());
        OwpReadOutcome targetOutcome = readAndVerify(target.readAllBytes());
        return compareOutcomes(sourceOutcome, targetOutcome);
    }

    /**
     * Compare two already-parsed {@code OwpFile} instances. Useful for tests and callers that have
     * parsed the proofs upstream. {@link VerificationReport} on each side is supplied separately so
     * the engine knows whether cryptographic verification passed without re-running it.
     */
    public ComparisonReport compare(
            OwpFile source,
            VerificationReport sourceVerify,
            OwpFile target,
            VerificationReport targetVerify) {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(sourceVerify, "sourceVerify");
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(targetVerify, "targetVerify");
        return compareOutcomes(
                new OwpReadOutcome(source, sourceVerify, null),
                new OwpReadOutcome(target, targetVerify, null));
    }

    private static OwpReadOutcome readAndVerify(Path path) throws IOException {
        try {
            OwpFile file = OwpFileReader.read(path);
            return new OwpReadOutcome(file, OwpVerifier.verify(file), null);
        } catch (OwpParseException e) {
            return new OwpReadOutcome(null, null, e);
        }
    }

    private static OwpReadOutcome readAndVerify(byte[] bytes) {
        try {
            OwpFile file = OwpFileReader.parse(bytes);
            return new OwpReadOutcome(file, OwpVerifier.verify(file), null);
        } catch (OwpParseException e) {
            return new OwpReadOutcome(null, null, e);
        }
    }

    private ComparisonReport compareOutcomes(OwpReadOutcome source, OwpReadOutcome target) {
        boolean sourceOk =
                source.parseError == null
                        && source.verify != null
                        && source.verify.result() == VerificationReport.Result.VERIFIED;
        boolean targetOk =
                target.parseError == null
                        && target.verify != null
                        && target.verify.result() == VerificationReport.Result.VERIFIED;

        if (!sourceOk || !targetOk) {
            return integrityFailure(source, target, sourceOk, targetOk);
        }

        OndeWitnessProof sourceProof = source.file.proof();
        OndeWitnessProof targetProof = target.file.proof();
        ProofSubject sourceSubject = sourceProof.getSubject();
        ProofSubject targetSubject = targetProof.getSubject();

        long sourceCount = sourceSubject.getEventCount();
        long targetCount = targetSubject.getEventCount();

        boolean countsMatch = sourceCount == targetCount;
        boolean rootMatches =
                Arrays.equals(
                        sourceSubject.getToHash().toByteArray(),
                        targetSubject.getToHash().toByteArray());
        boolean fromHashMatches =
                Arrays.equals(
                        sourceSubject.getFromHash().toByteArray(),
                        targetSubject.getFromHash().toByteArray());
        boolean hlcAligned =
                sourceSubject.getFromHlc() == targetSubject.getFromHlc()
                        && sourceSubject.getToHlc() == targetSubject.getToHlc();

        // Roll up findings.
        int categories = 0;
        ComparisonResult primaryResult = ComparisonResult.EQUIVALENT;
        if (sourceCount > targetCount) {
            primaryResult = ComparisonResult.SOURCE_HAS_MORE;
            categories++;
        } else if (sourceCount < targetCount) {
            primaryResult = ComparisonResult.TARGET_HAS_MORE;
            categories++;
        }
        if (countsMatch && !rootMatches) {
            primaryResult = ComparisonResult.EVENTS_DIFFER;
            categories++;
        }
        if (!hlcAligned) {
            if (categories == 0) {
                primaryResult = ComparisonResult.ORDERING_VIOLATED;
            }
            categories++;
        }
        // The from_hash check rolls into "ordering" semantics — if both
        // sides claim genesis (zeros) the hash matches; if not, the proofs
        // span different ranges and the time-window check above should
        // already have caught it. Surface as an extra category if it fires
        // standalone.
        if (!fromHashMatches && hlcAligned) {
            if (categories == 0) {
                primaryResult = ComparisonResult.ORDERING_VIOLATED;
            }
            categories++;
        }

        ComparisonResult finalResult =
                categories <= 1 ? primaryResult : ComparisonResult.MULTIPLE_ISSUES;

        // Per-partition stats: v1 is single-partition keyed by
        // subject.log. The partition key for the report is whichever side
        // has a non-empty log; if both, source's log wins.
        String partitionKey =
                sourceSubject.getLog().isEmpty()
                        ? (targetSubject.getLog().isEmpty() ? "default" : targetSubject.getLog())
                        : sourceSubject.getLog();
        long matchingCount = countsMatch && rootMatches ? sourceCount : 0;
        long missingCount = Math.max(0, sourceCount - targetCount);
        long differingCount = countsMatch && !rootMatches ? sourceCount : 0;
        Map<String, PartitionStats> stats = new LinkedHashMap<>();
        stats.put(
                partitionKey,
                new PartitionStats(
                        sourceCount, targetCount, matchingCount, missingCount, differingCount));

        // Time-window finding: emit a single OrderingViolation summarising
        // the misalignment when hlcs differ. The engine surfaces this so
        // the JSON report carries a record per finding category, not just
        // a top-level enum.
        List<ComparisonReport.OrderingViolation> orderingFindings =
                hlcAligned
                        ? List.of()
                        : List.of(
                                new ComparisonReport.OrderingViolation(
                                        io.onde.protocol.event.EventHash.GENESIS,
                                        partitionKey,
                                        sourceSubject.getFromHlc(),
                                        targetSubject.getFromHlc()));

        return new ComparisonReport(
                finalResult,
                sourceCount,
                targetCount,
                /* missingFromTarget= */ Collections.emptyList(),
                /* extraneousInTarget= */ Collections.emptyList(),
                /* differingEvents= */ Collections.emptyList(),
                orderingFindings,
                stats,
                sourceOk,
                targetOk,
                Instant.now().toString(),
                ComparisonReport.ALGORITHM_VERSION);
    }

    private static ComparisonReport integrityFailure(
            OwpReadOutcome source, OwpReadOutcome target, boolean sourceOk, boolean targetOk) {
        long sourceCount = sourceOk ? source.file.proof().getSubject().getEventCount() : 0;
        long targetCount = targetOk ? target.file.proof().getSubject().getEventCount() : 0;
        return new ComparisonReport(
                ComparisonResult.INTEGRITY_FAILED,
                sourceCount,
                targetCount,
                Collections.emptyList(),
                Collections.emptyList(),
                Collections.emptyList(),
                Collections.emptyList(),
                Collections.emptyMap(),
                sourceOk,
                targetOk,
                Instant.now().toString(),
                ComparisonReport.ALGORITHM_VERSION);
    }

    /** Visible for tests so a fixture-built report carries an interesting finding list. */
    EquivalenceChecker equivalenceChecker() {
        return equivalenceChecker;
    }

    /** Visible for tests. */
    OrderingChecker orderingChecker() {
        return orderingChecker;
    }

    /** Internal: bundle of (parsed file, verification report, parse error). */
    private record OwpReadOutcome(
            OwpFile file, VerificationReport verify, OwpParseException parseError) {}
}
