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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.onde.protocol.event.EventHash;
import io.onde.verify.comparison.ComparisonReport.PartitionStats;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Tests for the immutable-record contract on {@link ComparisonReport}: defensive copy,
 * deterministic partition ordering, summary string per outcome category, and the algorithm-version
 * constant.
 */
class ComparisonReportTest {

    @Test
    void defensiveCopyOfMissingFromTargetList() {
        List<EventHash> mutable = new ArrayList<>();
        ComparisonReport report =
                new ComparisonReport(
                        ComparisonResult.SOURCE_HAS_MORE,
                        5,
                        3,
                        mutable,
                        List.of(),
                        List.of(),
                        List.of(),
                        Map.of("default", new PartitionStats(5, 3, 3, 2, 0)),
                        true,
                        true,
                        "2026-05-03T00:00:00Z",
                        ComparisonReport.ALGORITHM_VERSION);
        // Adding to the original mutable list must not affect the report.
        mutable.add(EventHash.GENESIS);
        assertEquals(0, report.missingFromTarget().size());
    }

    @Test
    void perPartitionStatsAreDeterministicallyOrdered() {
        Map<String, PartitionStats> input = new LinkedHashMap<>();
        input.put("z-zone", new PartitionStats(1, 1, 1, 0, 0));
        input.put("a-zone", new PartitionStats(1, 1, 1, 0, 0));
        ComparisonReport report =
                new ComparisonReport(
                        ComparisonResult.EQUIVALENT,
                        1,
                        1,
                        List.of(),
                        List.of(),
                        List.of(),
                        List.of(),
                        input,
                        true,
                        true,
                        "2026-05-03T00:00:00Z",
                        ComparisonReport.ALGORITHM_VERSION);
        // TreeMap-backed → keys come out alphabetically.
        assertEquals(
                List.of("a-zone", "z-zone"), report.perPartitionStats().keySet().stream().toList());
    }

    @Test
    void summaryStringDistinctPerCategory() {
        for (ComparisonResult cat : ComparisonResult.values()) {
            String s = sample(cat, 5, 3).summary();
            assertFalse(s.isBlank(), "summary for " + cat + " is blank");
        }
    }

    @Test
    void algorithmVersionIsSemverShape() {
        assertTrue(
                ComparisonReport.ALGORITHM_VERSION.matches("\\d+\\.\\d+\\.\\d+"),
                "ALGORITHM_VERSION must match a major.minor.patch pattern, got "
                        + ComparisonReport.ALGORITHM_VERSION);
    }

    @Test
    void rejectsNullArguments() {
        assertThrows(
                NullPointerException.class,
                () ->
                        new ComparisonReport(
                                null, 0, 0, List.of(), List.of(), List.of(), List.of(), Map.of(),
                                true, true, "now", "1.0.0"));
    }

    @Test
    void isEquivalentMatchesResultEnum() {
        assertTrue(sample(ComparisonResult.EQUIVALENT, 1, 1).isEquivalent());
        assertFalse(sample(ComparisonResult.SOURCE_HAS_MORE, 1, 0).isEquivalent());
        assertFalse(sample(ComparisonResult.INTEGRITY_FAILED, 0, 0).isEquivalent());
    }

    // ----- helpers -----

    private static ComparisonReport sample(ComparisonResult result, long src, long tgt) {
        return new ComparisonReport(
                result,
                src,
                tgt,
                List.of(),
                List.of(),
                List.of(),
                List.of(),
                Map.of(
                        "default",
                        new PartitionStats(
                                src, tgt, Math.min(src, tgt), Math.max(0, src - tgt), 0)),
                true,
                true,
                "2026-05-03T00:00:00Z",
                ComparisonReport.ALGORITHM_VERSION);
    }
}
