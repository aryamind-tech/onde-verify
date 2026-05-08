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

import io.onde.protocol.event.OndeEvent;
import io.onde.verify.comparison.ComparisonReport.OrderingViolation;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;

/**
 * Checks whether ordering is preserved between source and target.
 *
 * <p>Ordering is checked per-partition. Cross-partition ordering is NOT checked because most source
 * systems don't guarantee it.
 *
 * <p>Per SPEC_DECISIONS.md D30, the v1 {@code .owp} schema does not carry leaves inline, so {@link
 * ComparisonEngine} does not call this class for proof-level comparisons. The class stays public
 * because callers with raw {@code OndeEvent} lists exercise it directly.
 */
public final class OrderingChecker {

    public OrderingChecker() {}

    /**
     * Verify that {@code target} events appear in the same relative order as {@code source} events
     * for each partition. Events present in source but absent in target are skipped (the engine
     * reports those as missing); events present in target but absent in source are skipped
     * (reported as extraneous).
     *
     * <p>Returns one {@link OrderingViolation} per leaf that appears at a different position in
     * target than its position in source within the same partition.
     */
    public List<OrderingViolation> checkOrdering(
            List<OndeEvent> source,
            List<OndeEvent> target,
            Function<OndeEvent, String> partitionExtractor) {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(partitionExtractor, "partitionExtractor");

        // Build per-partition position indexes for both sides.
        Map<String, Map<io.onde.protocol.event.EventHash, Long>> sourcePos =
                positionMap(source, partitionExtractor);
        Map<String, Map<io.onde.protocol.event.EventHash, Long>> targetPos =
                positionMap(target, partitionExtractor);

        List<OrderingViolation> out = new ArrayList<>();
        for (Map.Entry<String, Map<io.onde.protocol.event.EventHash, Long>> entry :
                sourcePos.entrySet()) {
            String partition = entry.getKey();
            Map<io.onde.protocol.event.EventHash, Long> sourceMap = entry.getValue();
            Map<io.onde.protocol.event.EventHash, Long> targetMap =
                    targetPos.getOrDefault(partition, Map.of());
            for (Map.Entry<io.onde.protocol.event.EventHash, Long> e : sourceMap.entrySet()) {
                Long expected = e.getValue();
                Long actual = targetMap.get(e.getKey());
                if (actual == null) {
                    // Missing; the engine reports this separately.
                    continue;
                }
                if (!actual.equals(expected)) {
                    out.add(new OrderingViolation(e.getKey(), partition, expected, actual));
                }
            }
        }
        return out;
    }

    /** Convenience overload for the single-partition v1 case. */
    public List<OrderingViolation> checkOrdering(List<OndeEvent> source, List<OndeEvent> target) {
        return checkOrdering(source, target, e -> "default");
    }

    private static Map<String, Map<io.onde.protocol.event.EventHash, Long>> positionMap(
            List<OndeEvent> events, Function<OndeEvent, String> partitionExtractor) {
        Map<String, Map<io.onde.protocol.event.EventHash, Long>> out = new HashMap<>();
        Map<String, Long> nextPos = new HashMap<>();
        for (OndeEvent e : events) {
            String partition = partitionExtractor.apply(e);
            long pos = nextPos.getOrDefault(partition, 0L);
            out.computeIfAbsent(partition, k -> new HashMap<>()).put(e.hash(), pos);
            nextPos.put(partition, pos + 1);
        }
        return out;
    }
}
