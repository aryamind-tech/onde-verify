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
import io.onde.protocol.event.OndeEvent;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Determines whether two events are equivalent and indexes event lists by partition.
 *
 * <p>Equivalence here is bit-level: same {@link EventHash} means same event. This intentionally
 * does not handle "fuzzy" equivalence (timestamps shifted, IDs remapped) — that's a different
 * problem requiring schema- aware comparison and is out of scope per Prompt's anti-pattern.
 *
 * <p>Per SPEC_DECISIONS.md D30, the v1 {@code .owp} schema does not carry leaves inline, so {@link
 * ComparisonEngine} does not invoke this class. The methods stay public because callers that have
 * raw {@code OndeEvent} lists (test fixtures, side-by-side event archives, future schema variants)
 * consume them directly.
 */
public final class EquivalenceChecker {

    public EquivalenceChecker() {}

    /**
     * @return {@code true} iff {@code source} and {@code target} have identical {@link EventHash}.
     */
    public boolean areEquivalent(OndeEvent source, OndeEvent target) {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(target, "target");
        return source.hash().equals(target.hash());
    }

    /**
     * Group {@code events} by partition identifier. The v1 partitioning model is "all events in a
     * single partition keyed by the proof's {@code subject.log}"; this method takes a {@code
     * partitionExtractor} so callers can plug in a different partitioning when they have one.
     */
    public Map<String, List<EventHash>> indexByPartition(
            List<OndeEvent> events,
            java.util.function.Function<OndeEvent, String> partitionExtractor) {
        Objects.requireNonNull(events, "events");
        Objects.requireNonNull(partitionExtractor, "partitionExtractor");
        Map<String, List<EventHash>> out = new LinkedHashMap<>();
        for (OndeEvent event : events) {
            String partition = partitionExtractor.apply(event);
            out.computeIfAbsent(partition, k -> new ArrayList<>()).add(event.hash());
        }
        return out;
    }

    /**
     * Convenience overload that puts every event under a single "{@code default}" partition.
     * Matches the v1 partitioning model.
     */
    public Map<String, List<EventHash>> indexByPartition(List<OndeEvent> events) {
        return indexByPartition(events, e -> "default");
    }
}
