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
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.onde.protocol.event.EventHash;
import io.onde.protocol.event.OndeEvent;
import io.onde.verify.comparison.ComparisonReport.OrderingViolation;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Unit tests for {@link OrderingChecker}'s standalone primitives. */
class OrderingCheckerTest {

    private final OrderingChecker checker = new OrderingChecker();

    @Test
    void sameOrderProducesNoViolations() {
        OndeEvent a = synth(0x01, 1L);
        OndeEvent b = synth(0x02, 2L);
        OndeEvent c = synth(0x03, 3L);
        List<OrderingViolation> violations =
                checker.checkOrdering(List.of(a, b, c), List.of(a, b, c));
        assertTrue(violations.isEmpty());
    }

    @Test
    void swappedTwoEventsProducesTwoViolations() {
        OndeEvent a = synth(0x01, 1L);
        OndeEvent b = synth(0x02, 2L);
        // Source: [a, b]; target: [b, a] → both shifted positions.
        List<OrderingViolation> violations = checker.checkOrdering(List.of(a, b), List.of(b, a));
        assertEquals(2, violations.size());
    }

    @Test
    void missingEventProducesNoViolation() {
        // a is missing from target — engine reports separately as missing,
        // checker does not flag it as an ordering violation.
        OndeEvent a = synth(0x01, 1L);
        OndeEvent b = synth(0x02, 2L);
        List<OrderingViolation> violations = checker.checkOrdering(List.of(a, b), List.of(b));
        // b's target position is 0; source position was 1 → 1 violation.
        assertEquals(1, violations.size());
    }

    @Test
    void multiPartitionViolationsAreLocal() {
        OndeEvent a = synth(0x01, 1L);
        OndeEvent b = synth(0x02, 2L);
        OndeEvent c = synth(0x03, 3L);
        // Partition by even/odd hlc. Source: a(odd, pos 0), c(odd, pos 1),
        // b(even, pos 0). Target: c(odd, pos 0), a(odd, pos 1), b(even, pos 0).
        // The "odd" partition has 2 violations; "even" has 0.
        List<OrderingViolation> violations =
                checker.checkOrdering(
                        List.of(a, c, b), List.of(c, a, b), e -> e.hlc() % 2 == 0 ? "even" : "odd");
        // a moved odd:0→odd:1, c moved odd:1→odd:0, b stays at even:0.
        assertEquals(2, violations.size());
        assertTrue(violations.stream().allMatch(v -> v.partition().equals("odd")));
    }

    private static OndeEvent synth(int hashSeed, long hlc) {
        byte[] hash = new byte[32];
        Arrays.fill(hash, (byte) hashSeed);
        return new OndeEvent(
                new EventHash(hash),
                EventHash.GENESIS,
                hlc,
                /* schemaHash= */ new byte[32],
                /* producerKeyFingerprint= */ new byte[32],
                /* payload= */ new byte[] {(byte) hashSeed},
                /* producerSignature= */ new byte[64],
                List.of());
    }
}
