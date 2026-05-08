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
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.onde.protocol.event.EventHash;
import io.onde.protocol.event.OndeEvent;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Unit tests for {@link EquivalenceChecker}'s standalone primitives. These exercise the path the
 * engine doesn't use in v1 (per SPEC_DECISIONS.md D30) but that callers with raw {@code OndeEvent}
 * lists rely on.
 */
class EquivalenceCheckerTest {

    private final EquivalenceChecker checker = new EquivalenceChecker();

    @Test
    void sameHashIsEquivalent() {
        OndeEvent a = synth(0x01, 1L);
        OndeEvent b = synth(0x01, 99L); // same hash, different HLC — still "equivalent" by hash.
        assertTrue(checker.areEquivalent(a, b));
    }

    @Test
    void differentHashIsNotEquivalent() {
        OndeEvent a = synth(0x01, 1L);
        OndeEvent b = synth(0x02, 1L);
        assertFalse(checker.areEquivalent(a, b));
    }

    @Test
    void indexByPartitionDefaultsToSinglePartition() {
        OndeEvent a = synth(0x01, 1L);
        OndeEvent b = synth(0x02, 2L);
        Map<String, List<EventHash>> idx = checker.indexByPartition(List.of(a, b));
        assertEquals(1, idx.size());
        assertEquals(2, idx.get("default").size());
    }

    @Test
    void indexByPartitionRespectsExtractor() {
        OndeEvent a = synth(0x01, 1L);
        OndeEvent b = synth(0x02, 2L);
        Map<String, List<EventHash>> idx =
                checker.indexByPartition(List.of(a, b), e -> e.hlc() % 2 == 0 ? "even" : "odd");
        assertEquals(2, idx.size());
        assertEquals(1, idx.get("odd").size());
        assertEquals(1, idx.get("even").size());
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
