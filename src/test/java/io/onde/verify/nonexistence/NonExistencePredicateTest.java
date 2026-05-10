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
package io.onde.verify.nonexistence;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.onde.protocol.chain.HashComputer;
import io.onde.protocol.event.EventHash;
import io.onde.protocol.event.MultiPartyMode;
import io.onde.protocol.event.OndeEvent;
import io.onde.verify.nonexistence.NonExistencePredicate.And;
import io.onde.verify.nonexistence.NonExistencePredicate.IntendedAfterContains;
import io.onde.verify.nonexistence.NonExistencePredicate.Or;
import io.onde.verify.nonexistence.NonExistencePredicate.PayloadContainsPattern;
import io.onde.verify.nonexistence.NonExistencePredicate.SchemaHashMatches;
import io.onde.verify.nonexistence.NonExistencePredicate.SignedBy;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** Per-primitive predicate matching tests (D51.2). */
class NonExistencePredicateTest {

    private static final byte[] SCHEMA_A = repeated((byte) 0xA1);
    private static final byte[] SCHEMA_B = repeated((byte) 0xB2);
    private static final byte[] FP_PRIMARY = repeated((byte) 0x11);
    private static final byte[] FP_OTHER = repeated((byte) 0x22);
    private static final byte[] FP_COSIGNER = repeated((byte) 0x33);

    @Test
    @DisplayName("SchemaHashMatches matches when bytes are equal")
    void schemaHashMatchesPositive() {
        OndeEvent ev = singleParty(0L, SCHEMA_A, FP_PRIMARY, "payload".getBytes(), List.of());
        assertTrue(new SchemaHashMatches(SCHEMA_A).matches(ev));
        assertFalse(new SchemaHashMatches(SCHEMA_B).matches(ev));
    }

    @Test
    @DisplayName("SchemaHashMatches rejects non-32-byte input")
    void schemaHashMatchesRejectsBadLength() {
        assertThrows(IllegalArgumentException.class, () -> new SchemaHashMatches(new byte[31]));
    }

    @Test
    @DisplayName("IntendedAfterContains matches when any reference equals the target hash")
    void intendedAfterContainsMatchesAnyEntry() {
        EventHash target = new EventHash(repeated((byte) 0x55));
        EventHash other = new EventHash(repeated((byte) 0x66));
        OndeEvent ev =
                singleParty(0L, SCHEMA_A, FP_PRIMARY, new byte[] {0}, List.of(other, target));
        assertTrue(new IntendedAfterContains(target.toByteArray()).matches(ev));
        assertFalse(new IntendedAfterContains(repeated((byte) 0x77)).matches(ev));
    }

    @Test
    @DisplayName("IntendedAfterContains on event with no causal refs returns false")
    void intendedAfterContainsEmpty() {
        OndeEvent ev = singleParty(0L, SCHEMA_A, FP_PRIMARY, new byte[] {0}, List.of());
        assertFalse(new IntendedAfterContains(repeated((byte) 0x55)).matches(ev));
    }

    @Test
    @DisplayName("SignedBy matches the primary producer fingerprint")
    void signedByMatchesPrimary() {
        OndeEvent ev = singleParty(0L, SCHEMA_A, FP_PRIMARY, new byte[] {0}, List.of());
        assertTrue(new SignedBy(FP_PRIMARY).matches(ev));
        assertFalse(new SignedBy(FP_OTHER).matches(ev));
    }

    @Test
    @DisplayName("SignedBy matches an additional signer (multi-party event)")
    void signedByMatchesAdditionalSigner() {
        // Build a REQUIRED_ALL event with two signers. The primary is FP_PRIMARY; the additional
        // is FP_COSIGNER. The hash incorporates the multi-party block (D49.3).
        EventHash parent = EventHash.GENESIS;
        long hlc = 0L;
        byte[] sig = new byte[] {0x30, 0x05};
        EventHash hash =
                HashComputer.computeHashMultiParty(
                        parent,
                        hlc,
                        SCHEMA_A,
                        FP_PRIMARY,
                        MultiPartyMode.REQUIRED_ALL,
                        List.of(FP_COSIGNER),
                        0,
                        new byte[] {0},
                        List.of());
        OndeEvent ev =
                new OndeEvent(
                        hash,
                        parent,
                        hlc,
                        SCHEMA_A,
                        FP_PRIMARY,
                        new byte[] {0},
                        sig,
                        List.of(),
                        MultiPartyMode.REQUIRED_ALL,
                        List.of(FP_COSIGNER),
                        List.of(sig, sig),
                        0);
        assertTrue(new SignedBy(FP_PRIMARY).matches(ev));
        assertTrue(new SignedBy(FP_COSIGNER).matches(ev));
        assertFalse(new SignedBy(FP_OTHER).matches(ev));
    }

    @Test
    @DisplayName("PayloadContainsPattern matches a contiguous byte subsequence")
    void payloadContainsPattern() {
        byte[] payload = "the quick brown fox jumps".getBytes();
        OndeEvent ev = singleParty(0L, SCHEMA_A, FP_PRIMARY, payload, List.of());
        assertTrue(new PayloadContainsPattern("brown".getBytes()).matches(ev));
        assertTrue(new PayloadContainsPattern("the".getBytes()).matches(ev));
        assertTrue(new PayloadContainsPattern("jumps".getBytes()).matches(ev));
        assertFalse(new PayloadContainsPattern("dog".getBytes()).matches(ev));
    }

    @Test
    @DisplayName("PayloadContainsPattern with empty pattern is rejected at construction")
    void payloadContainsPatternRejectsEmpty() {
        assertThrows(IllegalArgumentException.class, () -> new PayloadContainsPattern(new byte[0]));
    }

    @Test
    @DisplayName("PayloadContainsPattern returns false on too-short payload")
    void payloadContainsPatternTooShort() {
        OndeEvent ev = singleParty(0L, SCHEMA_A, FP_PRIMARY, new byte[] {1, 2}, List.of());
        assertFalse(new PayloadContainsPattern(new byte[] {1, 2, 3}).matches(ev));
    }

    @Test
    @DisplayName("And matches only when EVERY child predicate matches")
    void andComposition() {
        OndeEvent ev = singleParty(0L, SCHEMA_A, FP_PRIMARY, "hello world".getBytes(), List.of());
        NonExistencePredicate both =
                new And(
                        List.of(
                                new SchemaHashMatches(SCHEMA_A),
                                new PayloadContainsPattern("world".getBytes())));
        NonExistencePredicate mismatch =
                new And(
                        List.of(
                                new SchemaHashMatches(SCHEMA_A),
                                new PayloadContainsPattern("xyz".getBytes())));
        assertTrue(both.matches(ev));
        assertFalse(mismatch.matches(ev));
    }

    @Test
    @DisplayName("Or matches when ANY child predicate matches")
    void orComposition() {
        OndeEvent ev = singleParty(0L, SCHEMA_A, FP_PRIMARY, "hello world".getBytes(), List.of());
        NonExistencePredicate either =
                new Or(
                        List.of(
                                new SchemaHashMatches(SCHEMA_B),
                                new PayloadContainsPattern("world".getBytes())));
        NonExistencePredicate neither =
                new Or(
                        List.of(
                                new SchemaHashMatches(SCHEMA_B),
                                new PayloadContainsPattern("xyz".getBytes())));
        assertTrue(either.matches(ev));
        assertFalse(neither.matches(ev));
    }

    @Test
    @DisplayName("Empty And/Or composition is rejected at construction")
    void emptyCompositionRejected() {
        assertThrows(IllegalArgumentException.class, () -> new And(List.of()));
        assertThrows(IllegalArgumentException.class, () -> new Or(List.of()));
    }

    @Test
    @DisplayName("Defensive copies on construction prevent caller mutation")
    void defensiveCopies() {
        byte[] schema = SCHEMA_A.clone();
        SchemaHashMatches p = new SchemaHashMatches(schema);
        // Mutate the caller's array — predicate must not see the change.
        Arrays.fill(schema, (byte) 0);
        OndeEvent ev = singleParty(0L, SCHEMA_A, FP_PRIMARY, new byte[] {0}, List.of());
        assertTrue(p.matches(ev));
    }

    private static OndeEvent singleParty(
            long hlc,
            byte[] schemaHash,
            byte[] producerFp,
            byte[] payload,
            List<EventHash> intendedAfter) {
        EventHash parent = EventHash.GENESIS;
        EventHash hash =
                HashComputer.computeHash(
                        parent, hlc, schemaHash, producerFp, payload, intendedAfter);
        return new OndeEvent(
                hash, parent, hlc, schemaHash, producerFp, payload, new byte[0], intendedAfter);
    }

    private static byte[] repeated(byte b) {
        byte[] out = new byte[32];
        Arrays.fill(out, b);
        return out;
    }
}
