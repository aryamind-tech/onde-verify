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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.onde.protocol.chain.HashComputer;
import io.onde.protocol.event.EventHash;
import io.onde.protocol.event.OndeEvent;
import io.onde.verify.OwpFixture;
import io.onde.verify.spec.OndeWitnessProof;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Prover-level tests covering range coverage, enumeration, and PASS/FAIL branches (D51.4). */
class NonExistenceProverTest {

    @TempDir Path tmp;

    private static final byte[] SCHEMA_A = repeated((byte) 0xA1);
    private static final byte[] SCHEMA_B = repeated((byte) 0xB2);
    private static final byte[] PRODUCER_FP = repeated((byte) 0x11);

    @Test
    @DisplayName("PASS: no matching event in the range — predicateMatched=false")
    void passNoMatch() throws Exception {
        Path owp = writeOwp(0L, 100L);
        List<OndeEvent> events = chain(10, SCHEMA_A);
        NonExistenceProof proof =
                new NonExistenceProver()
                        .prove(
                                owp,
                                events,
                                0L,
                                100L,
                                new NonExistencePredicate.SchemaHashMatches(SCHEMA_B));
        assertTrue(proof.nonExistenceHolds());
        assertFalse(proof.predicateMatched());
        assertEquals(10, proof.eventsExamined());
        assertTrue(proof.matchingEventHash().isEmpty());
    }

    @Test
    @DisplayName("FAIL: matching event found — predicateMatched=true with the offending hash")
    void failMatchingEventFound() throws Exception {
        Path owp = writeOwp(0L, 100L);
        List<OndeEvent> events = chain(10, SCHEMA_A);
        NonExistenceProof proof =
                new NonExistenceProver()
                        .prove(
                                owp,
                                events,
                                0L,
                                100L,
                                new NonExistencePredicate.SchemaHashMatches(SCHEMA_A));
        assertFalse(proof.nonExistenceHolds());
        assertTrue(proof.predicateMatched());
        assertTrue(proof.matchingEventHash().isPresent());
        // The matching hash must equal the FIRST matching event's hash (events[0] in this case).
        assertTrue(
                Arrays.equals(events.get(0).hash().toByteArray(), proof.matchingEventHash().get()));
        // Examined count is 1 — the prover stops at the first match.
        assertEquals(1, proof.eventsExamined());
    }

    @Test
    @DisplayName("HLC range filters events outside the bounds")
    void hlcRangeFiltering() throws Exception {
        Path owp = writeOwp(0L, 100L);
        // Build 10 events at HLC 0..9. Restrict the predicate range to [3, 7] inclusive.
        List<OndeEvent> events = chain(10, SCHEMA_A);
        NonExistenceProof proof =
                new NonExistenceProver()
                        .prove(
                                owp,
                                events,
                                3L,
                                7L,
                                new NonExistencePredicate.PayloadContainsPattern(
                                        "no-such-pattern".getBytes()));
        // Only HLC 3,4,5,6,7 are in range — five events examined.
        assertEquals(5, proof.eventsExamined());
        assertTrue(proof.nonExistenceHolds());
    }

    @Test
    @DisplayName("Empty range examines zero events")
    void emptyRange() throws Exception {
        Path owp = writeOwp(0L, 100L);
        List<OndeEvent> events = chain(10, SCHEMA_A);
        NonExistenceProof proof =
                new NonExistenceProver()
                        .prove(
                                owp,
                                events,
                                50L,
                                50L,
                                new NonExistencePredicate.SchemaHashMatches(SCHEMA_A));
        // No events have HLC == 50 → zero examined → trivially holds.
        assertEquals(0, proof.eventsExamined());
        assertTrue(proof.nonExistenceHolds());
    }

    @Test
    @DisplayName("Range outside .owp subject window throws IllegalArgumentException (D51.4)")
    void rangeOutsideSubjectThrows() throws Exception {
        Path owp = writeOwp(10L, 50L);
        List<OndeEvent> events = chain(10, SCHEMA_A);
        // Lower bound below subject.from_hlc.
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        new NonExistenceProver()
                                .prove(
                                        owp,
                                        events,
                                        0L,
                                        40L,
                                        new NonExistencePredicate.SchemaHashMatches(SCHEMA_A)));
        // Upper bound above subject.to_hlc.
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        new NonExistenceProver()
                                .prove(
                                        owp,
                                        events,
                                        20L,
                                        60L,
                                        new NonExistencePredicate.SchemaHashMatches(SCHEMA_A)));
    }

    @Test
    @DisplayName("Inverted range (start > end) throws at the API boundary")
    void invertedRangeThrows() throws Exception {
        Path owp = writeOwp(0L, 100L);
        List<OndeEvent> events = chain(10, SCHEMA_A);
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        new NonExistenceProver()
                                .prove(
                                        owp,
                                        events,
                                        50L,
                                        10L,
                                        new NonExistencePredicate.SchemaHashMatches(SCHEMA_A)));
    }

    @Test
    @DisplayName("AND/OR composition across multiple events — partial match fails the negation")
    void andOrComposition() throws Exception {
        Path owp = writeOwp(0L, 100L);
        // Mix: half SCHEMA_A and half SCHEMA_B. Look for SchemaHashMatches(SCHEMA_A) AND
        // PayloadContainsPattern("event-3") — only event 3 matches.
        List<OndeEvent> events = new ArrayList<>();
        EventHash parent = EventHash.GENESIS;
        for (int i = 0; i < 10; i++) {
            byte[] schema = i < 5 ? SCHEMA_A : SCHEMA_B;
            byte[] payload = ("event-" + i).getBytes();
            EventHash hash =
                    HashComputer.computeHash(parent, i, schema, PRODUCER_FP, payload, List.of());
            events.add(
                    new OndeEvent(
                            hash, parent, i, schema, PRODUCER_FP, payload, new byte[0], List.of()));
            parent = hash;
        }
        NonExistencePredicate p =
                new NonExistencePredicate.And(
                        List.of(
                                new NonExistencePredicate.SchemaHashMatches(SCHEMA_A),
                                new NonExistencePredicate.PayloadContainsPattern(
                                        "event-3".getBytes())));
        NonExistenceProof proof = new NonExistenceProver().prove(owp, events, 0L, 100L, p);
        assertTrue(proof.predicateMatched());
        assertTrue(
                Arrays.equals(events.get(3).hash().toByteArray(), proof.matchingEventHash().get()));

        // OR composition: SCHEMA_B OR pattern "event-99" — matches event 5 (first SCHEMA_B).
        NonExistencePredicate orP =
                new NonExistencePredicate.Or(
                        List.of(
                                new NonExistencePredicate.SchemaHashMatches(SCHEMA_B),
                                new NonExistencePredicate.PayloadContainsPattern(
                                        "event-99".getBytes())));
        NonExistenceProof orProof = new NonExistenceProver().prove(owp, events, 0L, 100L, orP);
        assertTrue(orProof.predicateMatched());
        assertTrue(
                Arrays.equals(
                        events.get(5).hash().toByteArray(), orProof.matchingEventHash().get()));
    }

    @Test
    @DisplayName("Empty event iterable returns trivial PASS")
    void emptyEventIterable() throws Exception {
        Path owp = writeOwp(0L, 100L);
        NonExistenceProof proof =
                new NonExistenceProver()
                        .prove(
                                owp,
                                List.of(),
                                0L,
                                100L,
                                new NonExistencePredicate.SchemaHashMatches(SCHEMA_A));
        assertEquals(0, proof.eventsExamined());
        assertTrue(proof.nonExistenceHolds());
    }

    @Test
    @DisplayName("Null entries in the event iterable are tolerated and skipped")
    void nullEntriesSkipped() throws Exception {
        Path owp = writeOwp(0L, 100L);
        List<OndeEvent> events = new ArrayList<>(chain(3, SCHEMA_A));
        events.add(null);
        NonExistenceProof proof =
                new NonExistenceProver()
                        .prove(
                                owp,
                                events,
                                0L,
                                100L,
                                new NonExistencePredicate.SchemaHashMatches(SCHEMA_B));
        assertEquals(3, proof.eventsExamined());
        assertTrue(proof.nonExistenceHolds());
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    /** Build a deterministic single-party chain of {@code n} events at HLC 0..n-1. */
    private static List<OndeEvent> chain(int n, byte[] schemaHash) {
        List<OndeEvent> chain = new ArrayList<>(n);
        EventHash parent = EventHash.GENESIS;
        for (int i = 0; i < n; i++) {
            byte[] payload = ("event-" + i).getBytes();
            EventHash hash =
                    HashComputer.computeHash(
                            parent, i, schemaHash, PRODUCER_FP, payload, List.of());
            chain.add(
                    new OndeEvent(
                            hash,
                            parent,
                            i,
                            schemaHash,
                            PRODUCER_FP,
                            payload,
                            new byte[0],
                            List.of()));
            parent = hash;
        }
        return chain;
    }

    /** Frame an .owp whose {@code subject.from_hlc} / {@code to_hlc} match the supplied range. */
    private Path writeOwp(long fromHlc, long toHlc) throws Exception {
        KeyPair kp = OwpFixture.newKeyPair();
        // generatedAtHlc must be > fromHlc (the fixture sets from = generated - 1). Use
        // toHlc + 1 so subject.to_hlc covers the requested upper bound.
        long generatedAtHlc = Math.max(toHlc + 1, fromHlc + 1);
        OndeWitnessProof signed =
                OwpFixture.buildSignedProof(
                        kp, repeated((byte) 0x99), "test-log", "test-producer", generatedAtHlc);
        // The fixture sets from_hlc = generated - 1, to_hlc = generated. We need a wider window;
        // rebuild the proof with manual ProofSubject overrides via a re-frame around the wider
        // window. For the prover's range check the embedded ProofSubject is what matters.
        OndeWitnessProof widened =
                signed.toBuilder()
                        .setSubject(
                                signed.getSubject().toBuilder()
                                        .setFromHlc(fromHlc)
                                        .setToHlc(toHlc)
                                        .build())
                        .build();
        byte[] framed = OwpFixture.frame(widened);
        Path out = tmp.resolve("subject-" + fromHlc + "-" + toHlc + ".owp");
        Files.write(out, framed);
        return out;
    }

    private static byte[] repeated(byte b) {
        byte[] out = new byte[32];
        Arrays.fill(out, b);
        return out;
    }
}
