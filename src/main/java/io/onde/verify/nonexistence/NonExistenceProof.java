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

import java.nio.file.Path;
import java.util.Objects;
import java.util.Optional;

/**
 * Result of a {@link NonExistenceProver} run (D51.3).
 *
 * <p>The naming inverts the conventional "PASS = predicate matched" semantics. Here:
 *
 * <ul>
 *   <li>{@code predicateMatched = false} → the proof of non-existence HOLDS (success). No event in
 *       the requested HLC range matched the predicate. {@link #matchingEventHash()} is empty.
 *   <li>{@code predicateMatched = true} → the proof of non-existence FAILS. An event matching the
 *       predicate was found; its hash is in {@link #matchingEventHash()} so the caller can
 *       investigate.
 * </ul>
 *
 * <p>The {@link #eventsExamined()} field is the count of events that fell within {@code [startHlc,
 * endHlc]} and were therefore checked. Operators use it to confirm the enumeration actually
 * iterated the expected number of events — a zero examined count on a supposedly populated range is
 * a strong hint that the wrong event source was supplied.
 *
 * @param sourceFile the {@code .owp} file the proof was framed against; informational only — the
 *     actual integrity verification of this file lives in {@link io.onde.verify.OwpVerifier},
 *     called separately by the prover
 * @param startHlc inclusive HLC lower bound of the queried range
 * @param endHlc inclusive HLC upper bound of the queried range
 * @param predicate the predicate that was evaluated
 * @param eventsExamined count of events inside {@code [startHlc, endHlc]} that were checked
 * @param predicateMatched {@code true} iff a matching event was found (proof FAILED)
 * @param matchingEventHash present iff {@code predicateMatched} — 32-byte SHA-256 of the offending
 *     event
 */
public record NonExistenceProof(
        Path sourceFile,
        long startHlc,
        long endHlc,
        NonExistencePredicate predicate,
        int eventsExamined,
        boolean predicateMatched,
        Optional<byte[]> matchingEventHash) {

    public NonExistenceProof {
        Objects.requireNonNull(sourceFile, "sourceFile");
        Objects.requireNonNull(predicate, "predicate");
        Objects.requireNonNull(matchingEventHash, "matchingEventHash");
        if (predicateMatched && matchingEventHash.isEmpty()) {
            throw new IllegalArgumentException(
                    "matchingEventHash MUST be present when predicateMatched = true");
        }
        if (!predicateMatched && matchingEventHash.isPresent()) {
            throw new IllegalArgumentException(
                    "matchingEventHash MUST be empty when predicateMatched = false");
        }
        if (startHlc > endHlc) {
            throw new IllegalArgumentException(
                    "startHlc (" + startHlc + ") must be <= endHlc (" + endHlc + ")");
        }
        if (eventsExamined < 0) {
            throw new IllegalArgumentException(
                    "eventsExamined must be non-negative, got " + eventsExamined);
        }
        // Defensive copy of the matching hash — the byte[] inside Optional is mutable.
        if (matchingEventHash.isPresent()) {
            byte[] copy = matchingEventHash.get().clone();
            matchingEventHash = Optional.of(copy);
        }
    }

    /**
     * @return {@code true} if the proof of non-existence HOLDS — i.e. no event matched. The inverse
     *     of {@link #predicateMatched()}.
     */
    public boolean nonExistenceHolds() {
        return !predicateMatched;
    }

    @Override
    public Optional<byte[]> matchingEventHash() {
        return matchingEventHash.map(byte[]::clone);
    }
}
