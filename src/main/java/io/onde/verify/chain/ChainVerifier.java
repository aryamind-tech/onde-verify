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
package io.onde.verify.chain;

import io.onde.protocol.chain.HashComputer;
import io.onde.protocol.event.EventHash;
import io.onde.protocol.event.MultiPartyMode;
import io.onde.protocol.event.OndeEvent;
import java.util.Iterator;
import java.util.Objects;

/**
 * Walks a sequence of {@link OndeEvent}s and verifies that each event's {@code parent_hash} matches
 * its predecessor and that each event's stored {@code hash} matches the SHA-256 recomputed by
 * {@link HashComputer} from its other fields.
 *
 * <p>Stops at the first failure and reports the index. This is the machinery behind invariants I2
 * and I5 — any modification to any event breaks the chain at a unique, identifiable position.
 */
public final class ChainVerifier {

    private ChainVerifier() {}

    /**
     * Verify a chain.
     *
     * @param events the events to walk, in chain order
     * @param expectedGenesisParent the parent hash the first event must reference. For a fresh
     *     chain this is {@link EventHash#GENESIS}; for incremental verification of a subrange it is
     *     the hash of the event immediately before the iterator's first element.
     * @return {@link ChainVerificationResult.Verified} if every event in the iterator passes both
     *     checks, otherwise {@link ChainVerificationResult.Failed} with the offending event's
     *     zero-based index and a human-readable reason.
     */
    public static ChainVerificationResult verify(
            Iterator<OndeEvent> events, EventHash expectedGenesisParent) {
        Objects.requireNonNull(events, "events");
        Objects.requireNonNull(expectedGenesisParent, "expectedGenesisParent");

        EventHash expectedParent = expectedGenesisParent;
        long index = 0;
        while (events.hasNext()) {
            OndeEvent event = events.next();
            if (event == null) {
                return ChainVerificationResult.failed(index, "event is null");
            }
            if (!event.parentHash().equals(expectedParent)) {
                return ChainVerificationResult.failed(
                        index,
                        "parent_hash mismatch: expected "
                                + expectedParent
                                + " but event references "
                                + event.parentHash());
            }
            EventHash recomputed =
                    event.multiPartyMode() == MultiPartyMode.NONE
                            ? HashComputer.computeHash(
                                    event.parentHash(),
                                    event.hlc(),
                                    event.schemaHash(),
                                    event.producerKeyFingerprint(),
                                    event.payload(),
                                    event.intendedAfter())
                            : HashComputer.computeHashMultiParty(
                                    event.parentHash(),
                                    event.hlc(),
                                    event.schemaHash(),
                                    event.producerKeyFingerprint(),
                                    event.multiPartyMode(),
                                    event.additionalSigners(),
                                    event.thresholdRequired(),
                                    event.payload(),
                                    event.intendedAfter());
            if (!recomputed.equals(event.hash())) {
                return ChainVerificationResult.failed(
                        index,
                        "hash mismatch: stored " + event.hash() + " but computed " + recomputed);
            }
            expectedParent = event.hash();
            index++;
        }
        return ChainVerificationResult.verified(index);
    }
}
