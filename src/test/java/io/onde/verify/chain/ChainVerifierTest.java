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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.onde.protocol.chain.HashComputer;
import io.onde.protocol.event.EventHash;
import io.onde.protocol.event.OndeEvent;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;

class ChainVerifierTest {

    private static final byte[] EMPTY_SCHEMA = new byte[EventHash.LENGTH];
    private static final byte[] PRODUCER_KEY_FP =
            new byte[HashComputer.PRODUCER_KEY_FINGERPRINT_LENGTH];
    private static final byte[] EMPTY_SIG = new byte[0];

    /**
     * Build a well-formed chain of {@code n} events. Each event references its predecessor's hash;
     * payload encodes the event index for diagnostic clarity when assertions fire.
     */
    private static List<OndeEvent> buildChain(int n) {
        List<OndeEvent> chain = new ArrayList<>(n);
        EventHash parent = EventHash.GENESIS;
        for (int i = 0; i < n; i++) {
            byte[] payload = ("event-" + i).getBytes();
            EventHash hash =
                    HashComputer.computeHash(
                            parent, i, EMPTY_SCHEMA, PRODUCER_KEY_FP, payload, List.of());
            chain.add(
                    new OndeEvent(
                            hash,
                            parent,
                            i,
                            EMPTY_SCHEMA,
                            PRODUCER_KEY_FP,
                            payload,
                            EMPTY_SIG,
                            List.of()));
            parent = hash;
        }
        return chain;
    }

    @Test
    void verifiesThousandEventChain() {
        List<OndeEvent> chain = buildChain(1_000);
        ChainVerificationResult result = ChainVerifier.verify(chain.iterator(), EventHash.GENESIS);
        assertTrue(result.isVerified(), () -> "expected verified, got " + result);
        ChainVerificationResult.Verified ok =
                assertInstanceOf(ChainVerificationResult.Verified.class, result);
        assertEquals(1_000L, ok.eventCount());
    }

    @Test
    void detectsExactlyWhichEventBrokeTheChainOnPayloadTamper() {
        // For each candidate index in a 50-event chain, mutate one byte of
        // its payload and confirm the verifier flags exactly that index.
        int n = 50;
        List<OndeEvent> original = buildChain(n);
        for (int idx = 0; idx < n; idx++) {
            final int target = idx;
            List<OndeEvent> tampered = new ArrayList<>(original);
            OndeEvent victim = tampered.get(target);
            byte[] mutated = victim.payload();
            mutated[0] ^= 0x01;
            tampered.set(
                    target,
                    new OndeEvent(
                            victim.hash(),
                            victim.parentHash(),
                            victim.hlc(),
                            victim.schemaHash(),
                            victim.producerKeyFingerprint(),
                            mutated,
                            victim.producerSignature(),
                            victim.intendedAfter()));
            ChainVerificationResult result =
                    ChainVerifier.verify(tampered.iterator(), EventHash.GENESIS);
            ChainVerificationResult.Failed failed =
                    assertInstanceOf(
                            ChainVerificationResult.Failed.class,
                            result,
                            "expected Failed for tampered index " + target);
            assertEquals(
                    target,
                    failed.eventIndex(),
                    () -> "wrong failure index for tamper at " + target + ": " + failed);
            assertTrue(
                    failed.reason().contains("hash mismatch"),
                    () -> "unexpected reason: " + failed.reason());
        }
    }

    @Test
    void detectsParentHashTampering() {
        List<OndeEvent> chain = new ArrayList<>(buildChain(10));
        int target = 5;
        OndeEvent victim = chain.get(target);
        byte[] forgedParentBytes = victim.parentHash().toByteArray();
        forgedParentBytes[0] ^= 0x40;
        EventHash forgedParent = new EventHash(forgedParentBytes);
        // Recompute the event's own hash with the forged parent so that the
        // hash <-> content check passes — the only remaining inconsistency
        // is the parent linkage. This exercises the parent_hash check in
        // isolation.
        EventHash newSelf =
                HashComputer.computeHash(
                        forgedParent,
                        victim.hlc(),
                        victim.schemaHash(),
                        victim.producerKeyFingerprint(),
                        victim.payload(),
                        victim.intendedAfter());
        chain.set(
                target,
                new OndeEvent(
                        newSelf,
                        forgedParent,
                        victim.hlc(),
                        victim.schemaHash(),
                        victim.producerKeyFingerprint(),
                        victim.payload(),
                        victim.producerSignature(),
                        victim.intendedAfter()));
        ChainVerificationResult result = ChainVerifier.verify(chain.iterator(), EventHash.GENESIS);
        ChainVerificationResult.Failed failed =
                assertInstanceOf(ChainVerificationResult.Failed.class, result);
        assertEquals(target, failed.eventIndex());
        assertTrue(
                failed.reason().contains("parent_hash mismatch"),
                () -> "unexpected reason: " + failed.reason());
    }

    @Test
    void emptyChainIsVerified() {
        ChainVerificationResult result =
                ChainVerifier.verify(Collections.<OndeEvent>emptyIterator(), EventHash.GENESIS);
        assertTrue(result.isVerified());
        assertEquals(
                0L, assertInstanceOf(ChainVerificationResult.Verified.class, result).eventCount());
    }

    @Test
    void firstEventMustReferenceExpectedGenesisParent() {
        List<OndeEvent> chain = buildChain(3);
        // Use a non-genesis expected parent to simulate an incremental
        // verification that doesn't start at the chain origin.
        EventHash bogus = new EventHash(new byte[EventHash.LENGTH]);
        byte[] bytes = bogus.toByteArray();
        bytes[0] = 0x01;
        EventHash unexpected = new EventHash(bytes);
        ChainVerificationResult result = ChainVerifier.verify(chain.iterator(), unexpected);
        ChainVerificationResult.Failed failed =
                assertInstanceOf(ChainVerificationResult.Failed.class, result);
        assertEquals(0L, failed.eventIndex());
    }

    @Test
    void firstEventGenesisLinkVerifiesFromMidChainHash() {
        List<OndeEvent> chain = buildChain(20);
        // Verify the suffix chain[5..] starting from chain[4].hash() — the
        // verifier should accept it.
        EventHash midParent = chain.get(4).hash();
        ChainVerificationResult result =
                ChainVerifier.verify(chain.subList(5, chain.size()).iterator(), midParent);
        assertTrue(result.isVerified());
    }
}
