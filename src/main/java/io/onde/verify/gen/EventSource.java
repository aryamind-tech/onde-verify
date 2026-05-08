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
package io.onde.verify.gen;

import io.onde.protocol.event.OndeEvent;
import io.onde.verify.spec.SchemaRegistry;
import java.security.PublicKey;
import java.util.stream.Stream;

/**
 * Read-only view of the events, producer keys, and schemas that a {@link ProofGenerator} needs to
 * build a {@code .owp} document. The interface is deliberately storage-agnostic: Native Mode (Onde
 * Store) implements it over RocksDB + Chronicle Queue; External Mode (Onde Witness, week 6)
 * implements it over Kafka, CDC, S3, etc.
 *
 * <p>Implementations MUST stream events in non-decreasing HLC order. Implementations MUST emit the
 * full set of events whose {@code hlc} satisfies {@code fromHlc <= hlc <= toHlc}; partial coverage
 * of the requested range is the implementation's responsibility to surface (typically by throwing
 * while opening the stream rather than truncating silently).
 *
 * <p>Threading: callers consume the stream on the calling thread; implementations need not be
 * thread-safe across concurrent {@link #events} invocations unless documented.
 */
public interface EventSource {

    /**
     * Open a stream of events for {@code producerId} whose HLC is in {@code [fromHlc, toHlc]}
     * inclusive. The stream MUST be closed by the caller; implementations MAY hold underlying
     * resources (file handles, RocksDB iterators) that are released on close.
     *
     * @throws IllegalArgumentException if the HLC bounds are inverted or negative.
     */
    Stream<OndeEvent> events(String producerId, long fromHlc, long toHlc);

    /**
     * Resolve the producer's current signing public key. The returned key MUST be the one whose
     * fingerprint appears on the events emitted by {@link #events} in this same range; key rotation
     * spanning the range is an implementation responsibility (Native Mode resolves rotations
     * against the producer's lifecycle log).
     *
     * @throws java.util.NoSuchElementException if no key is registered for the producer.
     */
    PublicKey publicKeyFor(String producerId);

    /**
     * Snapshot of the schema entries that govern any event the proof might cover. Implementations
     * MAY return a registry that is wider than strictly necessary; the {@link ProofGenerator} is
     * responsible for projecting it down to only schemas referenced in the proof's range.
     */
    SchemaRegistry schemaRegistry();
}
