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

import io.onde.verify.spec.OndeWitnessProof;
import io.onde.verify.spec.ProofSubject;

/**
 * Produces a conforming {@link OndeWitnessProof} for a given {@link ProofSubject} from any {@link
 * EventSource}. Implementations are responsible for fetching events, recomputing chain hashes and
 * Merkle roots from the {@link EventSource}, embedding the producer identity and schema entries,
 * and signing the canonical fields 1–8 per {@code OWP_SPECIFICATION.md} §5.3.
 *
 * <p>Native Mode (Onde Store, week 5) implements this interface in {@code
 * io.onde.store.witness.NativeProofGenerator}. External Mode (Onde Witness, week 6) will provide a
 * separate implementation backed by Kafka, CDC, or other external event sources. The two
 * implementations differ in how they obtain events and keys; the resulting {@code .owp} bytes are
 * indistinguishable to verifiers.
 */
public interface ProofGenerator {

    /**
     * Build a witness proof. The returned message is a complete, signed {@link OndeWitnessProof}
     * with field 9 ({@code proof_signature}) populated. Callers serialise it via {@code
     * io.onde.store.witness.OwpFileWriter} (or any conforming framing implementation) to produce an
     * {@code .owp} file on disk.
     *
     * @throws ProofGenerationException if any required input is missing, the signature cannot be
     *     produced, or the {@link EventSource} fails while iterating.
     */
    OndeWitnessProof generate(ProofSubject subject, EventSource source)
            throws ProofGenerationException;
}
