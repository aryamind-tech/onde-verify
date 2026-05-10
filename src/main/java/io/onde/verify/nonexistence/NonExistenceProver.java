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

import io.onde.protocol.event.OndeEvent;
import io.onde.verify.OwpFile;
import io.onde.verify.OwpFileReader;
import io.onde.verify.OwpParseException;
import io.onde.verify.spec.ProofSubject;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Objects;
import java.util.Optional;

/**
 * Enumerates a chain of {@link OndeEvent}s and asserts whether ANY event in a given HLC range
 * matches a {@link NonExistencePredicate} (D51.3).
 *
 * <p>Per D51.4, this is an enumeration-based proof: the prover walks the supplied events, filters
 * to {@code [startHlc, endHlc]}, and confirms none match. The trustworthiness of the negative
 * conclusion rests on the caller having supplied the COMPLETE chain over the range. The prover
 * cross-checks this against the {@code .owp}'s {@code ProofSubject.from_hlc} / {@code to_hlc}
 * window: if the requested range falls outside the window the prover throws {@link
 * IllegalArgumentException} rather than silently returning a false-positive PASS.
 *
 * <p>The {@code .owp} file is opened only to read its {@link ProofSubject} window for this
 * range-coverage check; the prover does NOT re-run the cryptographic verification of the file.
 * Callers MUST run {@link io.onde.verify.OwpVerifier} themselves before trusting a non-existence
 * proof — the spec (§7.7) makes this explicit.
 *
 * <p>This class is stateless and thread-safe.
 */
public final class NonExistenceProver {

    /**
     * Prove that no event in {@code events} whose HLC falls within {@code [startHlc, endHlc]}
     * matches {@code predicate}.
     *
     * @param owpFile the {@code .owp} that frames the chain range; consulted only for its {@code
     *     ProofSubject.from_hlc} / {@code to_hlc} window
     * @param events the chain events to enumerate; iterator semantics — consumed once
     * @param startHlc inclusive HLC lower bound; MUST be {@code >= subject.from_hlc}
     * @param endHlc inclusive HLC upper bound; MUST be {@code <= subject.to_hlc} and {@code >=
     *     startHlc}
     * @param predicate the predicate to check against each in-range event
     * @return a {@link NonExistenceProof} describing the outcome
     * @throws IOException if the {@code .owp} file is unreadable
     * @throws OwpParseException if the {@code .owp} file is structurally malformed
     * @throws IllegalArgumentException if {@code [startHlc, endHlc]} is not fully covered by the
     *     {@code .owp}'s subject window
     */
    public NonExistenceProof prove(
            Path owpFile,
            Iterable<OndeEvent> events,
            long startHlc,
            long endHlc,
            NonExistencePredicate predicate)
            throws IOException, OwpParseException {
        Objects.requireNonNull(owpFile, "owpFile");
        Objects.requireNonNull(events, "events");
        Objects.requireNonNull(predicate, "predicate");
        if (startHlc > endHlc) {
            throw new IllegalArgumentException(
                    "startHlc (" + startHlc + ") must be <= endHlc (" + endHlc + ")");
        }

        OwpFile parsed = OwpFileReader.read(owpFile);
        ProofSubject subject = parsed.proof().getSubject();
        if (startHlc < subject.getFromHlc() || endHlc > subject.getToHlc()) {
            throw new IllegalArgumentException(
                    "requested range ["
                            + startHlc
                            + ", "
                            + endHlc
                            + "] is not fully covered by the .owp subject ["
                            + subject.getFromHlc()
                            + ", "
                            + subject.getToHlc()
                            + "] — supply a wider .owp or narrow the range");
        }

        int examined = 0;
        for (OndeEvent event : events) {
            if (event == null) continue;
            long hlc = event.hlc();
            if (hlc < startHlc || hlc > endHlc) {
                continue;
            }
            examined++;
            if (predicate.matches(event)) {
                return new NonExistenceProof(
                        owpFile,
                        startHlc,
                        endHlc,
                        predicate,
                        examined,
                        true,
                        Optional.of(event.hash().toByteArray()));
            }
        }
        return new NonExistenceProof(
                owpFile, startHlc, endHlc, predicate, examined, false, Optional.empty());
    }
}
