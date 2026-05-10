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

/**
 * Enumeration-based proofs of non-existence over Onde event chains (D51, prompt 09.15).
 *
 * <p>A non-existence proof asserts that no event in a chain range matches a caller-supplied
 * predicate. The v0.1.0 implementation is enumeration-based: the prover walks the events the caller
 * supplies, filters to the requested HLC range, and confirms none match. This is honest about what
 * it proves — the guarantee is no stronger than "the chain the verifier consulted is complete over
 * the range."
 *
 * <p>Cryptographic non-membership (sparse Merkle commitments, RSA accumulators) is explicitly out
 * of scope for v0.1.0; deferred to v0.2.0. See {@code SPEC_DECISIONS.md} D51.1 for the framing.
 *
 * <h2>API surface</h2>
 *
 * <ul>
 *   <li>{@link io.onde.verify.nonexistence.NonExistencePredicate} — sealed predicate language with
 *       five primitives ({@code SchemaHashMatches}, {@code IntendedAfterContains}, {@code
 *       SignedBy}, {@code PayloadContainsPattern}) plus {@code And} / {@code Or} composition.
 *   <li>{@link io.onde.verify.nonexistence.NonExistenceProver} — the prover entry point.
 *   <li>{@link io.onde.verify.nonexistence.NonExistenceProof} — the result record. PASS means no
 *       matching event was found ({@code predicateMatched = false}); FAIL surfaces the matching
 *       event hash.
 * </ul>
 */
package io.onde.verify.nonexistence;
