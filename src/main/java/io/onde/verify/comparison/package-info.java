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
 * Migration verification: compare two {@code .owp} streams that attest the same logical event
 * history captured from different systems (typically source-system and target-system Witness
 * deployments running in parallel during a migration).
 *
 * <p>The comparison runs over what the v1 {@code .owp} schema actually carries (per
 * SPEC_DECISIONS.md D30): {@code ProofSubject.event_count}, Merkle root agreement, time-window
 * alignment, and cryptographic integrity of each side independently. Per-event comparison from a
 * {@code .owp} alone is not possible in v1 — leaves are not transported in the file. The {@link
 * io.onde.verify.comparison.EquivalenceChecker} and {@link
 * io.onde.verify.comparison.OrderingChecker} primitives operate on raw {@code OndeEvent} lists when
 * callers supply them out-of-band (test fixture, side-by-side event archive, etc.).
 *
 * <p>Per-event comparison from {@code .owp} alone arrives in a future schema variant that carries
 * leaves; this package's API is shaped so the v2 code path drops in without breaking the {@link
 * io.onde.verify.comparison.ComparisonEngine} interface.
 */
package io.onde.verify.comparison;
