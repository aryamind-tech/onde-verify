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
package io.onde.verify.comparison;

/**
 * Possible outcomes of comparing two {@code .owp} streams.
 *
 * <p>The outcome categories are mutually exclusive at the {@link ComparisonReport#result()} level:
 * when more than one category fires (e.g. count mismatch AND Merkle-root mismatch), the report
 * rolls them up into {@link #MULTIPLE_ISSUES} and exposes the per-category detail through the
 * report's lists.
 */
public enum ComparisonResult {
    /**
     * Streams attest the same content: same {@code event_count}, same Merkle root, same time
     * window.
     */
    EQUIVALENT,

    /** Source stream has more events than target (data loss). */
    SOURCE_HAS_MORE,

    /** Target stream has more events than source (extraneous data). */
    TARGET_HAS_MORE,

    /** Same {@code event_count} but Merkle roots disagree (transformation). */
    EVENTS_DIFFER,

    /** Time-window endpoints (HLCs) do not align. */
    ORDERING_VIOLATED,

    /** Cryptographic verification failed on one or both streams. */
    INTEGRITY_FAILED,

    /** Multiple categories of difference. See per-list detail in {@link ComparisonReport}. */
    MULTIPLE_ISSUES
}
