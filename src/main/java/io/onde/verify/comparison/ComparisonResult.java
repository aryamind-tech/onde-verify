/*
 * Copyright (c) 2026 The Onde Authors.
 * Licensed under the Apache License, Version 2.0.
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
