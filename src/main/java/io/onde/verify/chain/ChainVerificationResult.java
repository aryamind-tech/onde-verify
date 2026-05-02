/*
 * Copyright (c) 2026 The Onde Authors.
 * Licensed under the Apache License, Version 2.0.
 */
package io.onde.verify.chain;

/**
 * Outcome of {@link ChainVerifier#verify}. Either the chain verified all the way through ({@link
 * Verified}, with the count of events checked) or it failed at a specific event ({@link Failed},
 * with the zero-based event index and a human-readable reason).
 */
public sealed interface ChainVerificationResult
        permits ChainVerificationResult.Verified, ChainVerificationResult.Failed {

    boolean isVerified();

    /** All events linked correctly. */
    record Verified(long eventCount) implements ChainVerificationResult {
        @Override
        public boolean isVerified() {
            return true;
        }
    }

    /**
     * Verification failed at {@code eventIndex} (zero-based, counted in the order events were
     * emitted by the iterator passed to {@link ChainVerifier#verify}).
     */
    record Failed(long eventIndex, String reason) implements ChainVerificationResult {
        @Override
        public boolean isVerified() {
            return false;
        }
    }

    static ChainVerificationResult verified(long eventCount) {
        return new Verified(eventCount);
    }

    static ChainVerificationResult failed(long eventIndex, String reason) {
        return new Failed(eventIndex, reason);
    }
}
