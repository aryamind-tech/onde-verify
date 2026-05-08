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
