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
package io.onde.verify.anchor;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Outcome of verifying a single {@code ExternalTimeAnchor} lifecycle event (D50.4, prompt 09.14).
 *
 * <p>Sealed two-state result mirroring the {@code MultiPartyVerificationResult} (D49.5) shape: a
 * verified anchor exposes the TSA-attested {@code genTime}; a failed anchor surfaces an {@link
 * AttributionCode} suitable for inclusion in a {@code VerificationReport}.
 */
public sealed interface AnchorVerificationResult {

    boolean verified();

    /** Construct a verified result. {@code genTime} is the TSA-attested timestamp. */
    static AnchorVerificationResult verified(String tsaIdentity, Instant genTime) {
        return new Verified(tsaIdentity, genTime);
    }

    /** Construct a failed result with the attribution code and human-readable reason. */
    static AnchorVerificationResult failed(AttributionCode code, String reason) {
        return new Failed(code, reason);
    }

    /** Per-D50.4 attribution surface for failed anchor verification. */
    enum AttributionCode {
        /** Token bytes did not parse as a valid RFC 3161 TimeStampToken. */
        EXTERNAL_TIME_ANCHOR_MALFORMED,
        /** Token's messageImprint did not match the anchored chain hash. */
        EXTERNAL_TIME_ANCHOR_HASH_MISMATCH,
        /** Token's TSA signature did not validate against any trusted root. */
        EXTERNAL_TIME_ANCHOR_INVALID_SIGNATURE,
        /** Token's signing certificate was outside its validity window at genTime. */
        EXTERNAL_TIME_ANCHOR_CERT_EXPIRED,
        /** No trusted TSA certificate matched the token's signerInfo. */
        EXTERNAL_TIME_ANCHOR_UNKNOWN_TSA,
        /** Token genTime fell outside the [hlc(parent), hlc(next)] window beyond skew. */
        EXTERNAL_TIME_ANCHOR_HLC_INCONSISTENT,
        /** Generic catch-all for verifier-internal errors that prevented evaluation. */
        EXTERNAL_TIME_ANCHOR_INVALID
    }

    /** Verified-state record carrying the TSA-attested timestamp. */
    record Verified(String tsaIdentity, Instant genTime) implements AnchorVerificationResult {
        public Verified {
            Objects.requireNonNull(tsaIdentity, "tsaIdentity");
            Objects.requireNonNull(genTime, "genTime");
        }

        @Override
        public boolean verified() {
            return true;
        }
    }

    /** Failed-state record with attribution code and reason text. */
    record Failed(AttributionCode code, String reason) implements AnchorVerificationResult {
        public Failed {
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(reason, "reason");
        }

        @Override
        public boolean verified() {
            return false;
        }
    }

    /** Convenience accessor for the genTime if this result is {@link Verified}. */
    default Optional<Instant> attestedGenTime() {
        return this instanceof Verified v ? Optional.of(v.genTime()) : Optional.empty();
    }
}
