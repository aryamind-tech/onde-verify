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
package io.onde.verify;

import io.onde.verify.spec.OndeWitnessProof;
import io.onde.verify.spec.ProofSubject;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Structured outcome of {@link OwpVerifier#verify}. The report carries:
 *
 * <ul>
 *   <li>An overall {@link Result} (VERIFIED or FAILED — 2-state per OWP §7).
 *   <li>An ordered map of named checks → per-check {@link CheckStatus}, mirroring the text-output
 *       lines the CLI prints. Order is insertion order so callers can rely on a deterministic
 *       presentation across runs.
 *   <li>An optional {@link Failure} pinpointing the first failing check.
 *   <li>The {@link ProofSubject} from the proof (echo, for human transcripts) and the proof's
 *       {@code event_count} (the v1 verifier surfaces this as "events verified").
 *   <li>A list of advisory warnings (T31 causal-link assessments today; key-compromise warnings in
 *       a future schema version).
 * </ul>
 *
 * <p>Both the text output and the {@code --json} output of the CLI are derived deterministically
 * from this record — no presentation logic lives outside this type's fields.
 *
 * <p>F-4(a): the public {@link Result} surface is 2-state to match OWP §7's PASS/FAIL contract.
 * Earlier revisions distinguished a third {@code ERROR} state for "couldn't structurally complete
 * verification". That distinction now lives in {@link Failure#attribution} so the public API stays
 * 2-state while diagnostic detail is preserved for human / structured consumers.
 */
public record VerificationReport(
        Result result,
        Map<String, CheckStatus> checks,
        Failure failure,
        ProofSubject subject,
        long eventsVerified,
        List<String> warnings) {

    public VerificationReport {
        Objects.requireNonNull(result, "result");
        Objects.requireNonNull(checks, "checks");
        Objects.requireNonNull(warnings, "warnings");
        // Defensive copy so the report is effectively immutable from the caller's POV.
        checks = Collections.unmodifiableMap(new LinkedHashMap<>(checks));
        warnings = List.copyOf(warnings);
    }

    /**
     * Top-level outcome (OWP §7 — 2-state). The CLI translates VERIFIED → exit 0, FAILED → exit 1.
     * Structural-failure detail (what previously surfaced as a separate ERROR state) is preserved
     * in {@link Failure#attribution}, NOT in the top-level Result. See F-4(a) in the findings log.
     */
    public enum Result {
        /** Every check ran and every check passed. */
        VERIFIED,

        /**
         * At least one check failed, OR verification could not structurally complete. Inspect
         * {@link Failure#check} and {@link Failure#attribution} for which axis failed and why.
         */
        FAILED
    }

    /** Per-check status. */
    public enum CheckStatus {
        PASS,
        FAIL,
        SKIP
    }

    /** First failure location, if any. */
    public record Failure(String check, String reason, String attribution) {}

    /** Builder for {@link VerificationReport} that preserves check insertion order. */
    public static final class Builder {
        private final Map<String, CheckStatus> checks = new LinkedHashMap<>();
        private final java.util.List<String> warnings = new java.util.ArrayList<>();
        private Failure failure;
        private ProofSubject subject = ProofSubject.getDefaultInstance();
        private long eventsVerified;

        public Builder pass(String check) {
            checks.put(check, CheckStatus.PASS);
            return this;
        }

        public Builder fail(String check, String reason, String attribution) {
            checks.put(check, CheckStatus.FAIL);
            if (failure == null) {
                failure = new Failure(check, reason, attribution);
            }
            return this;
        }

        public Builder skip(String check) {
            checks.put(check, CheckStatus.SKIP);
            return this;
        }

        public Builder subject(ProofSubject subject) {
            this.subject = subject;
            return this;
        }

        public Builder fromProof(OndeWitnessProof proof) {
            this.subject = proof.getSubject();
            this.eventsVerified = proof.getSubject().getEventCount();
            return this;
        }

        public Builder eventsVerified(long n) {
            this.eventsVerified = n;
            return this;
        }

        public Builder warn(String warning) {
            warnings.add(warning);
            return this;
        }

        public VerificationReport build() {
            Result r;
            if (failure != null) {
                r = Result.FAILED;
            } else if (checks.values().stream().anyMatch(s -> s == CheckStatus.FAIL)) {
                r = Result.FAILED;
            } else {
                r = Result.VERIFIED;
            }
            return new VerificationReport(r, checks, failure, subject, eventsVerified, warnings);
        }

        /**
         * Build a FAILED report for a structural / pre-cryptographic-check failure (bad framing,
         * unparseable input, missing required field). Per F-4(a), the public Result is FAILED — the
         * structural nature of the failure is recorded in {@code attribution} so consumers can
         * distinguish "crypto check failed" from "couldn't structurally complete".
         */
        public VerificationReport buildAsError(String check, String reason, String attribution) {
            this.failure = new Failure(check, reason, attribution);
            checks.put(check, CheckStatus.FAIL);
            return new VerificationReport(
                    Result.FAILED, checks, failure, subject, eventsVerified, warnings);
        }
    }
}
