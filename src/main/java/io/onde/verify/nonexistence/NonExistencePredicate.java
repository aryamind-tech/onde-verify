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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Predicate language for {@link NonExistenceProver} (D51.2).
 *
 * <p>Five primitive predicates each operating on a single {@link OndeEvent} field, plus two
 * compositions ({@link And}, {@link Or}). No NOT primitive — the proof's PASS / FAIL semantics
 * already encodes negation; double negation would be confusing. No predicate that requires external
 * resolution (payload-derefs, content-resolver lookups, schema-namespace lookups) — the predicate
 * operates strictly on event fields available locally.
 *
 * <p><b>Note on event-type vs schema-hash.</b> At the {@link OndeEvent} level the event type is
 * carried as a 32-byte SHA-256 schema hash, not as a textual name. The textual name lives in {@code
 * SchemaRegistry.SchemaEntry.event_type}, which the v0.1.0 prover does NOT consult (per the "no
 * external resolution" rule). The prompt's draft signature listed both {@code
 * EventTypeMatches(String)} and {@code SchemaHashMatches(byte[])}; in this implementation they
 * collapse to a single {@link SchemaHashMatches} primitive. The CLI DSL accepts both {@code
 * eventType=<hex>} and {@code schemaHash=<hex>} as aliases for the same primitive.
 */
public sealed interface NonExistencePredicate {

    /**
     * @return {@code true} if {@code event} matches this predicate.
     */
    boolean matches(OndeEvent event);

    /**
     * Matches when {@code event.schemaHash()} equals {@link #schemaHash()} byte-for-byte. The
     * schema hash is the 32-byte SHA-256 of the schema descriptor that defines the event's payload;
     * identifying an event by schema hash is identical to identifying it by event type in the
     * absence of schema-namespace lookups.
     */
    record SchemaHashMatches(byte[] schemaHash) implements NonExistencePredicate {
        public SchemaHashMatches {
            Objects.requireNonNull(schemaHash, "schemaHash");
            if (schemaHash.length != 32) {
                throw new IllegalArgumentException(
                        "schemaHash must be 32 bytes, got " + schemaHash.length);
            }
            schemaHash = schemaHash.clone();
        }

        @Override
        public byte[] schemaHash() {
            return schemaHash.clone();
        }

        @Override
        public boolean matches(OndeEvent event) {
            return Arrays.equals(schemaHash, event.schemaHash());
        }
    }

    /**
     * Matches when any entry in {@code event.intendedAfter()} equals {@link #eventHash()} — i.e.
     * the event declares a causal reference back to the supplied hash. Useful for predicates of the
     * form "did anything in the range cite event X as its causal precursor?"
     */
    record IntendedAfterContains(byte[] eventHash) implements NonExistencePredicate {
        public IntendedAfterContains {
            Objects.requireNonNull(eventHash, "eventHash");
            if (eventHash.length != 32) {
                throw new IllegalArgumentException(
                        "eventHash must be 32 bytes, got " + eventHash.length);
            }
            eventHash = eventHash.clone();
        }

        @Override
        public byte[] eventHash() {
            return eventHash.clone();
        }

        @Override
        public boolean matches(OndeEvent event) {
            for (var ref : event.intendedAfter()) {
                if (Arrays.equals(eventHash, ref.toByteArray())) {
                    return true;
                }
            }
            return false;
        }
    }

    /**
     * Matches when the supplied 32-byte producer fingerprint equals the event's primary {@code
     * producerKeyFingerprint} OR appears in {@code event.additionalSigners()} (D49). A predicate
     * "did producer X ever co-sign anything in this range" returns true regardless of whether X was
     * the primary or additional signer.
     */
    record SignedBy(byte[] producerFingerprint) implements NonExistencePredicate {
        public SignedBy {
            Objects.requireNonNull(producerFingerprint, "producerFingerprint");
            if (producerFingerprint.length != 32) {
                throw new IllegalArgumentException(
                        "producerFingerprint must be 32 bytes, got " + producerFingerprint.length);
            }
            producerFingerprint = producerFingerprint.clone();
        }

        @Override
        public byte[] producerFingerprint() {
            return producerFingerprint.clone();
        }

        @Override
        public boolean matches(OndeEvent event) {
            if (Arrays.equals(producerFingerprint, event.producerKeyFingerprint())) {
                return true;
            }
            for (byte[] signer : event.additionalSigners()) {
                if (Arrays.equals(producerFingerprint, signer)) {
                    return true;
                }
            }
            return false;
        }
    }

    /**
     * Matches when {@code event.payload()} contains {@link #pattern()} as a contiguous byte
     * subsequence. No regex, no UTF-8 decoding, no JSON parsing — those would inflate the surface
     * and require a payload-codec map the verifier does not have. Customer queries that need
     * pattern matching inside structured payloads encode the pattern in the same wire form as the
     * payload (e.g. for protobuf-encoded payloads, encode the search field with the same tag and
     * pass the bytes).
     */
    record PayloadContainsPattern(byte[] pattern) implements NonExistencePredicate {
        public PayloadContainsPattern {
            Objects.requireNonNull(pattern, "pattern");
            if (pattern.length == 0) {
                throw new IllegalArgumentException("pattern must be non-empty");
            }
            pattern = pattern.clone();
        }

        @Override
        public byte[] pattern() {
            return pattern.clone();
        }

        @Override
        public boolean matches(OndeEvent event) {
            return indexOf(event.payload(), pattern) >= 0;
        }

        /** Naive O(N*M) byte-array search. Adequate for v0.1.0 — payloads are bounded to 10 MiB. */
        private static int indexOf(byte[] haystack, byte[] needle) {
            outer:
            for (int i = 0; i <= haystack.length - needle.length; i++) {
                for (int j = 0; j < needle.length; j++) {
                    if (haystack[i + j] != needle[j]) {
                        continue outer;
                    }
                }
                return i;
            }
            return -1;
        }
    }

    /** Composition: matches when EVERY child predicate matches. */
    record And(List<NonExistencePredicate> predicates) implements NonExistencePredicate {
        public And {
            Objects.requireNonNull(predicates, "predicates");
            if (predicates.isEmpty()) {
                throw new IllegalArgumentException("And requires at least one predicate");
            }
            predicates = Collections.unmodifiableList(new ArrayList<>(predicates));
            for (NonExistencePredicate p : predicates) {
                Objects.requireNonNull(p, "predicate");
            }
        }

        @Override
        public boolean matches(OndeEvent event) {
            for (NonExistencePredicate p : predicates) {
                if (!p.matches(event)) {
                    return false;
                }
            }
            return true;
        }
    }

    /** Composition: matches when ANY child predicate matches. */
    record Or(List<NonExistencePredicate> predicates) implements NonExistencePredicate {
        public Or {
            Objects.requireNonNull(predicates, "predicates");
            if (predicates.isEmpty()) {
                throw new IllegalArgumentException("Or requires at least one predicate");
            }
            predicates = Collections.unmodifiableList(new ArrayList<>(predicates));
            for (NonExistencePredicate p : predicates) {
                Objects.requireNonNull(p, "predicate");
            }
        }

        @Override
        public boolean matches(OndeEvent event) {
            for (NonExistencePredicate p : predicates) {
                if (p.matches(event)) {
                    return true;
                }
            }
            return false;
        }
    }
}
