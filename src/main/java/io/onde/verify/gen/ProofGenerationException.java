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
package io.onde.verify.gen;

/**
 * Thrown when a {@link ProofGenerator} cannot produce a conforming {@code .owp} document. Wraps
 * underlying I/O, signing, or schema-resolution failures so callers see a single failure type. The
 * message always describes the failure attribution at the highest meaningful granularity (event
 * index, segment id, key fingerprint, etc.).
 */
public class ProofGenerationException extends Exception {

    private static final long serialVersionUID = 1L;

    public ProofGenerationException(String message) {
        super(message);
    }

    public ProofGenerationException(String message, Throwable cause) {
        super(message, cause);
    }
}
