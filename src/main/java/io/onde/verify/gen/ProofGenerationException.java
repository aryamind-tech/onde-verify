/*
 * Copyright (c) 2026 The Onde Authors.
 * Licensed under the Apache License, Version 2.0.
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
