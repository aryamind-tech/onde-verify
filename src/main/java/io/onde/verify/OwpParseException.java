/*
 * Copyright (c) 2026 The Onde Authors.
 * Licensed under the Apache License, Version 2.0.
 */
package io.onde.verify;

/**
 * Raised by {@link OwpFileReader} when the on-disk frame layout is malformed. The {@link
 * #attribution()} field identifies the smallest unit at which the failure was detected ("file",
 * "header", "v", "h", "len", "protobuf", etc.) — exactly the attribution semantics that
 * OWP_SPECIFICATION §7 requires for {@code FAIL} reports.
 */
public class OwpParseException extends Exception {

    private static final long serialVersionUID = 1L;

    private final String attribution;

    public OwpParseException(String message, String attribution) {
        super(message);
        this.attribution = attribution;
    }

    public OwpParseException(String message, String attribution, Throwable cause) {
        super(message, cause);
        this.attribution = attribution;
    }

    /** The OWP §7 attribution unit — for example {@code "header.h"} or {@code "ProofSubject"}. */
    public String attribution() {
        return attribution;
    }
}
