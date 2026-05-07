/*
 * Copyright (c) 2026 The Onde Authors.
 * Licensed under the Apache License, Version 2.0.
 */
package io.onde.verify.content;

import java.net.URI;

/**
 * Thrown when a {@link ContentResolver} cannot satisfy a fetch request — unreachable URI, denied
 * credentials, oversize response, or malformed bytes (PM.01, spec v2.4).
 */
public final class ContentResolutionException extends Exception {

    private static final long serialVersionUID = 1L;

    private final URI uri;

    public ContentResolutionException(URI uri, String message) {
        super(message + " (uri=" + uri + ")");
        this.uri = uri;
    }

    public ContentResolutionException(URI uri, String message, Throwable cause) {
        super(message + " (uri=" + uri + ")", cause);
        this.uri = uri;
    }

    public URI uri() {
        return uri;
    }
}
