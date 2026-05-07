/*
 * Copyright (c) 2026 The Onde Authors.
 * Licensed under the Apache License, Version 2.0.
 */
package io.onde.verify.content;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * {@code file://} resolver. Bundled with onde-verify; useful for local testing, sealed-disk audit
 * media (a USB drive of {@code .owp}+content), and dev workflows where content sits next to the
 * proof file (PM.01, spec v2.4).
 */
public final class FileContentResolver implements ContentResolver {

    @Override
    public boolean canResolve(URI uri) {
        return "file".equalsIgnoreCase(uri.getScheme());
    }

    @Override
    public InputStream resolve(URI uri, long maxBytes) throws ContentResolutionException {
        Path path;
        try {
            path = Paths.get(uri);
        } catch (IllegalArgumentException e) {
            throw new ContentResolutionException(uri, "invalid file URI: " + e.getMessage(), e);
        }
        long size;
        try {
            size = Files.size(path);
        } catch (IOException e) {
            throw new ContentResolutionException(uri, "could not stat file: " + e.getMessage(), e);
        }
        if (size > maxBytes) {
            throw new ContentResolutionException(
                    uri, "file size " + size + " exceeds maxBytes " + maxBytes);
        }
        try {
            return Files.newInputStream(path);
        } catch (IOException e) {
            throw new ContentResolutionException(uri, "could not open file: " + e.getMessage(), e);
        }
    }
}
