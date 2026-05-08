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
