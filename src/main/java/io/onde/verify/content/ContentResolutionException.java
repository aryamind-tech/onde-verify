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
