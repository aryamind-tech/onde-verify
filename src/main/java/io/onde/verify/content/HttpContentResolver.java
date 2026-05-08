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
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/**
 * {@code http://} and {@code https://} resolver. Uses the JDK 11+ {@link HttpClient} so onde-verify
 * pulls no new transitive dependencies (PM.01, spec v2.4).
 *
 * <p>The resolver follows redirects ({@link HttpClient.Redirect#NORMAL}) and applies a 30-second
 * connect timeout. Per {@link ContentResolver}'s contract, the body is streamed and closed by the
 * caller.
 */
public final class HttpContentResolver implements ContentResolver {

    private static final HttpClient CLIENT =
            HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(30))
                    .followRedirects(HttpClient.Redirect.NORMAL)
                    .build();

    @Override
    public boolean canResolve(URI uri) {
        String scheme = uri.getScheme();
        return scheme != null
                && (scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"));
    }

    @Override
    public InputStream resolve(URI uri, long maxBytes) throws ContentResolutionException {
        HttpRequest request =
                HttpRequest.newBuilder(uri).GET().timeout(Duration.ofSeconds(120)).build();
        HttpResponse<InputStream> response;
        try {
            response = CLIENT.send(request, HttpResponse.BodyHandlers.ofInputStream());
        } catch (IOException e) {
            throw new ContentResolutionException(uri, "HTTP I/O error: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ContentResolutionException(uri, "HTTP fetch interrupted", e);
        }
        if (response.statusCode() / 100 != 2) {
            try {
                response.body().close();
            } catch (IOException ignored) {
                // best-effort cleanup; the upstream already failed
            }
            throw new ContentResolutionException(
                    uri, "HTTP " + response.statusCode() + " (non-2xx)");
        }
        long declared = response.headers().firstValueAsLong("content-length").orElse(-1L);
        if (declared >= 0L && declared > maxBytes) {
            try {
                response.body().close();
            } catch (IOException ignored) {
                // best-effort cleanup
            }
            throw new ContentResolutionException(
                    uri, "Content-Length " + declared + " exceeds maxBytes " + maxBytes);
        }
        return new BoundedInputStream(response.body(), uri, maxBytes);
    }

    /**
     * Wrapping stream that aborts when the cumulative byte count exceeds {@code maxBytes}. Closes
     * the delegate before throwing, so transport resources don't leak.
     */
    private static final class BoundedInputStream extends InputStream {
        private final InputStream delegate;
        private final URI uri;
        private final long maxBytes;
        private long bytesRead;

        BoundedInputStream(InputStream delegate, URI uri, long maxBytes) {
            this.delegate = delegate;
            this.uri = uri;
            this.maxBytes = maxBytes;
        }

        @Override
        public int read() throws IOException {
            int b = delegate.read();
            if (b < 0) {
                return b;
            }
            bytesRead += 1L;
            checkLimit();
            return b;
        }

        @Override
        public int read(byte[] buf, int off, int len) throws IOException {
            int n = delegate.read(buf, off, len);
            if (n < 0) {
                return n;
            }
            bytesRead += n;
            checkLimit();
            return n;
        }

        @Override
        public void close() throws IOException {
            delegate.close();
        }

        private void checkLimit() throws IOException {
            if (bytesRead > maxBytes) {
                try {
                    delegate.close();
                } catch (IOException ignored) {
                    // best-effort cleanup
                }
                throw new IOException(
                        "HTTP body bytes "
                                + bytesRead
                                + " exceeded maxBytes "
                                + maxBytes
                                + " for "
                                + uri);
            }
        }
    }
}
