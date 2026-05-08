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

import io.onde.protocol.content.ContentRef;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Resolves a {@link ContentRef} via the {@link ContentResolverRegistry}, streams the bytes,
 * recomputes their SHA-256, and compares against the ref's declared hash (PM.01, spec v2.4).
 *
 * <p>This is the "full verification" arm of the prompt. The "chain-only" arm is just {@link
 * io.onde.verify.OwpVerifier}: it never calls this class, never resolves URIs, and never reads
 * customer content. Operators select between the two via the verify CLI's {@code
 * --full-content-check} flag.
 */
public final class ContentVerifier {

    /**
     * Safety margin: resolvers are allowed to deliver up to this many extra bytes past the declared
     * content_size before failing. Provides slack for transport-level metadata while still catching
     * pathological oversize.
     */
    private static final long MAX_BYTES_OVERHEAD = 4096L;

    private final ContentResolverRegistry registry;

    public ContentVerifier(ContentResolverRegistry registry) {
        this.registry = Objects.requireNonNull(registry, "registry");
    }

    /** Default-classloader convenience for the common case. */
    public static ContentVerifier discover() {
        return new ContentVerifier(ContentResolverRegistry.discover());
    }

    /**
     * Verify {@code ref}: fetch the content, hash it, compare to {@code ref.contentHash()}. Returns
     * the outcome — never throws on a verification failure (cleaner integration with the CLI
     * report-rendering path).
     */
    public Result verify(ContentRef ref) {
        Objects.requireNonNull(ref, "ref");
        URI uri;
        try {
            uri = new URI(ref.uri());
        } catch (URISyntaxException e) {
            // The ContentRef constructor already rejects malformed URIs, so this branch should
            // be unreachable. If it triggers, surface it as a resolver problem rather than
            // aborting verification.
            return Result.failed(ref, "URI is not RFC 3986 compliant: " + e.getMessage());
        }
        ContentResolver resolver = registry.resolverFor(uri);
        if (resolver == null) {
            return Result.unsupported(ref, uri);
        }
        long maxBytes = ref.contentSize() + MAX_BYTES_OVERHEAD;
        byte[] computedHash;
        long actualSize;
        try (InputStream stream = resolver.resolve(uri, maxBytes)) {
            HashingResult hr = streamSha256(stream, maxBytes);
            computedHash = hr.digest;
            actualSize = hr.bytesRead;
        } catch (ContentResolutionException e) {
            return Result.failed(ref, "resolver: " + e.getMessage());
        } catch (IOException e) {
            return Result.failed(ref, "I/O during fetch: " + e.getMessage());
        }
        if (actualSize != ref.contentSize()) {
            return Result.sizeMismatch(ref, actualSize);
        }
        if (!Arrays.equals(computedHash, ref.contentHash())) {
            return Result.hashMismatch(ref, computedHash);
        }
        return Result.verified(ref);
    }

    private static HashingResult streamSha256(InputStream in, long maxBytes) throws IOException {
        MessageDigest sha256;
        try {
            sha256 = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable in this JRE", e);
        }
        byte[] buf = new byte[64 * 1024];
        long total = 0L;
        int n;
        while ((n = in.read(buf)) > 0) {
            sha256.update(buf, 0, n);
            total += n;
            if (total > maxBytes) {
                throw new IOException("content body exceeds maxBytes " + maxBytes);
            }
        }
        HashingResult r = new HashingResult();
        r.digest = sha256.digest();
        r.bytesRead = total;
        return r;
    }

    /** Internal carrier so {@code streamSha256} can return both bytesRead and digest. */
    private static final class HashingResult {
        byte[] digest;
        long bytesRead;
    }

    /**
     * Outcome of {@link #verify}. Use the {@link Outcome} enum for control flow; use the other
     * accessors for human-readable rendering.
     */
    public record Result(
            Outcome outcome, ContentRef ref, String message, byte[] computedHash, long actualSize) {

        public Result {
            Objects.requireNonNull(outcome, "outcome");
            Objects.requireNonNull(ref, "ref");
            Objects.requireNonNull(message, "message");
            // computedHash + actualSize are nullable / -1 in non-mismatch outcomes
            computedHash = computedHash == null ? null : computedHash.clone();
        }

        public boolean ok() {
            return outcome == Outcome.VERIFIED;
        }

        @Override
        public byte[] computedHash() {
            return computedHash == null ? null : computedHash.clone();
        }

        static Result verified(ContentRef ref) {
            return new Result(Outcome.VERIFIED, ref, "content hash matches", null, -1L);
        }

        static Result unsupported(ContentRef ref, URI uri) {
            return new Result(
                    Outcome.UNSUPPORTED_SCHEME,
                    ref,
                    "no ContentResolver registered for URI scheme '" + uri.getScheme() + "'",
                    null,
                    -1L);
        }

        static Result failed(ContentRef ref, String message) {
            return new Result(Outcome.RESOLVER_FAILED, ref, message, null, -1L);
        }

        static Result sizeMismatch(ContentRef ref, long actual) {
            return new Result(
                    Outcome.SIZE_MISMATCH,
                    ref,
                    "expected size " + ref.contentSize() + " but resolver delivered " + actual,
                    null,
                    actual);
        }

        static Result hashMismatch(ContentRef ref, byte[] computed) {
            return new Result(
                    Outcome.HASH_MISMATCH,
                    ref,
                    "expected hash " + hex(ref.contentHash()) + " but computed " + hex(computed),
                    computed,
                    -1L);
        }

        private static String hex(byte[] bytes) {
            return HexFormat.of().formatHex(bytes);
        }
    }

    public enum Outcome {
        VERIFIED,
        UNSUPPORTED_SCHEME,
        RESOLVER_FAILED,
        SIZE_MISMATCH,
        HASH_MISMATCH
    }
}
