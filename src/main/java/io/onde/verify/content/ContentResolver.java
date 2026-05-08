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

import java.io.InputStream;
import java.net.URI;

/**
 * Pluggable resolver for content URIs referenced by by-reference Onde events (PM.01, spec v2.4).
 *
 * <p>A {@code ContentResolver} fetches the bytes of content stored elsewhere — S3, an HTTP server,
 * the local filesystem, IPFS, or a customer-internal URI scheme. Implementations register via
 * {@link java.util.ServiceLoader} ({@code
 * META-INF/services/io.onde.verify.content.ContentResolver}) and {@link ContentResolverRegistry}
 * dispatches to the first resolver whose {@link #canResolve} returns {@code true}.
 *
 * <h2>Bundled resolvers</h2>
 *
 * <p>{@code onde-verify} ships {@link FileContentResolver} ({@code file://}) and {@link
 * HttpContentResolver} ({@code http://}, {@code https://}). Both depend only on the JDK so the
 * verifier's "dependency-minimal, WASM-portable" property is preserved (D29). An {@code s3://}
 * resolver lives in a separate optional module {@code onde-verify-aws} to avoid pulling the AWS SDK
 * into the core verifier (D32).
 *
 * <h2>Resolver responsibilities</h2>
 *
 * <ul>
 *   <li><b>Refuse oversize fetches.</b> Implementations MUST honour {@code maxBytes}; downloading
 *       more than the {@code ContentRef.contentSize} field claims is a referential-integrity break
 *       and the resolver should fail fast.
 *   <li><b>Stream where practical.</b> Implementations return an {@link InputStream} so the
 *       verifier can hash without materialising large content in memory.
 *   <li><b>No retry policy by default.</b> Verifiers run inside operator-controlled environments;
 *       retry/backoff belongs in the application layer.
 * </ul>
 */
public interface ContentResolver {

    /**
     * Returns {@code true} iff this resolver knows how to fetch {@code uri}. Typical
     * implementations check the URI scheme; some may also inspect host/path patterns.
     */
    boolean canResolve(URI uri);

    /**
     * Fetch the content at {@code uri}. The returned stream MUST be closed by the caller.
     *
     * <p>{@code maxBytes} is the resolver's hard upper bound: if the underlying transport reports a
     * content-length larger than {@code maxBytes}, the resolver MUST throw without opening the
     * stream. If the actual byte count exceeds {@code maxBytes} during streaming, the resolver MUST
     * close and throw before reading further.
     *
     * @throws ContentResolutionException if the URI is unreachable, refuses access, exceeds size,
     *     or returns malformed bytes.
     */
    InputStream resolve(URI uri, long maxBytes) throws ContentResolutionException;
}
