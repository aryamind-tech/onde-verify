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
package io.onde.verify.cli;

import io.onde.protocol.content.ContentRef;
import io.onde.verify.content.ContentResolverRegistry;
import io.onde.verify.content.ContentVerifier;
import java.io.PrintWriter;
import java.util.HexFormat;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code onde-verify verify-content} — full content verification (PM.01, spec v2.4).
 *
 * <p>Takes a {@link ContentRef} described by command-line flags ({@code --uri}, {@code --hash},
 * {@code --size}, {@code --content-type}), resolves the URI through the {@link
 * ContentResolverRegistry}, streams the bytes, recomputes SHA-256, and reports VERIFIED if the hash
 * matches.
 *
 * <p>This subcommand is the CLI surface for the "full verification" arm. The default {@code verify
 * <file.owp>} command continues to perform chain-only verification on a {@code .owp} — the v1
 * {@code .owp} schema does not carry events (D26), so per-event content verification happens
 * against an out-of-band ref source rather than against the proof file itself.
 */
@Command(
        name = "verify-content",
        description =
                "Resolve a ContentRef URI, hash the bytes, and verify against the declared hash."
                        + " Exit 0 = VERIFIED, 1 = mismatch, 2 = usage, 3 = resolver error.")
public final class VerifyContentCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(names = "--uri", required = true, description = "Content URI from a ContentRef.")
    String uri;

    @Option(
            names = "--hash",
            required = true,
            description = "Expected SHA-256 (lowercase hex, 64 chars).")
    String expectedHashHex;

    @Option(names = "--size", required = true, description = "Declared content size in bytes.")
    long size;

    @Option(
            names = "--content-type",
            description = "Declared MIME type (optional, defaults to application/octet-stream).")
    String contentType = "application/octet-stream";

    @Option(
            names = "--verbose",
            description = "Print the resolver dispatch chain and computed hash.")
    boolean verbose;

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();

        byte[] expected;
        try {
            expected = HexFormat.of().parseHex(expectedHashHex.trim());
        } catch (IllegalArgumentException e) {
            err.println("error: --hash is not valid hex: " + e.getMessage());
            return 2;
        }
        ContentRef ref;
        try {
            ref = new ContentRef(uri, expected, size, contentType);
        } catch (IllegalArgumentException e) {
            err.println("error: invalid ContentRef: " + e.getMessage());
            return 2;
        }

        ContentResolverRegistry registry = ContentResolverRegistry.discover();
        if (verbose) {
            out.println("Registered resolvers:");
            for (var r : registry.resolvers()) {
                out.println("  - " + r.getClass().getName());
            }
            out.println();
        }

        ContentVerifier verifier = new ContentVerifier(registry);
        ContentVerifier.Result result = verifier.verify(ref);

        out.println("Onde Content Verification");
        out.println("=========================");
        out.println("URI:           " + ref.uri());
        out.println("Declared size: " + ref.contentSize());
        out.println("Declared hash: " + HexFormat.of().formatHex(ref.contentHash()));
        out.println();
        out.println("Outcome: " + result.outcome());
        out.println("Detail:  " + result.message());
        if (verbose && result.computedHash() != null) {
            out.println("Computed hash: " + HexFormat.of().formatHex(result.computedHash()));
        }
        out.println();
        out.println("Result: " + (result.ok() ? "VERIFIED" : "VERIFICATION FAILED"));

        return switch (result.outcome()) {
            case VERIFIED -> 0;
            case HASH_MISMATCH, SIZE_MISMATCH -> 1;
            case UNSUPPORTED_SCHEME, RESOLVER_FAILED -> 3;
        };
    }
}
