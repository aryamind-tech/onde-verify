/*
 * Copyright (c) 2026 The Onde Authors.
 * Licensed under the Apache License, Version 2.0.
 */
package io.onde.verify.content;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.onde.protocol.content.ContentRef;
import io.onde.protocol.content.OndeContent;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ContentVerifierTest {

    @Test
    void verifiesFileContentMatchingHash(@TempDir Path tmp) throws IOException {
        byte[] body = "the witness saw it happen".getBytes();
        Path file = tmp.resolve("evidence.txt");
        Files.write(file, body);
        byte[] hash = OndeContent.hash(body);

        ContentRef ref = new ContentRef(file.toUri().toString(), hash, body.length, "text/plain");

        ContentVerifier verifier = ContentVerifier.discover();
        ContentVerifier.Result result = verifier.verify(ref);

        assertTrue(result.ok());
        assertEquals(ContentVerifier.Outcome.VERIFIED, result.outcome());
    }

    @Test
    void detectsHashMismatch(@TempDir Path tmp) throws IOException {
        byte[] body = "tampered evidence".getBytes();
        Path file = tmp.resolve("evidence.txt");
        Files.write(file, body);
        byte[] wrongHash = OndeContent.hash("a different document".getBytes());

        ContentRef ref =
                new ContentRef(file.toUri().toString(), wrongHash, body.length, "text/plain");

        ContentVerifier.Result result = ContentVerifier.discover().verify(ref);

        assertFalse(result.ok());
        assertEquals(ContentVerifier.Outcome.HASH_MISMATCH, result.outcome());
        assertTrue(result.message().contains("expected hash"));
    }

    @Test
    void detectsSizeMismatch(@TempDir Path tmp) throws IOException {
        byte[] body = "five.".getBytes();
        Path file = tmp.resolve("evidence.txt");
        Files.write(file, body);
        byte[] hash = OndeContent.hash(body);

        // Claim more bytes than the file has.
        ContentRef ref = new ContentRef(file.toUri().toString(), hash, 9999L, "text/plain");

        ContentVerifier.Result result = ContentVerifier.discover().verify(ref);

        assertFalse(result.ok());
        assertEquals(ContentVerifier.Outcome.SIZE_MISMATCH, result.outcome());
    }

    @Test
    void reportsUnsupportedScheme() {
        // The 'ipfs' scheme has no bundled resolver; should report cleanly.
        byte[] hash = OndeContent.hash("ipfs body".getBytes());
        ContentRef ref =
                new ContentRef(
                        "ipfs://QmExampleCidStringForTestingPurposesOnly",
                        hash,
                        9L,
                        "application/octet-stream");

        ContentVerifier.Result result = ContentVerifier.discover().verify(ref);

        assertEquals(ContentVerifier.Outcome.UNSUPPORTED_SCHEME, result.outcome());
    }

    @Test
    void reportsResolverFailureForMissingFile(@TempDir Path tmp) {
        byte[] hash = OndeContent.hash(new byte[] {});
        ContentRef ref =
                new ContentRef(
                        tmp.resolve("does-not-exist.bin").toUri().toString(),
                        hash,
                        0L,
                        "application/octet-stream");

        ContentVerifier.Result result = ContentVerifier.discover().verify(ref);

        assertEquals(ContentVerifier.Outcome.RESOLVER_FAILED, result.outcome());
    }

    @Test
    void registryDiscoversBundledResolvers() {
        ContentResolverRegistry registry = ContentResolverRegistry.discover();
        assertTrue(registry.resolvers().stream().anyMatch(r -> r instanceof FileContentResolver));
        assertTrue(registry.resolvers().stream().anyMatch(r -> r instanceof HttpContentResolver));
    }
}
