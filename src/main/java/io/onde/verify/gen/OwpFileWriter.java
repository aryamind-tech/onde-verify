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
package io.onde.verify.gen;

import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORGenerator;
import io.onde.verify.spec.OndeWitnessProof;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;

/**
 * Serialises a fully-populated {@link OndeWitnessProof} (signature in field 9) to the on-disk
 * {@code .owp} layout defined in {@code OWP_SPECIFICATION.md} §3:
 *
 * <pre>
 *   [magic 4 B "OWP1"] [cbor header] [protobuf payload]
 * </pre>
 *
 * <p>The header is canonical CBOR per RFC 8949 §4.2.1 with the key set documented in
 * OWP_SPECIFICATION §3.2: {@code v=1}, {@code len=payload.length}, {@code alg="SHA256"}, {@code
 * h=SHA-256(payload bytes)}, {@code ct="application/onde.witness.v1"}, {@code enc="identity"}.
 * Compression (the {@code enc="zstd"} variant) is permitted by the spec but not implemented in v1 —
 * no v1 producer or verifier needs it.
 *
 * <p>This class lives in onde-verify so any conforming producer (Native Mode in Onde Store, or
 * External Mode in Onde Witness from week 6) can use it without taking on a BUSL dependency.
 */
public final class OwpFileWriter {

    /** ASCII bytes "OWP1" — file magic per OWP_SPECIFICATION.md §3.1. */
    public static final byte[] MAGIC = {0x4F, 0x57, 0x50, 0x31};

    /** CBOR header schema version. */
    public static final int HEADER_SCHEMA_VERSION = 1;

    /** Hash algorithm identifier used in the header (and in {@code ChainProof.algorithm}). */
    public static final String HASH_ALGORITHM = "SHA256";

    /** Fixed payload content-type per OWP_SPECIFICATION §3.2. */
    public static final String CONTENT_TYPE = "application/onde.witness.v1";

    /** Default (and v1-only) payload encoding. */
    public static final String ENCODING_IDENTITY = "identity";

    private static final CBORFactory CBOR_FACTORY = new CBORFactory();

    private OwpFileWriter() {}

    /**
     * Serialise {@code proof} to {@code outputFile}. Overwrites any existing file. The proof's
     * field 9 ({@code proof_signature}) MUST already be populated; this method does not sign.
     */
    public static void write(OndeWitnessProof proof, Path outputFile) throws IOException {
        Objects.requireNonNull(proof, "proof");
        Objects.requireNonNull(outputFile, "outputFile");
        Files.write(outputFile, encode(proof));
    }

    /**
     * Encode {@code proof} to a fresh byte array in the {@code .owp} on-disk layout. Same content
     * that {@link #write} would persist; useful for tests and for non-file destinations.
     */
    public static byte[] encode(OndeWitnessProof proof) throws IOException {
        Objects.requireNonNull(proof, "proof");
        byte[] payload = proof.toByteArray();
        byte[] payloadHash = sha256(payload);
        byte[] header = encodeHeader(payload.length, payloadHash);

        ByteArrayOutputStream out =
                new ByteArrayOutputStream(MAGIC.length + header.length + payload.length);
        out.write(MAGIC);
        out.write(header);
        out.write(payload);
        return out.toByteArray();
    }

    /**
     * Build the canonical CBOR header for a payload of the given length and hash. Exposed for tests
     * that exercise the header alone without going through a full {@link OndeWitnessProof}.
     */
    public static byte[] encodeHeader(int payloadLength, byte[] payloadHash) throws IOException {
        Objects.requireNonNull(payloadHash, "payloadHash");
        if (payloadHash.length != 32) {
            throw new IllegalArgumentException(
                    "payloadHash must be 32 bytes (SHA-256), got " + payloadHash.length);
        }
        if (payloadLength < 0) {
            throw new IllegalArgumentException("payloadLength must be non-negative");
        }

        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        try (CBORGenerator gen = CBOR_FACTORY.createGenerator(sink)) {
            // F-3 / OWP §3.2: emit definite-length CBOR map (canonical form). Jackson's no-arg
            // writeStartObject() defaults to indefinite-length (0xBF prefix); the sized variant
            // emits a definite-length header (0xA<n> for n<24, 0xB8 0x<n> for 24..255). Spec §3.2
            // says producers MUST emit canonical (definite-length); verifiers MUST accept either.
            // Field count is 6 — v, len, alg, h, ct, enc — so the header is 0xA6.
            gen.writeStartObject(/* forValue= */ null, /* size= */ 6);
            gen.writeNumberField("v", HEADER_SCHEMA_VERSION);
            gen.writeNumberField("len", payloadLength);
            gen.writeStringField("alg", HASH_ALGORITHM);
            gen.writeFieldName("h");
            gen.writeBinary(payloadHash);
            gen.writeStringField("ct", CONTENT_TYPE);
            gen.writeStringField("enc", ENCODING_IDENTITY);
            gen.writeEndObject();
            gen.flush();
        }
        return sink.toByteArray();
    }

    /**
     * Helper used by the writer and exposed for tests / future {@code OwpFileReader}. Returns a
     * fresh 32-byte array; never null.
     */
    public static byte[] sha256(byte[] in) {
        Objects.requireNonNull(in, "in");
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return digest.digest(in);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 must be available on every JRE", e);
        }
    }
}
