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
package io.onde.verify;

import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORParser;
import com.google.protobuf.InvalidProtocolBufferException;
import io.onde.verify.spec.OndeWitnessProof;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Objects;

/**
 * Parses the on-disk {@code .owp} layout defined in OWP_SPECIFICATION §3: {@code [magic 4 B "OWP1"]
 * [cbor header] [protobuf payload]}.
 *
 * <p>This reader implements steps 1–6 of the verification algorithm in OWP_SPECIFICATION §7 (magic,
 * CBOR decode, header validation, file-length check, payload SHA-256 check, payload Protobuf
 * decode). The cryptographic verification of fields 1–8 lives in {@link OwpVerifier}; keeping the
 * two stages separate lets callers diagnose framing failures (which surface as {@link
 * OwpParseException}) distinctly from cryptographic failures (which surface as verification-report
 * fields).
 */
public final class OwpFileReader {

    /** Magic prefix per OWP_SPECIFICATION §3.1. */
    public static final byte[] MAGIC = {0x4F, 0x57, 0x50, 0x31};

    /** Required {@code header.alg} value in v1. */
    public static final String EXPECTED_ALGORITHM = "SHA256";

    /** Required {@code header.ct} value in v1. */
    public static final String EXPECTED_CONTENT_TYPE = "application/onde.witness.v1";

    /** Default value for {@code header.enc} when the key is absent. */
    public static final String DEFAULT_ENCODING = "identity";

    /** Required {@code header.v} value in v1. */
    public static final int SUPPORTED_HEADER_VERSION = 1;

    private static final CBORFactory CBOR_FACTORY = new CBORFactory();
    private static final ObjectMapper CBOR_MAPPER = new ObjectMapper(CBOR_FACTORY);

    private OwpFileReader() {}

    /** Read the file at {@code path} and parse it. Convenience over {@link #parse(byte[])}. */
    public static OwpFile read(Path path) throws IOException, OwpParseException {
        Objects.requireNonNull(path, "path");
        return parse(Files.readAllBytes(path));
    }

    /**
     * Parse the on-disk byte sequence into a structured {@link OwpFile}. Performs the
     * non-cryptographic validation steps from OWP_SPECIFICATION §7 (1–6); cryptographic checks
     * happen in {@link OwpVerifier}.
     *
     * @throws OwpParseException for any framing-level failure with a descriptive attribution.
     */
    public static OwpFile parse(byte[] bytes) throws OwpParseException {
        Objects.requireNonNull(bytes, "bytes");
        if (bytes.length < MAGIC.length) {
            throw new OwpParseException("file shorter than 4-byte magic prefix", "file");
        }
        if (!Arrays.equals(MAGIC, Arrays.copyOfRange(bytes, 0, MAGIC.length))) {
            throw new OwpParseException("bad magic — not an .owp file", "file");
        }

        // Find where the CBOR header ends by parsing exactly one CBOR data item starting at
        // offset MAGIC.length. CBORParser.getCurrentLocation() reports the byte offset of the
        // last token consumed; reading START_OBJECT through its matching END_OBJECT and then
        // asking for the offset gives us the boundary between header and payload.
        JsonNode header;
        int cborEnd;
        try (CBORParser parser =
                CBOR_FACTORY.createParser(bytes, MAGIC.length, bytes.length - MAGIC.length)) {
            JsonToken first = parser.nextToken();
            if (first != JsonToken.START_OBJECT) {
                throw new OwpParseException("CBOR header is not a map", "header");
            }
            header = CBOR_MAPPER.readTree(parser);
            // After readTree consumes through END_OBJECT, the parser's input offset points just
            // past the last header byte. Cast through long to keep within int range — files larger
            // than 2 GiB would already have been rejected by the protobuf payload limits upstream.
            cborEnd = (int) parser.getCurrentLocation().getByteOffset();
        } catch (IOException e) {
            throw new OwpParseException(
                    "malformed CBOR header — bundle structure does not match .owp v1 framing",
                    "header",
                    e);
        }
        if (header == null || !header.isObject()) {
            throw new OwpParseException("CBOR header is not a map", "header");
        }

        int v = requireUnsignedInt(header, "v");
        long len = requireUnsignedLong(header, "len");
        String alg = requireString(header, "alg");
        byte[] declaredHash = requireBinary(header, "h");
        String ct = requireString(header, "ct");
        String enc = header.has("enc") ? requireString(header, "enc") : DEFAULT_ENCODING;

        if (v != SUPPORTED_HEADER_VERSION) {
            throw new OwpParseException(
                    "unsupported header.v: "
                            + v
                            + " (this verifier supports "
                            + SUPPORTED_HEADER_VERSION
                            + ")",
                    "v");
        }
        if (!EXPECTED_ALGORITHM.equals(alg)) {
            throw new OwpParseException(
                    "unsupported header.alg: '"
                            + alg
                            + "' (this verifier supports '"
                            + EXPECTED_ALGORITHM
                            + "')",
                    "alg");
        }
        if (!EXPECTED_CONTENT_TYPE.equals(ct)) {
            throw new OwpParseException(
                    "unsupported header.ct: '"
                            + ct
                            + "' (this verifier supports '"
                            + EXPECTED_CONTENT_TYPE
                            + "')",
                    "ct");
        }
        if (!DEFAULT_ENCODING.equals(enc)) {
            // v1 verifier supports identity encoding only. zstd is permitted by the spec
            // but unimplemented here — surface the limitation rather than silently failing.
            throw new OwpParseException(
                    "unsupported header.enc: '"
                            + enc
                            + "' (v1 verifier supports '"
                            + DEFAULT_ENCODING
                            + "' only)",
                    "enc");
        }
        if (declaredHash.length != 32) {
            throw new OwpParseException(
                    "header.h must be 32 bytes for SHA256, got " + declaredHash.length, "h");
        }
        if (len < 0) {
            throw new OwpParseException("header.len must be non-negative, got " + len, "len");
        }
        if (cborEnd + len != bytes.length) {
            throw new OwpParseException(
                    "payload length mismatch: header.len="
                            + len
                            + " but file has "
                            + (bytes.length - cborEnd)
                            + " trailing bytes",
                    "file");
        }

        byte[] payload = Arrays.copyOfRange(bytes, cborEnd, cborEnd + (int) len);
        byte[] computedHash = sha256(payload);
        if (!Arrays.equals(computedHash, declaredHash)) {
            throw new OwpParseException(
                    "header.h does not match SHA-256 over payload bytes", "header.h");
        }

        OndeWitnessProof proof;
        try {
            proof = OndeWitnessProof.parseFrom(payload);
        } catch (InvalidProtocolBufferException e) {
            throw new OwpParseException(
                    "malformed protobuf payload — proof bytes are not a valid OndeWitnessProof message",
                    "protobuf",
                    e);
        }

        return new OwpFile(v, len, alg, declaredHash, ct, enc, payload, proof);
    }

    private static int requireUnsignedInt(JsonNode header, String key) throws OwpParseException {
        if (!header.has(key)) {
            throw new OwpParseException("CBOR header missing required key '" + key + "'", key);
        }
        JsonNode node = header.get(key);
        if (!node.canConvertToInt() || node.asInt() < 0) {
            throw new OwpParseException("CBOR header '" + key + "' is not an unsigned int", key);
        }
        return node.asInt();
    }

    private static long requireUnsignedLong(JsonNode header, String key) throws OwpParseException {
        if (!header.has(key)) {
            throw new OwpParseException("CBOR header missing required key '" + key + "'", key);
        }
        JsonNode node = header.get(key);
        if (!node.canConvertToLong() || node.asLong() < 0) {
            throw new OwpParseException("CBOR header '" + key + "' is not an unsigned int64", key);
        }
        return node.asLong();
    }

    private static String requireString(JsonNode header, String key) throws OwpParseException {
        if (!header.has(key) || !header.get(key).isTextual()) {
            throw new OwpParseException("CBOR header '" + key + "' is not a text string", key);
        }
        return header.get(key).asText();
    }

    private static byte[] requireBinary(JsonNode header, String key) throws OwpParseException {
        if (!header.has(key)) {
            throw new OwpParseException("CBOR header missing required key '" + key + "'", key);
        }
        try {
            byte[] out = header.get(key).binaryValue();
            if (out == null) {
                throw new OwpParseException("CBOR header '" + key + "' is not a byte string", key);
            }
            return out;
        } catch (IOException e) {
            throw new OwpParseException(
                    "CBOR header '" + key + "' could not be decoded as bytes: " + e.getMessage(),
                    key,
                    e);
        }
    }

    private static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 must be available on every JRE", e);
        }
    }
}
