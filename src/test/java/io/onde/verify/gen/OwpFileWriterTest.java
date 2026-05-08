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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.google.protobuf.ByteString;
import io.onde.verify.spec.OndeWitnessProof;
import io.onde.verify.spec.ProofSubject;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Frame-level round-trip tests for {@link OwpFileWriter}. The tests do not exercise the full
 * proof-generation pipeline (that lives in onde-store/store-server); they verify only that the
 * {@code [OWP1] [cbor header] [protobuf payload]} layout matches OWP_SPECIFICATION §3 byte-for-byte
 * and that the header decodes to the expected key set.
 */
class OwpFileWriterTest {

    @Test
    void encodesMagicHeaderAndPayloadInThatOrder() throws Exception {
        OndeWitnessProof proof = sampleProof();
        byte[] encoded = OwpFileWriter.encode(proof);

        // Magic is the first four bytes.
        assertArrayEquals(OwpFileWriter.MAGIC, Arrays.copyOfRange(encoded, 0, 4));

        // The payload at the tail equals proof.toByteArray() exactly.
        byte[] payload = proof.toByteArray();
        assertArrayEquals(
                payload,
                Arrays.copyOfRange(encoded, encoded.length - payload.length, encoded.length));
    }

    @Test
    void headerCarriesAllRequiredKeys() throws Exception {
        byte[] payload = sampleProof().toByteArray();
        byte[] expectedHash = sha256(payload);
        byte[] header = OwpFileWriter.encodeHeader(payload.length, expectedHash);

        ObjectMapper mapper = new ObjectMapper(new CBORFactory());
        JsonNode parsed = mapper.readTree(header);

        assertEquals(OwpFileWriter.HEADER_SCHEMA_VERSION, parsed.get("v").asInt());
        assertEquals(payload.length, parsed.get("len").asLong());
        assertEquals(OwpFileWriter.HASH_ALGORITHM, parsed.get("alg").asText());
        assertArrayEquals(expectedHash, parsed.get("h").binaryValue());
        assertEquals(OwpFileWriter.CONTENT_TYPE, parsed.get("ct").asText());
        assertEquals(OwpFileWriter.ENCODING_IDENTITY, parsed.get("enc").asText());
    }

    @Test
    void payloadHashInHeaderMatchesActualPayload() throws Exception {
        OndeWitnessProof proof = sampleProof();
        byte[] encoded = OwpFileWriter.encode(proof);
        byte[] payload = proof.toByteArray();

        // Skip magic, decode header, slice tail = payload, recompute SHA-256.
        ObjectMapper mapper = new ObjectMapper(new CBORFactory());
        // Read the CBOR map starting at offset 4 — Jackson stops after the map ends.
        JsonNode header = mapper.readTree(Arrays.copyOfRange(encoded, 4, encoded.length));
        byte[] declaredHash = header.get("h").binaryValue();

        assertArrayEquals(sha256(payload), declaredHash);
    }

    @Test
    void writeAndReadRoundTrip(@TempDir Path tempDir) throws Exception {
        OndeWitnessProof proof = sampleProof();
        Path file = tempDir.resolve("sample.owp");
        OwpFileWriter.write(proof, file);

        assertTrue(Files.exists(file));
        byte[] onDisk = Files.readAllBytes(file);
        assertArrayEquals(OwpFileWriter.encode(proof), onDisk);
    }

    /**
     * F-3: OWP §3.2 mandates producers emit canonical (definite-length) CBOR. Verifiers must
     * accept either form, but encoding must be definite-length. Definite-length CBOR map for
     * {@code n} fields where {@code n < 24} is encoded as the single byte {@code 0xA0 | n}.
     * Indefinite-length is {@code 0xBF} followed by key/value pairs and a {@code 0xFF} break
     * byte. Header has 6 fields (v, len, alg, h, ct, enc), so the canonical first byte is
     * {@code 0xA6}.
     */
    @Test
    void headerIsCanonicalDefiniteLengthCbor() throws Exception {
        byte[] header = OwpFileWriter.encodeHeader(42, sha256("payload".getBytes()));
        assertEquals(
                (byte) 0xA6,
                header[0],
                "OWP §3.2 — CBOR header MUST be a definite-length map; indefinite-length 0xBF"
                        + " is not canonical. First byte must be 0xA6 (definite-length 6-field map).");
        // Also assert NO 0xFF break byte appears at the end (which would indicate indefinite).
        assertTrue(
                header[header.length - 1] != (byte) 0xFF,
                "definite-length encoding has no 0xFF break byte trailer");
    }

    @Test
    void encodeHeaderRejectsBadHashLength() {
        assertThrows(
                IllegalArgumentException.class, () -> OwpFileWriter.encodeHeader(10, new byte[16]));
    }

    @Test
    void encodeHeaderRejectsNegativePayloadLength() {
        assertThrows(
                IllegalArgumentException.class, () -> OwpFileWriter.encodeHeader(-1, new byte[32]));
    }

    @Test
    void sha256Helper() {
        byte[] hash = OwpFileWriter.sha256("hello".getBytes());
        // SHA-256("hello") well-known constant.
        byte[] expected = {
            (byte) 0x2c, (byte) 0xf2, (byte) 0x4d, (byte) 0xba, (byte) 0x5f, (byte) 0xb0,
            (byte) 0xa3, (byte) 0x0e, (byte) 0x26, (byte) 0xe8, (byte) 0x3b, (byte) 0x2a,
            (byte) 0xc5, (byte) 0xb9, (byte) 0xe2, (byte) 0x9e, (byte) 0x1b, (byte) 0x16,
            (byte) 0x1e, (byte) 0x5c, (byte) 0x1f, (byte) 0xa7, (byte) 0x42, (byte) 0x5e,
            (byte) 0x73, (byte) 0x04, (byte) 0x33, (byte) 0x62, (byte) 0x93, (byte) 0x8b,
            (byte) 0x98, (byte) 0x24
        };
        assertArrayEquals(expected, hash);
    }

    private static OndeWitnessProof sampleProof() {
        return OndeWitnessProof.newBuilder()
                .setVersion((1 << 16))
                .setGeneratedAtHlc(1L)
                .setSubject(
                        ProofSubject.newBuilder()
                                .setLog("test")
                                .setProducerId("test/producer")
                                .setEventCount(1)
                                .setFromHash(ByteString.copyFrom(new byte[32]))
                                .setToHash(ByteString.copyFrom(new byte[32]))
                                .setFromHlc(0L)
                                .setToHlc(1L)
                                .build())
                .setProofSignature(ByteString.copyFrom(new byte[] {1, 2, 3, 4}))
                .build();
    }

    private static byte[] sha256(byte[] in) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(in);
    }
}
