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

import io.onde.verify.spec.OndeWitnessProof;
import java.util.Objects;

/**
 * Parsed view of an {@code .owp} file: the CBOR header values, the decoded {@link
 * OndeWitnessProof}, and the original payload byte slice. The payload bytes are retained because
 * OWP_SPECIFICATION §5.3 RECOMMENDS verifying the ECDSA signature against the original on-disk byte
 * slice covering fields 1–8 — re-serialising the parsed message risks losing unknown fields a
 * forward-compatible verifier should preserve.
 *
 * @param headerVersion CBOR header field {@code v}
 * @param payloadLength CBOR header field {@code len}
 * @param hashAlgorithm CBOR header field {@code alg}
 * @param payloadHash CBOR header field {@code h} (32 bytes for SHA256)
 * @param contentType CBOR header field {@code ct}
 * @param encoding CBOR header field {@code enc} ("identity" if absent)
 * @param payloadBytes the raw protobuf payload as it appears on disk (post-decompression if {@code
 *     encoding == "zstd"}; v1 files always carry {@code encoding == "identity"})
 * @param proof the parsed {@link OndeWitnessProof} from {@code payloadBytes}
 */
public record OwpFile(
        int headerVersion,
        long payloadLength,
        String hashAlgorithm,
        byte[] payloadHash,
        String contentType,
        String encoding,
        byte[] payloadBytes,
        OndeWitnessProof proof) {

    public OwpFile {
        Objects.requireNonNull(hashAlgorithm, "hashAlgorithm");
        Objects.requireNonNull(payloadHash, "payloadHash");
        Objects.requireNonNull(contentType, "contentType");
        Objects.requireNonNull(encoding, "encoding");
        Objects.requireNonNull(payloadBytes, "payloadBytes");
        Objects.requireNonNull(proof, "proof");
    }
}
