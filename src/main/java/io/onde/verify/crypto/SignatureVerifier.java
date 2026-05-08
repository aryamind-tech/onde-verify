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
package io.onde.verify.crypto;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.util.Objects;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Verifies an ECDSA P-256 signature produced by an Onde producer. Returns {@code false} for any
 * failure — wrong key, modified preimage, malformed DER — without exposing internal exception text.
 * This is the intentional contract of {@link Signature#verify}: callers should use the boolean for
 * branching, not parse exception strings.
 *
 * <p>Stateless and thread-safe at construction. Self-registers BouncyCastle on classload so a
 * standalone verifier (e.g. embedded in an audit tool that has no other Onde module on the
 * classpath) gets a working ECDSA implementation.
 */
public final class SignatureVerifier {

    private static final String SIG_ALGORITHM = "SHA256withECDSA";
    private static final String BC_PROVIDER = BouncyCastleProvider.PROVIDER_NAME;

    static {
        if (Security.getProvider(BC_PROVIDER) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private final PublicKey publicKey;

    public SignatureVerifier(PublicKey publicKey) {
        this.publicKey = Objects.requireNonNull(publicKey, "publicKey");
    }

    /**
     * @return {@code true} iff {@code signature} is a valid ECDSA P-256 signature over {@code
     *     SHA-256(hashPreimage)} under the public key supplied at construction
     */
    public boolean verify(byte[] hashPreimage, byte[] signature) {
        Objects.requireNonNull(hashPreimage, "hashPreimage");
        Objects.requireNonNull(signature, "signature");
        try {
            Signature verifier = Signature.getInstance(SIG_ALGORITHM, BC_PROVIDER);
            verifier.initVerify(publicKey);
            verifier.update(hashPreimage);
            return verifier.verify(signature);
        } catch (SignatureException e) {
            // Malformed DER, wrong curve, etc. Per JCA convention this
            // counts as a verification failure rather than a hard error.
            return false;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("ECDSA verify failed", e);
        }
    }
}
