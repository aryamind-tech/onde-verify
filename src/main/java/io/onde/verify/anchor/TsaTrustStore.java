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
package io.onde.verify.anchor;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Trust store for RFC 3161 trusted-timestamp authority signing certificates (D50.5, prompt 09.14).
 *
 * <p>The verifier consults a {@code TsaTrustStore} when validating an {@code ExternalTimeAnchor}
 * event's TSA signature. Certificates can be sourced from:
 *
 * <ul>
 *   <li>Bundled well-known TSA roots in {@code io/onde/verify/anchor/} resources (DigiCert,
 *       Sectigo, GlobalSign, FreeTSA — current as of v0.1.0). See {@link #defaultBundledRoots()}.
 *   <li>Operator-supplied PEM/DER files via {@link #addPem(InputStream)} or {@link
 *       #addCertificate(X509Certificate)} — required for customer-provided TSAs.
 *   <li>JVM/system certificate store fallback — caller composes that path explicitly via {@link
 *       #addAll(Collection)} after extracting from {@code java.security.KeyStore.getDefaultType()}
 *       if desired; the trust store does not hard-wire JVM trust to keep the verifier portable.
 * </ul>
 *
 * <p>The store is a flat collection of {@code X509Certificate}s. Verification uses the cert's
 * subject + public key match against the token's {@code signerInfo} — no chain building, no
 * intermediate cert support in v0.1.0 (TSA tokens typically embed their full chain inside the
 * token's CMS structure; the trust store only needs the leaf signing cert or its issuer to
 * authenticate the token).
 *
 * <p>Out of scope for v0.1.0: CRL/OCSP revocation checking. Verifiers MUST validate the cert's
 * notBefore/notAfter against the token's genTime, but live revocation is deferred to v0.2.0.
 */
public final class TsaTrustStore {

    private final List<X509Certificate> certs = new ArrayList<>();

    private TsaTrustStore() {}

    /** Empty trust store. Caller adds certs explicitly. */
    public static TsaTrustStore empty() {
        return new TsaTrustStore();
    }

    /**
     * Default trust store containing the bundled well-known TSA roots shipped in the {@code
     * onde-verify} resources directory. v0.1.0 ships placeholder bundle entries — operators with
     * production deployments should call {@link #addPem(InputStream)} with the actual TSA roots
     * they trust. The bundle ships as a manifest of file names so a future release can add
     * additional roots without an API change.
     */
    public static TsaTrustStore defaultBundledRoots() {
        TsaTrustStore store = new TsaTrustStore();
        // Well-known TSA root bundle ships under src/main/resources/io/onde/verify/anchor/.
        // Each line in tsa-roots.txt names one PEM file in that directory.
        InputStream manifest =
                TsaTrustStore.class.getResourceAsStream("/io/onde/verify/anchor/tsa-roots.txt");
        if (manifest == null) return store;
        try (java.io.BufferedReader reader =
                new java.io.BufferedReader(
                        new java.io.InputStreamReader(
                                manifest, java.nio.charset.StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
                try (InputStream pem =
                        TsaTrustStore.class.getResourceAsStream(
                                "/io/onde/verify/anchor/" + trimmed)) {
                    if (pem != null) {
                        store.addPem(pem);
                    }
                }
            }
        } catch (IOException | CertificateException e) {
            // Bundle is best-effort; caller can still add custom certs.
        }
        return store;
    }

    /**
     * Add one or more certs from a PEM-encoded stream. Multiple {@code -----BEGIN CERTIFICATE-----}
     * blocks in the same stream are all loaded.
     */
    public TsaTrustStore addPem(InputStream pemStream) throws CertificateException {
        Objects.requireNonNull(pemStream, "pemStream");
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        Collection<? extends java.security.cert.Certificate> loaded =
                cf.generateCertificates(pemStream);
        for (java.security.cert.Certificate c : loaded) {
            if (c instanceof X509Certificate x) {
                certs.add(x);
            }
        }
        return this;
    }

    /** Add one cert from raw DER bytes. */
    public TsaTrustStore addDer(byte[] der) throws CertificateException {
        Objects.requireNonNull(der, "der");
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        java.security.cert.Certificate c = cf.generateCertificate(new ByteArrayInputStream(der));
        if (c instanceof X509Certificate x) {
            certs.add(x);
        }
        return this;
    }

    /** Add a single pre-parsed cert. */
    public TsaTrustStore addCertificate(X509Certificate cert) {
        Objects.requireNonNull(cert, "cert");
        certs.add(cert);
        return this;
    }

    /** Add a collection of pre-parsed certs. */
    public TsaTrustStore addAll(Collection<X509Certificate> moreCerts) {
        Objects.requireNonNull(moreCerts, "moreCerts");
        for (X509Certificate c : moreCerts) {
            if (c != null) certs.add(c);
        }
        return this;
    }

    /** Read-only view of the trusted certs. */
    public List<X509Certificate> certificates() {
        return Collections.unmodifiableList(certs);
    }

    /** True if no certs are configured. */
    public boolean isEmpty() {
        return certs.isEmpty();
    }
}
