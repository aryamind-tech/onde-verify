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

import java.io.IOException;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TSPException;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenGenerator;

/**
 * In-memory RFC 3161 timestamp authority used by the anchor verifier tests. Generates a self-issued
 * RSA signing cert + matching {@link TimeStampTokenGenerator} so tests can produce a valid token
 * for any digest without hitting the network. The recipe mirrors what a real TSA does internally —
 * it's the standard Bouncy Castle RFC 3161 path.
 *
 * <p>Documented as a test helper (not a production utility) because v0.1.0 ships verification only;
 * the Witness/Store anchor scheduler talks to real external TSAs (DigiCert, FreeTSA, ...).
 */
final class TestTsa {

    private final X509Certificate cert;
    private final X509CertificateHolder certHolder;
    private final TimeStampTokenGenerator generator;
    private final Instant fixedGenTime;

    private TestTsa(
            X509Certificate cert,
            X509CertificateHolder certHolder,
            TimeStampTokenGenerator generator,
            Instant fixedGenTime) {
        this.cert = cert;
        this.certHolder = certHolder;
        this.generator = generator;
        this.fixedGenTime = fixedGenTime;
    }

    static TestTsa create() throws Exception {
        return create("CN=Test TSA, O=Onde Test", Instant.parse("2026-05-09T12:00:00Z"));
    }

    static TestTsa createExpired() throws Exception {
        // Cert valid in 2020 only — token genTime in 2026 will be outside notAfter.
        X500Name subject = new X500Name("CN=Expired Test TSA, O=Onde Test");
        Instant notBefore = Instant.parse("2020-01-01T00:00:00Z");
        Instant notAfter = Instant.parse("2020-12-31T23:59:59Z");
        Instant genTime = Instant.parse("2026-05-09T12:00:00Z"); // outside notAfter
        return build(subject, notBefore, notAfter, genTime);
    }

    static TestTsa create(String subjectDn, Instant fixedGenTime) throws Exception {
        X500Name subject = new X500Name(subjectDn);
        Instant notBefore = fixedGenTime.minus(Duration.ofDays(30));
        Instant notAfter = fixedGenTime.plus(Duration.ofDays(365));
        return build(subject, notBefore, notAfter, fixedGenTime);
    }

    private static TestTsa build(
            X500Name subject, Instant notBefore, Instant notAfter, Instant fixedGenTime)
            throws OperatorCreationException, IOException, CertificateException, TSPException {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            KeyPair kp = kpg.generateKeyPair();

            BigInteger serial = BigInteger.valueOf(System.nanoTime());
            X509v3CertificateBuilder certBuilder =
                    new JcaX509v3CertificateBuilder(
                            subject,
                            serial,
                            Date.from(notBefore),
                            Date.from(notAfter),
                            subject,
                            kp.getPublic());
            JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();
            certBuilder.addExtension(
                    Extension.subjectKeyIdentifier,
                    false,
                    extUtils.createSubjectKeyIdentifier(kp.getPublic()));
            // ExtendedKeyUsage = id-kp-timeStamping (required by Bouncy Castle's TSP API).
            certBuilder.addExtension(
                    Extension.extendedKeyUsage,
                    true,
                    new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
            ContentSigner signer =
                    new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate());
            X509CertificateHolder holder = certBuilder.build(signer);
            X509Certificate cert = new JcaX509CertificateConverter().getCertificate(holder);

            DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().build();
            TimeStampTokenGenerator gen =
                    new TimeStampTokenGenerator(
                            new JcaSignerInfoGeneratorBuilder(digCalcProv).build(signer, holder),
                            digCalcProv.get(
                                    new org.bouncycastle.asn1.x509.AlgorithmIdentifier(
                                            TSPAlgorithms.SHA256)),
                            new ASN1ObjectIdentifier("1.2.3.4.5"));
            // Embed our cert in the token so the verifier locates it without trust store lookup
            // also being required.
            gen.addCertificates(
                    new org.bouncycastle.util.CollectionStore<>(java.util.List.of(holder)));
            return new TestTsa(cert, holder, gen, fixedGenTime);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("RSA / SHA-256 unavailable", e);
        }
    }

    X509Certificate cert() {
        return cert;
    }

    /** Produce a DER-encoded RFC 3161 TimeStampToken over the supplied SHA-256 digest. */
    byte[] tokenFor(byte[] sha256Digest) throws Exception {
        TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
        reqGen.setCertReq(true);
        TimeStampRequest req =
                reqGen.generate(TSPAlgorithms.SHA256, sha256Digest, BigInteger.valueOf(1234L));

        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().build();
        TimeStampResponseGenerator respGen =
                new TimeStampResponseGenerator(generator, TSPAlgorithms.ALLOWED);
        TimeStampResponse resp =
                respGen.generate(req, BigInteger.valueOf(5678L), Date.from(fixedGenTime));
        TimeStampToken token = resp.getTimeStampToken();
        return token.getEncoded();
    }

    /** Convenience: SHA-256 of the supplied bytes. */
    static byte[] sha256(byte[] in) throws java.security.NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return md.digest(in);
    }

    Instant genTime() {
        return fixedGenTime;
    }
}
