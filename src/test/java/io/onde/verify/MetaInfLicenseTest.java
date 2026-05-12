/*
 * Copyright 2026 Aryamind SARL
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 */
package io.onde.verify;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

/**
 * LAUNCH.07 meta-audit Gap 13.1: Apache 2.0 §4 redistribution requires bundling LICENSE + NOTICE
 * inside the jar. Asserts that the build's resources block (pom.xml) is wiring them into META-INF/.
 * Failure here means the produced artifact will be rejected by Maven Central / Sonatype validations
 * or flagged by enterprise open-source-license scanners.
 *
 * <p>onde-verify ships its top-level file as {@code LICENSE} (no extension); the pom.xml resources
 * include both {@code LICENSE} and {@code LICENSE.txt} so siblings can use either filename
 * convention.
 */
final class MetaInfLicenseTest {

    @Test
    void metaInfLicenseIsBundled() throws Exception {
        URL url = MetaInfLicenseTest.class.getClassLoader().getResource("META-INF/LICENSE");
        assertNotNull(url, "META-INF/LICENSE must be present in the jar");
        try (InputStream in = url.openStream()) {
            String content = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            assertTrue(
                    content.contains("Apache License"),
                    "META-INF/LICENSE must contain 'Apache License'");
        }
    }

    @Test
    void metaInfNoticeIsBundled() throws Exception {
        URL url = MetaInfLicenseTest.class.getClassLoader().getResource("META-INF/NOTICE");
        assertNotNull(url, "META-INF/NOTICE must be present in the jar");
        try (InputStream in = url.openStream()) {
            String content = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            assertTrue(!content.isBlank(), "META-INF/NOTICE must be non-blank");
        }
    }
}
