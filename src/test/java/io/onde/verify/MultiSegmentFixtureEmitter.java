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
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

/**
 * One-shot D43.8 multi-segment fixture generator. Disabled by default; run with {@code
 * GENERATE_MULTI_SEG_FIXTURES=1} to (re)emit fixtures into a target directory specified by the
 * {@code MULTI_SEG_FIXTURE_DIR} system property.
 *
 * <p>Used to populate the Python cross-impl corpus ({@code onde-verify-python/tests/corpus/valid/})
 * with 2-, 3-, and 5-segment valid fixtures so the harness can verify both verifiers agree on
 * multi-segment proofs. The fixtures are committed to git after generation; this class is the
 * source of truth for how they were produced.
 *
 * <p>Run with:
 *
 * <pre>{@code
 * GENERATE_MULTI_SEG_FIXTURES=1 \
 *   mvn -pl onde-verify -Dtest=MultiSegmentFixtureEmitter \
 *       -DMULTI_SEG_FIXTURE_DIR=/path/to/onde-verify-python/tests/corpus/valid test
 * }</pre>
 */
@EnabledIfEnvironmentVariable(named = "GENERATE_MULTI_SEG_FIXTURES", matches = "1")
class MultiSegmentFixtureEmitter {

    @Test
    void emitMultiSegmentFixtures() throws Exception {
        String dir = System.getProperty("MULTI_SEG_FIXTURE_DIR");
        if (dir == null || dir.isBlank()) {
            throw new IllegalStateException(
                    "set MULTI_SEG_FIXTURE_DIR system property to the target directory");
        }
        Path outDir = Path.of(dir);
        Files.createDirectories(outDir);

        KeyPair kp = OwpFixture.newKeyPair();
        emit(kp, 2, 5, "multi-seg-2", "ms/p", 2L, outDir.resolve("V07-multi-segment-2.owp"));
        emit(kp, 3, 7, "multi-seg-3", "ms/p", 3L, outDir.resolve("V08-multi-segment-3.owp"));
        emit(kp, 5, 4, "multi-seg-5", "ms/p", 5L, outDir.resolve("V09-multi-segment-5.owp"));
    }

    private static void emit(
            KeyPair kp, int segCount, int leavesPerSeg, String log, String pid, long hlc, Path out)
            throws Exception {
        OndeWitnessProof proof =
                OwpFixture.buildMultiSegmentSignedProof(kp, segCount, leavesPerSeg, log, pid, hlc);
        byte[] framed = OwpFixture.frame(proof);
        Files.write(out, framed);

        // Verify before writing — guard against accidentally committing a broken fixture.
        OwpFile parsed = OwpFileReader.parse(framed);
        VerificationReport report = OwpVerifier.verify(parsed);
        if (report.result() != VerificationReport.Result.VERIFIED) {
            throw new AssertionError(
                    "fixture "
                            + out
                            + " did not verify: "
                            + (report.failure() == null ? "?" : report.failure().reason()));
        }
        System.out.println(
                "wrote "
                        + out
                        + " ("
                        + framed.length
                        + " bytes; "
                        + segCount
                        + " segments × "
                        + leavesPerSeg
                        + " leaves)");
    }
}
