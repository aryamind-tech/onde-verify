/*
 * Copyright (c) 2026 The Onde Authors.
 * Licensed under the Apache License, Version 2.0.
 */

/**
 * Content resolution and full-content verification for by-reference Onde events (PM.01, spec v2.4).
 *
 * <p>This package provides:
 *
 * <ul>
 *   <li>{@link io.onde.verify.content.ContentResolver} — pluggable SPI keyed by URI scheme.
 *   <li>{@link io.onde.verify.content.FileContentResolver} and {@link
 *       io.onde.verify.content.HttpContentResolver} — bundled JDK-only implementations.
 *   <li>{@link io.onde.verify.content.ContentResolverRegistry} — ServiceLoader-driven lookup.
 *   <li>{@link io.onde.verify.content.ContentVerifier} — fetches, hashes, compares.
 * </ul>
 *
 * <p>An {@code s3://} resolver lives in a separate optional module {@code onde-verify-aws} (D32) to
 * keep this artifact dependency-minimal and WASM-compilable.
 *
 * <p>Operators use this from the verify CLI's {@code verify content} subcommand, or
 * programmatically via {@link io.onde.verify.content.ContentVerifier#discover()}.
 */
package io.onde.verify.content;
