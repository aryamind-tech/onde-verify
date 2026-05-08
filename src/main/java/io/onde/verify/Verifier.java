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

/**
 * Placeholder entry point for the standalone .owp verifier.
 *
 * <p>Scope contract: this class — and this module — must never depend on server-side libraries
 * (RocksDB, gRPC, etcd, Spring, etc). The verifier is the lowest layer of trust in Onde and is
 * intended to be compiled to native and WASM, which only succeeds if its dependency tree stays
 * minimal.
 */
public final class Verifier {
    private Verifier() {}
}
