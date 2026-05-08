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
package io.onde.verify.content;

import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.ServiceLoader;

/**
 * ServiceLoader-driven registry of {@link ContentResolver}s (PM.01, spec v2.4). The first resolver
 * whose {@link ContentResolver#canResolve} returns {@code true} for a given URI wins.
 *
 * <p>Bundled resolvers ({@link FileContentResolver}, {@link HttpContentResolver}) are pre-pended
 * even if no service files are present, so the verifier works out-of-the-box. Customers who add
 * their own resolvers (via {@code META-INF/services/io.onde.verify.content.ContentResolver}) get
 * those loaded ahead of the bundled set on the next discovery pass — last-registered wins for
 * customer URIs.
 */
public final class ContentResolverRegistry {

    private final List<ContentResolver> resolvers;

    private ContentResolverRegistry(List<ContentResolver> resolvers) {
        this.resolvers = Collections.unmodifiableList(resolvers);
    }

    /** Discover resolvers via {@link ServiceLoader} and return a registry. */
    public static ContentResolverRegistry discover() {
        return discover(Thread.currentThread().getContextClassLoader());
    }

    /** Variant that uses a specific classloader — useful in container/plugin contexts. */
    public static ContentResolverRegistry discover(ClassLoader loader) {
        List<ContentResolver> all = new ArrayList<>();
        // Service-loaded resolvers come first so customer overrides win.
        for (ContentResolver r : ServiceLoader.load(ContentResolver.class, loader)) {
            all.add(r);
        }
        // Append the bundled defaults if they weren't already provided via service files.
        if (none(all, FileContentResolver.class)) {
            all.add(new FileContentResolver());
        }
        if (none(all, HttpContentResolver.class)) {
            all.add(new HttpContentResolver());
        }
        return new ContentResolverRegistry(all);
    }

    /** Construct a registry from an explicit, ordered list of resolvers (test/dev convenience). */
    public static ContentResolverRegistry of(List<ContentResolver> resolvers) {
        Objects.requireNonNull(resolvers, "resolvers");
        return new ContentResolverRegistry(new ArrayList<>(resolvers));
    }

    /** Resolver list in priority order. Read-only. */
    public List<ContentResolver> resolvers() {
        return resolvers;
    }

    /**
     * First resolver whose {@code canResolve} returns {@code true} for {@code uri}, or {@code null}
     * if none match.
     */
    public ContentResolver resolverFor(URI uri) {
        Objects.requireNonNull(uri, "uri");
        for (ContentResolver r : resolvers) {
            if (r.canResolve(uri)) {
                return r;
            }
        }
        return null;
    }

    private static boolean none(List<ContentResolver> list, Class<? extends ContentResolver> type) {
        for (ContentResolver r : list) {
            if (type.isInstance(r)) {
                return false;
            }
        }
        return true;
    }
}
