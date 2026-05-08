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

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * Pure Merkle-tree primitives used by the {@code .owp} verifier.
 *
 * <p>This class is the canonical Java implementation of the construction defined in {@code
 * OWP_SPECIFICATION.md} §5.2. It contains only mathematics — no I/O, no segment access, no RocksDB
 * dependency. The producer-side wrapper that reads event hashes from a closed segment and persists
 * intermediate nodes lives in {@code io.onde.store.merkle.SegmentMerkleTree} (Onde Store, BUSL).
 * The split is deliberate: verification must work without any server, so the math lives here in the
 * Apache-2.0 verification library.
 *
 * <h2>Algorithm summary (OWP_SPECIFICATION §5.2)</h2>
 *
 * <ul>
 *   <li>Leaves are 32-byte SHA-256 event hashes, in event order.
 *   <li>Each internal node at level {@code k+1} is {@code SHA-256(left || right)} of its two
 *       children at level {@code k}.
 *   <li>If a level has an odd number of nodes, the LAST node is duplicated (paired with itself)
 *       before hashing. Padding with a fixed sentinel is forbidden — the duplicate-last rule is
 *       what {@link #verifyInclusion} relies on for the edge case.
 *   <li>The tree is built bottom-up until a single root remains. A single-leaf tree's root is the
 *       leaf itself.
 * </ul>
 *
 * <p>{@link #verifyInclusion} expects sibling-only paths and derives the LEFT/RIGHT side of each
 * sibling from {@code leafIndex} parity. The {@code .owp} on-disk wire format carries explicit
 * position bytes per OWP_SPECIFICATION §5.2 — the wire-format parser reduces a wire path to the
 * shape this primitive consumes before invoking it.
 */
public final class MerkleTree {

    /** Length of a SHA-256 digest in bytes. */
    public static final int HASH_LENGTH = 32;

    private MerkleTree() {}

    /**
     * Compute the Merkle root over {@code leafHashes} per OWP_SPECIFICATION §5.2.
     *
     * <p>The input list must be non-empty; every entry must be exactly {@link #HASH_LENGTH} bytes.
     * A single-leaf input returns a copy of that leaf — by spec, the root of a one-node tree is the
     * node itself.
     *
     * @return a fresh 32-byte array; never null.
     * @throws IllegalArgumentException if the list is empty or any leaf is not 32 bytes.
     */
    public static byte[] computeRoot(List<byte[]> leafHashes) {
        Objects.requireNonNull(leafHashes, "leafHashes");
        if (leafHashes.isEmpty()) {
            throw new IllegalArgumentException("leafHashes must not be empty");
        }
        List<byte[]> level = new ArrayList<>(leafHashes.size());
        for (int i = 0; i < leafHashes.size(); i++) {
            byte[] leaf = leafHashes.get(i);
            requireHash(leaf, "leafHashes[" + i + "]");
            level.add(leaf.clone());
        }

        MessageDigest digest = sha256();
        while (level.size() > 1) {
            List<byte[]> next = new ArrayList<>((level.size() + 1) / 2);
            for (int i = 0; i < level.size(); i += 2) {
                byte[] left = level.get(i);
                byte[] right = (i + 1 < level.size()) ? level.get(i + 1) : level.get(i);
                next.add(hashPair(digest, left, right));
            }
            level = next;
        }
        return level.get(0);
    }

    /**
     * Verify that {@code leafHash} at position {@code leafIndex} of a tree whose root is {@code
     * expectedRoot} is included, given the sibling-only proof {@code path}.
     *
     * <p>Each entry of {@code path} is a 32-byte sibling hash. Side (LEFT vs RIGHT) is derived from
     * the parity of the running index at each level: an even index pairs with a sibling on its
     * RIGHT, an odd index with a sibling on its LEFT. After hashing, the index is halved before the
     * next step.
     *
     * <p>For the OWP duplicate-last edge case, the producer simply emits the current node as its
     * own sibling at the level where the imbalance occurs; the verifier's parity rule is unchanged
     * and naturally accepts that case.
     *
     * <p>An empty {@code path} verifies a single-leaf tree: {@code leafHash == expectedRoot}.
     *
     * @return {@code true} iff the reconstructed root equals {@code expectedRoot}.
     * @throws IllegalArgumentException if any input has the wrong length or {@code leafIndex} is
     *     negative.
     */
    public static boolean verifyInclusion(
            byte[] leafHash, int leafIndex, List<byte[]> path, byte[] expectedRoot) {
        requireHash(leafHash, "leafHash");
        requireHash(expectedRoot, "expectedRoot");
        Objects.requireNonNull(path, "path");
        if (leafIndex < 0) {
            throw new IllegalArgumentException("leafIndex must be non-negative, got " + leafIndex);
        }

        MessageDigest digest = sha256();
        byte[] current = leafHash.clone();
        int idx = leafIndex;
        for (int i = 0; i < path.size(); i++) {
            byte[] sibling = path.get(i);
            requireHash(sibling, "path[" + i + "]");
            if ((idx & 1) == 0) {
                current = hashPair(digest, current, sibling);
            } else {
                current = hashPair(digest, sibling, current);
            }
            idx >>>= 1;
        }
        return Arrays.equals(current, expectedRoot);
    }

    private static byte[] hashPair(MessageDigest digest, byte[] left, byte[] right) {
        digest.reset();
        digest.update(left);
        digest.update(right);
        return digest.digest();
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 must be available on every JRE", e);
        }
    }

    private static void requireHash(byte[] h, String name) {
        Objects.requireNonNull(h, name);
        if (h.length != HASH_LENGTH) {
            throw new IllegalArgumentException(
                    name + " must be " + HASH_LENGTH + " bytes, got " + h.length);
        }
    }
}
