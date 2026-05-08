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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;

class MerkleTreeTest {

    private static final HexFormat HEX = HexFormat.of();

    @Test
    void singleLeafRootEqualsLeaf() {
        byte[] leaf = leaf(0x01);
        byte[] root = MerkleTree.computeRoot(List.of(leaf));
        assertArrayEquals(leaf, root);
    }

    @Test
    void twoLeavesRootIsHashOfConcatenation() {
        byte[] l0 = leaf(0x01);
        byte[] l1 = leaf(0x02);
        byte[] expected = sha256(concat(l0, l1));
        byte[] actual = MerkleTree.computeRoot(List.of(l0, l1));
        assertArrayEquals(expected, actual);
    }

    @Test
    void threeLeavesDuplicatesLast() {
        // Level 0: [L0, L1, L2] — odd → duplicate L2.
        // Level 1: [SHA(L0||L1), SHA(L2||L2)].
        // Root: SHA(P0||P1).
        byte[] l0 = leaf(0x01);
        byte[] l1 = leaf(0x02);
        byte[] l2 = leaf(0x03);
        byte[] p0 = sha256(concat(l0, l1));
        byte[] p1 = sha256(concat(l2, l2));
        byte[] expected = sha256(concat(p0, p1));
        byte[] actual = MerkleTree.computeRoot(List.of(l0, l1, l2));
        assertArrayEquals(expected, actual);
    }

    @Test
    void fourLeavesProducesBalancedTree() {
        byte[] l0 = leaf(0x01);
        byte[] l1 = leaf(0x02);
        byte[] l2 = leaf(0x03);
        byte[] l3 = leaf(0x04);
        byte[] p0 = sha256(concat(l0, l1));
        byte[] p1 = sha256(concat(l2, l3));
        byte[] expected = sha256(concat(p0, p1));
        byte[] actual = MerkleTree.computeRoot(List.of(l0, l1, l2, l3));
        assertArrayEquals(expected, actual);
    }

    @Test
    void fiveLeavesDuplicatesLastAtTwoLevels() {
        // Level 0: [L0..L4] — odd, duplicate L4.
        // Level 1: [SHA(L0||L1), SHA(L2||L3), SHA(L4||L4)] — odd again, duplicate last.
        // Level 2: [SHA(P0||P1), SHA(P2||P2)].
        // Root: SHA(R0||R1).
        byte[] l0 = leaf(0x01);
        byte[] l1 = leaf(0x02);
        byte[] l2 = leaf(0x03);
        byte[] l3 = leaf(0x04);
        byte[] l4 = leaf(0x05);
        byte[] p0 = sha256(concat(l0, l1));
        byte[] p1 = sha256(concat(l2, l3));
        byte[] p2 = sha256(concat(l4, l4));
        byte[] r0 = sha256(concat(p0, p1));
        byte[] r1 = sha256(concat(p2, p2));
        byte[] expected = sha256(concat(r0, r1));
        byte[] actual = MerkleTree.computeRoot(List.of(l0, l1, l2, l3, l4));
        assertArrayEquals(expected, actual);
    }

    @Test
    void inclusionProofVerifiesAtEveryIndexInBalancedTree() {
        List<byte[]> leaves = leaves(8);
        byte[] root = MerkleTree.computeRoot(leaves);
        for (int i = 0; i < leaves.size(); i++) {
            List<byte[]> path = inclusionPath(leaves, i);
            assertTrue(
                    MerkleTree.verifyInclusion(leaves.get(i), i, path, root),
                    "inclusion should verify at index " + i);
        }
    }

    @Test
    void inclusionProofVerifiesAtEveryIndexInOddTree() {
        // 7 leaves stresses last-node duplication at level 0 AND level 1.
        List<byte[]> leaves = leaves(7);
        byte[] root = MerkleTree.computeRoot(leaves);
        for (int i = 0; i < leaves.size(); i++) {
            List<byte[]> path = inclusionPath(leaves, i);
            assertTrue(
                    MerkleTree.verifyInclusion(leaves.get(i), i, path, root),
                    "inclusion should verify at index " + i + " of 7-leaf tree");
        }
    }

    @Test
    void inclusionProofVerifiesAtEveryIndexUpThroughThirteenLeaves() {
        // Cover every leaf-count from 1 to 13 — exercises all parity combinations
        // up through three levels of duplicate-last. If a regression breaks any
        // edge case in computeRoot or verifyInclusion, this catches it.
        for (int n = 1; n <= 13; n++) {
            List<byte[]> leaves = leaves(n);
            byte[] root = MerkleTree.computeRoot(leaves);
            for (int i = 0; i < n; i++) {
                List<byte[]> path = inclusionPath(leaves, i);
                assertTrue(
                        MerkleTree.verifyInclusion(leaves.get(i), i, path, root),
                        "verify failed for n=" + n + " idx=" + i);
            }
        }
    }

    @Test
    void singleLeafTreeHasEmptyPath() {
        byte[] leaf = leaf(0x42);
        byte[] root = MerkleTree.computeRoot(List.of(leaf));
        assertTrue(MerkleTree.verifyInclusion(leaf, 0, List.of(), root));
    }

    @Test
    void tamperedLeafFailsVerification() {
        List<byte[]> leaves = leaves(4);
        byte[] root = MerkleTree.computeRoot(leaves);
        List<byte[]> path = inclusionPath(leaves, 2);
        byte[] tampered = leaves.get(2).clone();
        tampered[0] ^= 0x01;
        assertFalse(MerkleTree.verifyInclusion(tampered, 2, path, root));
    }

    @Test
    void tamperedRootFailsVerification() {
        List<byte[]> leaves = leaves(4);
        byte[] root = MerkleTree.computeRoot(leaves).clone();
        List<byte[]> path = inclusionPath(leaves, 1);
        root[31] ^= 0x01;
        assertFalse(MerkleTree.verifyInclusion(leaves.get(1), 1, path, root));
    }

    @Test
    void tamperedPathStepFailsVerification() {
        List<byte[]> leaves = leaves(4);
        byte[] root = MerkleTree.computeRoot(leaves);
        List<byte[]> path = new ArrayList<>(inclusionPath(leaves, 0));
        byte[] step0 = path.get(0).clone();
        step0[0] ^= 0x01;
        path.set(0, step0);
        assertFalse(MerkleTree.verifyInclusion(leaves.get(0), 0, path, root));
    }

    @Test
    void wrongLeafIndexFailsVerification() {
        // Same leaf, same path, but claim a different position. The position
        // determines LEFT/RIGHT pairing at every level, so any non-zero index
        // delta should produce a different running hash than the actual root.
        List<byte[]> leaves = leaves(4);
        byte[] root = MerkleTree.computeRoot(leaves);
        List<byte[]> path = inclusionPath(leaves, 0);
        assertFalse(MerkleTree.verifyInclusion(leaves.get(0), 1, path, root));
    }

    @Test
    void emptyLeafListIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> MerkleTree.computeRoot(List.of()));
    }

    @Test
    void wrongLengthLeafIsRejected() {
        assertThrows(
                IllegalArgumentException.class,
                () -> MerkleTree.computeRoot(List.of(new byte[16])));
    }

    @Test
    void negativeLeafIndexIsRejected() {
        byte[] leaf = leaf(0x01);
        byte[] root = MerkleTree.computeRoot(List.of(leaf));
        assertThrows(
                IllegalArgumentException.class,
                () -> MerkleTree.verifyInclusion(leaf, -1, List.of(), root));
    }

    @Test
    void wrongLengthSiblingIsRejected() {
        List<byte[]> leaves = leaves(2);
        byte[] root = MerkleTree.computeRoot(leaves);
        List<byte[]> badPath = List.of(new byte[16]);
        assertThrows(
                IllegalArgumentException.class,
                () -> MerkleTree.verifyInclusion(leaves.get(0), 0, badPath, root));
    }

    /**
     * OWP_SPECIFICATION §8.1 — Vector A. A single-event proof has one leaf, so the Merkle root
     * equals the leaf hash and the inclusion path is empty. This vector is the simplest possible
     * conformance check: any implementation that fails it cannot be conforming.
     */
    @Test
    void owpSpecVectorASingleLeafIdentity() {
        // The exact leaf bytes are determined by the §5.1 chain-hash preimage of the §8.1 inputs.
        // We don't need that value here — the §5.2 invariant is purely structural: root == leaf
        // for a one-leaf tree, regardless of which 32 bytes the leaf carries.
        byte[] arbitraryLeaf =
                HEX.parseHex("a3f9c2dde08bbac1f00d1f00d1f00d1f00d1f00d1f00d1f00d1f00d1f00d1f00");
        byte[] root = MerkleTree.computeRoot(List.of(arbitraryLeaf));
        assertArrayEquals(arbitraryLeaf, root, "single-leaf root must equal the leaf hash");
        assertTrue(
                MerkleTree.verifyInclusion(arbitraryLeaf, 0, List.of(), root),
                "Vector A: empty path must verify against the leaf-as-root");
    }

    /**
     * OWP_SPECIFICATION §8.2 — Vector B. Same shape as Vector A, but with the leaf bytes mutated.
     * Verification of the original leaf against the mutated root MUST fail. Attribution would be
     * the anchor-reconstruction step in the verifier's algorithm; here we simply assert the boolean
     * outcome at the Merkle layer.
     */
    @Test
    void owpSpecVectorBTamperedLeafFails() {
        byte[] originalLeaf =
                HEX.parseHex("a3f9c2dde08bbac1f00d1f00d1f00d1f00d1f00d1f00d1f00d1f00d1f00d1f00");
        byte[] tamperedLeaf = originalLeaf.clone();
        tamperedLeaf[0] ^= 0x01;
        byte[] originalRoot = MerkleTree.computeRoot(List.of(originalLeaf));
        assertFalse(
                MerkleTree.verifyInclusion(tamperedLeaf, 0, List.of(), originalRoot),
                "Vector B: tampered leaf must not verify against the genuine root");
    }

    @Test
    void crossInputDeterminism() {
        // The same leaves must yield byte-identical roots across separate invocations.
        // This guards against accidental nondeterminism in a future refactor (e.g. picking up
        // a non-stable hash provider).
        List<byte[]> leaves = leaves(6);
        byte[] root1 = MerkleTree.computeRoot(leaves);
        byte[] root2 = MerkleTree.computeRoot(leaves);
        assertArrayEquals(root1, root2);
        assertEquals(MerkleTree.HASH_LENGTH, root1.length);
    }

    // ----- helpers -----

    /** A 32-byte leaf with every byte set to {@code seed} (kept simple and deterministic). */
    private static byte[] leaf(int seed) {
        byte[] out = new byte[MerkleTree.HASH_LENGTH];
        Arrays.fill(out, (byte) seed);
        return out;
    }

    private static List<byte[]> leaves(int n) {
        List<byte[]> out = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            out.add(leaf(i + 1));
        }
        return out;
    }

    /**
     * Reference inclusion-path generator. Mirrors the OWP §5.2 construction exactly: at each level,
     * the sibling for an even-indexed node is the next node to the right (or the node itself when
     * at the duplicated tail of an odd level); for an odd-indexed node, the sibling is the previous
     * node to the left.
     */
    private static List<byte[]> inclusionPath(List<byte[]> leafHashes, int leafIndex) {
        List<byte[]> level = new ArrayList<>(leafHashes);
        List<byte[]> path = new ArrayList<>();
        int idx = leafIndex;
        MessageDigest digest = sha256Digest();
        while (level.size() > 1) {
            int siblingIdx;
            if ((idx & 1) == 1) {
                siblingIdx = idx - 1;
            } else if (idx + 1 < level.size()) {
                siblingIdx = idx + 1;
            } else {
                siblingIdx = idx; // duplicate-last
            }
            path.add(level.get(siblingIdx).clone());

            List<byte[]> next = new ArrayList<>((level.size() + 1) / 2);
            for (int i = 0; i < level.size(); i += 2) {
                byte[] left = level.get(i);
                byte[] right = (i + 1 < level.size()) ? level.get(i + 1) : level.get(i);
                digest.reset();
                digest.update(left);
                digest.update(right);
                next.add(digest.digest());
            }
            level = next;
            idx >>>= 1;
        }
        return path;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static byte[] sha256(byte[] in) {
        return sha256Digest().digest(in);
    }

    private static MessageDigest sha256Digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
