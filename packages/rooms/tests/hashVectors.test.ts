import { describe, expect, test } from "bun:test";

import { doorRank } from "../src/doorKeeper";
import { memberDigest } from "../src/groupEnvelopeSession";
import { groupPolicyDigest } from "../src/groupMessagePolicy";
import { oneRoomLocator, oneRoomLocatorCommitment } from "../src/oneRoomKeys";
import { rollingHash } from "../src/rollingGroupKeys";
import {
  chunkLeaf,
  merkleLevels,
  merkleProof,
  verifyMerkle,
} from "../src/roomContent";
import { fileStoreId } from "../src/roomFiles";

// Recorded from the rooms as they were before every SHA-512 of the package
// went through `sha512` of @p2party/crypto (and the Merkle hashes through
// `joinBytes` rather than a Blob): the same inputs give the same digests.
const seq = (length: number, start = 0) =>
  Uint8Array.from({ length }, (_, i) => (start + i * 7) & 0xff);

describe("the rooms' SHA-512 digests", () => {
  test("of a holder's rank, a file's store and a door's locator", async () => {
    expect(await doorRank("anchor-1", 7, "identity-x")).toBe(
      "65adeb2226a47ec9c6b6cea1ffe667adacc5959e8ebae4c260fe16b99831d62e9991f8dcb3e0aa31fad3cb4e810d1870a2bfd474dd78cd2fb8c2df8c46d8da51",
    );
    expect(await fileStoreId("author", "file-1")).toBe(
      "0df3fd1e329ae9cd149a621d6a295e39425bb09efa0374d76ebe249774a95add",
    );
    const locator = await oneRoomLocator(seq(32));
    expect(locator).toBe(
      "9bb3a4eaca72dde3ae7f474ce1dd13c9234457faed50c375728b7768ab51aef6c0fdaa93957a78121036ab3b6c667370631bd1cba9fd2db0fa6058e7e16814f8",
    );
    expect(await oneRoomLocatorCommitment(locator)).toBe(
      "48c457b59c728ee0e5066bd6742f1f12ea20de6858fce06e144e86a7676b4ae609ebadfad0ed73b138ebf42d2ef4a6d09bee728686f498be5e61fef6538e046d",
    );
  });

  test("of a member, the message policy and a rolling record", async () => {
    expect((await memberDigest("anchor", "identity")).hex).toBe(
      "83228f739f2034bca2d91345ef6c709a560b7636e251aae21c4936375c694897c46c6b584ab42a9c0c0121925ced75c9e91457d4615098ead594240bc1515511",
    );
    expect((await groupPolicyDigest()).toHex()).toBe(
      "ec4cdc8fa6f5768cff1ba32e2a3f7fd63718f5dba9b9b2bc3686600c3670a95df72ef3d8cd4cbfd6ee66305f19c5d0f008a4bc93a86bd3bbc3f1ed60fc3751f6",
    );
    expect(await rollingHash("purpose", ["a", 1, null])).toBe(
      "8764f29cede57e515a27434e3ece2d6efbcf0aac30869afac3187e939e363b89b44a035c981c4ffc183997c8b34642124084c6da2fc0e3dc33dfc3281d8b317e",
    );
  });

  test("of a file's salted leaves and their Merkle root", async () => {
    const leaves = await Promise.all(
      [0, 1, 2].map((i) => chunkLeaf(seq(16, 3), i, seq(100 + i, i))),
    );
    expect(leaves.map((leaf) => leaf.toHex())).toEqual([
      "06c6e39b0ea15ff00a74d6f3a005704bfd0b65f071942ffdb929bd68ee3a9680d5598191e7025d705d7fb08c2fbce690231b1b4a839bc71ca691577fbda51b02",
      "6948bd814e1e9ae35b1e71c12719d1094a5ba9e93d2dd9d22f0d847ff88ff5cd7d9854fae3607c5b16d8933c4e0e87eb525d7af640d8c25112aad5141039ea3f",
      "22fa8713f9e9c8ad82026d42f9ce4d9ab79a2a186571e4310e17979c00b6577c578b2f118610086dee7abf1e4c88a33ee268e7a2bd7e9abf53b9f3c861929a77",
    ]);
    const levels = await merkleLevels(leaves);
    const root = levels.at(-1)![0]!;
    expect(root.toHex()).toBe(
      "c1ad4d122ea7b6b966896315748bbb6d11393e78fb4e872b3377e2aeb7cc7b5e6e58cf2c55acb30102511cff0ecc556117258cfffe029a6e3c86039925107895",
    );
    const proof = merkleProof(levels, 1);
    expect(await verifyMerkle(root, 3, 1, leaves[1]!, proof)).toBe(true);
    expect(await verifyMerkle(root, 3, 1, leaves[0]!, proof)).toBe(false);
    expect(await verifyMerkle(root.subarray(1), 3, 1, leaves[1]!, proof)).toBe(
      false,
    );
  });
});
