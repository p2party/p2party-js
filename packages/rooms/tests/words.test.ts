// @p2party/rooms/words suggests from the one BIP-39 list, @p2party/crypto's.
import { describe, expect, test } from "bun:test";
import { ENGLISH_WORDLIST } from "@p2party/crypto";

import { suggestRoomWords } from "../src/words";

describe("suggestRoomWords", () => {
  test("completes a prefix from crypto's ENGLISH_WORDLIST, in its order", () => {
    expect(suggestRoomWords("zo")).toEqual(["zone", "zoo"]);
    expect(suggestRoomWords("A", 4096)).toEqual(
      ENGLISH_WORDLIST.filter((word) => word.startsWith("a")),
    );
    expect(suggestRoomWords("ab", 2)).toEqual(["abandon", "ability"]);
  });

  test("suggests nothing for what is not a word's start", () => {
    expect(suggestRoomWords("")).toEqual([]);
    expect(suggestRoomWords("x1")).toEqual([]);
    expect(suggestRoomWords("ab", 0)).toEqual([]);
    expect(() => suggestRoomWords("ab", -1)).toThrow(TypeError);
  });
});
