import words from "@p2party/crypto/wordlist.json" with { type: "json" };

/** Complete words from the local invitation dictionary. Match one word at
 * the cursor, retaining protocol order and leaving free-form names valid. */
export function suggestRoomWords(prefix: string, limit = 6): string[] {
  if (typeof prefix !== "string" || !Number.isSafeInteger(limit) || limit < 0)
    throw new TypeError(
      "Expected a word prefix and a nonnegative suggestion limit",
    );
  const needle = prefix.normalize("NFKC").toLowerCase();
  if (!/^[a-z]+$/u.test(needle) || !limit) return [];
  const matches: string[] = [];
  for (const word of words) {
    if (word.startsWith(needle)) matches.push(word);
    if (matches.length === limit) break;
  }
  return matches;
}
