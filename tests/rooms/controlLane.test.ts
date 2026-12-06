import { describe, expect, test } from "bun:test";
import {
  ControlLane,
  ControlRecordOutOfOrder,
} from "../../src/rooms/controlLane";

const encoder = new TextEncoder();
// Both ends of one session export the same secret for the same label.
const session = {
  exportSecret: async (label: string) =>
    new Uint8Array(
      await crypto.subtle.digest("SHA-512", encoder.encode(label)),
    ),
};
const lanes = async () => {
  const sides = ["offerer", "answerer"] as const;
  return [
    await ControlLane.create(session, "test/lane/", sides, true, 7),
    await ControlLane.create(session, "test/lane/", sides, false, 7),
  ] as const;
};
const piece = (n: number) => Uint8Array.of(n);
const refusal = (opening: Promise<unknown>) =>
  opening.then(
    () => undefined,
    (error: unknown) => error,
  );

describe("ControlLane", () => {
  test("opens records in the order they were sealed", async () => {
    const [a, b] = await lanes();
    for (let n = 0; n < 3; n++)
      expect(await b.open(await a.seal(piece(n)))).toEqual(piece(n));
  });

  test("a skipped record names what it got, what it expected and what this end last sent", async () => {
    const [a, b] = await lanes();
    await a.seal(piece(0)); // sealed, never delivered
    const second = await a.seal(piece(1));
    await b.seal(piece(9)); // b's own record 0
    const error = await refusal(b.open(second));
    expect(error).toBeInstanceOf(ControlRecordOutOfOrder);
    expect(error).toMatchObject({
      name: "ControlRecordOutOfOrder",
      got: 1,
      expected: 0,
      lastSent: 0,
      message:
        "A control record is out of order: got 1, expected 0, last sent 0.",
    });
  });

  test("a repeated record is out of order too, before this end sent any", async () => {
    const [a, b] = await lanes();
    const first = await a.seal(piece(0));
    await b.open(first);
    expect(await refusal(b.open(first))).toMatchObject({
      got: 0,
      expected: 1,
      lastSent: -1,
    });
  });
});
