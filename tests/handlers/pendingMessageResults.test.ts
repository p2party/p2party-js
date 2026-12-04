import { expect, test } from "bun:test";
import {
  observePendingMessageResults,
  reportPendingMessageResult,
} from "../../src/handlers/pendingMessageResults";
import type { SendMessageResult } from "../../src/handlers/handleSendMessage";

test("retry receipts are room-scoped, explicit per recipient and stop when the observer leaves", () => {
  const controller = new AbortController();
  const actual: SendMessageResult[] = [];
  observePendingMessageResults(
    "a",
    (value) => actual.push(value),
    controller.signal,
  );
  observePendingMessageResults(
    "a",
    () => {
      throw Error("observer broke");
    },
    controller.signal,
  );
  const result: SendMessageResult = {
    transferId: "t",
    merkleRootHex: "h",
    startedTransfers: 1,
    outcomes: [
      { status: "delivered", peerId: "A" },
      { status: "skipped", reason: "not-connected", peerId: "B" },
    ],
  };
  reportPendingMessageResult("b", result);
  expect(actual).toEqual([]);
  reportPendingMessageResult("a", result);
  controller.abort();
  reportPendingMessageResult("a", result);
  expect(actual).toEqual([result]);
});
