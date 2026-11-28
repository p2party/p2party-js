import { afterAll, describe, expect, mock, test } from "bun:test";

import type { Chunk } from "../../src/db/types";

// SEC-SDK-6: a received file's MIME type is its sender's choice. The File or
// Blob readMessage returns for a received message carries
// application/octet-stream when the declared type is one a browser would run
// or render as an active document from a same-origin blob: URL; the declared
// type is still reported as `mimeType`.

const localStorageBefore = Object.getOwnPropertyDescriptor(
  globalThis,
  "localStorage",
);
const memory = new Map<string, string>();
(globalThis as { localStorage?: unknown }).localStorage ??= {
  getItem: (key: string) => memory.get(key) ?? null,
  setItem: (key: string, value: string) => memory.set(key, value),
  removeItem: (key: string) => memory.delete(key),
  clear: () => memory.clear(),
  key: () => null,
  length: 0,
};

// The database API's own functions, copied before anything is replaced (same
// pattern as readMessageIntegrity.test.ts). getReceiveFile stands in for the
// worker's wrapOPFSFile, which gives the File exactly the type it is passed.
const realDb = { ...(await import("../../src/db/api")) };
const opfsRoots = new Set<string>();
const memoryChunks = new Map<string, Chunk[]>();
const BYTES = Uint8Array.of(60, 115, 118, 103, 62, 60, 47, 62);
mock.module("../../src/db/api", () => ({
  ...realDb,
  getReceiveFile: async (
    merkleRootHex: string,
    totalSize: number,
    filename: string,
    mimeType: string,
  ) =>
    opfsRoots.has(merkleRootHex)
      ? new File([BYTES], filename || merkleRootHex, { type: mimeType })
      : memoryChunks.has(merkleRootHex)
        ? null
        : realDb.getReceiveFile(merkleRootHex, totalSize, filename, mimeType),
  assembleToOPFS: async (
    merkleRootHex: string,
    totalSize: number,
    filename: string,
    mimeType: string,
  ) =>
    memoryChunks.has(merkleRootHex)
      ? null
      : realDb.assembleToOPFS(merkleRootHex, totalSize, filename, mimeType),
  getDBAllChunks: async (merkleRootHex?: string, hashHex?: string) =>
    merkleRootHex !== undefined && memoryChunks.has(merkleRootHex)
      ? memoryChunks.get(merkleRootHex)
      : realDb.getDBAllChunks(merkleRootHex, hashHex),
}));

const { store } = await import("../../src/store");
const { deleteRoom, setRoom, setMessage, setMessageAllChunks } =
  await import("../../src/reducers/roomSlice");
const { DEFAULT_ROOM_POLICY_V1 } = await import("../../src/roomPolicy");
const { normalizeRoomCapability } = await import("../../src/roomInvite");
const { MessageType } = await import("../../src/utils/messageTypes");
const { ACTIVE_CONTENT_MIME_TYPES } = await import("../../src/utils/constants");
const index = await import("../../src/index");
const p2party = index.default;

const ROOM = "00000000-0000-4000-8000-0000000000c6";
const PEER = "00000000-0000-4000-8000-0000000000c7";

afterAll(() => {
  store.dispatch(deleteRoom(ROOM));
  mock.module("../../src/db/api", () => realDb);
  if (localStorageBefore)
    Object.defineProperty(globalThis, "localStorage", localStorageBefore);
  else delete (globalThis as { localStorage?: unknown }).localStorage;
});

/** A completed message from `fromPeerId` of the given type. */
const complete = (
  merkleRootHex: string,
  messageType: number,
  fromPeerId = PEER,
) => {
  store.dispatch(
    setRoom({
      url: normalizeRoomCapability("c6".repeat(32)),
      id: ROOM,
      rtcConfig: {},
      policy: DEFAULT_ROOM_POLICY_V1,
    }),
  );
  const fields = {
    roomId: ROOM,
    merkleRootHex,
    sha512Hex: "cd".repeat(64),
    fromPeerId,
    totalSize: BYTES.length,
    messageType,
    filename: "page",
    channelLabel: "chat",
    timestamp: 1,
  };
  store.dispatch(setMessage({ ...fields, chunkSize: BYTES.length }));
  store.dispatch(setMessageAllChunks(fields));
};

const read = async (merkleRootHex: string) => {
  const opened = await p2party.readMessage(merkleRootHex);
  expect(opened.percentage).toBe(100);
  return { opened, blob: opened.message as Blob };
};

describe("the File or Blob of a received file never carries an active type", () => {
  test("the exported list names the active types", () => {
    expect([...ACTIVE_CONTENT_MIME_TYPES].sort()).toEqual([
      "application/javascript",
      "application/xhtml+xml",
      "application/xml",
      "image/svg+xml",
      "text/html",
      "text/javascript",
      "text/xml",
    ]);
    expect(p2party.ACTIVE_CONTENT_MIME_TYPES).toBe(ACTIVE_CONTENT_MIME_TYPES);
  });

  for (const [name, messageType, declared] of [
    ["HTML", MessageType.CodeHTML, "text/html"],
    ["SVG", MessageType.ImageSVG, "image/svg+xml"],
    ["JavaScript", MessageType.CodeJS, "application/javascript"],
    ["XML", MessageType.CodeXML, "application/xml"],
  ] as const)
    test(`${name} from OPFS is application/octet-stream, declared ${declared}`, async () => {
      const root = (0xd0 + messageType).toString(16).repeat(64);
      opfsRoots.add(root);
      complete(root, messageType);
      const { opened, blob } = await read(root);
      expect(blob.type).toBe("application/octet-stream");
      expect(opened.mimeType).toBe(declared);
      expect(Array.from(new Uint8Array(await blob.arrayBuffer()))).toEqual(
        Array.from(BYTES),
      );
    });

  test("the in-memory fallback gives the same type", async () => {
    const root = "e1".repeat(64);
    memoryChunks.set(root, [
      {
        merkleRoot: root,
        hash: "cd".repeat(64),
        chunkIndex: 0,
        mimeType: "text/html",
        realLen: BYTES.length,
        data: BYTES.slice().buffer,
      },
    ]);
    complete(root, MessageType.CodeHTML);
    const { opened, blob } = await read(root);
    expect(blob.type).toBe("application/octet-stream");
    expect(opened.mimeType).toBe("text/html");
  });

  test("an inert type is returned as declared", async () => {
    const root = "e2".repeat(64);
    opfsRoots.add(root);
    complete(root, MessageType.ImagePNG);
    const { opened, blob } = await read(root);
    expect(blob.type).toBe("image/png");
    expect(opened.mimeType).toBe("image/png");
  });
});
