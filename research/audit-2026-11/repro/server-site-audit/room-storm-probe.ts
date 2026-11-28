// Fake Prisma injected through createHandleRoom; the shared client is constructed
// lazily by the import but never queried, so nothing connects anywhere.
import { createHandleRoom } from "../p2party-server/src/utils/handleRoom.ts";
import { MAX_PENDING_ROOM_MUTATIONS_PER_PEER } from "../p2party-server/src/utils/peerRoomMutationQueue.ts";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const roomUrl = "ac".repeat(32);

const run = async (peers: number, dbLatencyMs: number) => {
  const clients = new Map<string, any>();
  const frames: any[] = [];
  let members = 0;
  const sockets = Array.from({ length: peers }, (_, i) => {
    const hex = (i + 1).toString(16).padStart(12, "0");
    const ws = {
      data: {
        peerId: `00000000-0000-4000-8000-${hex}`,
        publicKey: (i + 1).toString(16).padStart(2, "0").repeat(32).slice(0, 64),
        isVerified: true,
        isAuthenticating: false,
        challengeNonce: "",
        challengeId: "",
        socketGeneration: "00000000-0000-4000-8000-000000000098",
      },
      readyState: 1,
      send: (f: string) => (frames.push({ peer: i, ...JSON.parse(f) }), f.length),
      terminate: () => frames.push({ peer: i, type: "TERMINATED" }),
      close: () => frames.push({ peer: i, type: "CLOSED" }),
    };
    clients.set(ws.data.peerId, ws);
    return ws;
  });
  const handle = createHandleRoom(
    {
      peer: {
        findUnique: async ({ where }: any) => {
          await sleep(dbLatencyMs);
          return {
            id: where.id,
            publicKey: clients.get(where.id).data.publicKey,
            rooms: [{ id: "room" }], // every peer is ALREADY a member: a pure rejoin
            _count: { rooms: 1 },
          };
        },
      },
      room: {
        upsert: async () => (await sleep(dbLatencyMs), { id: "00000000-0000-4000-8000-000000000099", _count: { peers: members } }),
        update: async () => (await sleep(dbLatencyMs), members++, { id: "room" }),
      },
    } as never,
    clients as never,
  );
  const quiet = console.error;
  const errors: string[] = [];
  console.error = (e: unknown) => errors.push(e instanceof Error ? e.message : String(e));
  await Promise.all(
    sockets.map((ws, i) =>
      handle(ws.data.peerId, ws as never, roomUrl, `00000000-0000-4000-8000-${(1000 + i).toString(16).padStart(12, "0")}`),
    ),
  );
  console.error = quiet;
  return {
    peersRejoiningTogether: peers,
    dbLatencyMsPerQuery: dbLatencyMs,
    lockBound: MAX_PENDING_ROOM_MUTATIONS_PER_PEER,
    roomIdResponses: frames.filter((f) => f.type === "roomId").length,
    errorFrames: frames.filter((f) => f.type === "error").length,
    errorFrameText: [...new Set(frames.filter((f) => f.type === "error").map((f) => f.error?.message))],
    serverSideReason: [...new Set(errors)],
  };
};

console.log(JSON.stringify([await run(8, 5), await run(9, 5), await run(30, 5), await run(128, 1)], null, 1));
