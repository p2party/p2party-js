// In-memory fakes for BOTH the pg driver and the Prisma client: nothing here can
// open a socket. Demonstrates what the real src/pubsub.ts does after an unclean exit.
import { expect, mock, test } from "bun:test";
import { createRequire } from "node:module";

const SERVER = "../p2party-server";
const req = createRequire(SERVER + "/src/pubsub.ts");

type Row = { id: string; createdAt: Date; targetServerId: string; targetPeerId: string; payload: string };
const peers = new Map<string, { id: string; serverId: string | null }>();
let signals: Row[] = [];
let n = 0;
const connects: string[] = [];

class FakeClient {
  on() { return this; }
  async connect() { connects.push("fake-connect"); }
  async query(_q: string) { return { rows: [] }; }
  async end() {}
}
mock.module(req.resolve("pg"), () => ({ default: { Client: FakeClient }, Client: FakeClient }));

const matches = (r: Row, w: any): boolean =>
  (w.id?.in ? w.id.in.includes(r.id) : true) &&
  (typeof w.targetServerId === "string" ? r.targetServerId === w.targetServerId : true) &&
  (w.targetServerId?.notIn ? !w.targetServerId.notIn.includes(r.targetServerId) : true) &&
  (w.createdAt?.lt ? r.createdAt < w.createdAt.lt : true);

const prisma = {
  peer: {
    findMany: async () => [...new Set([...peers.values()].map((p) => p.serverId).filter(Boolean))].map((serverId) => ({ serverId })),
    findUnique: async ({ where }: any) => peers.get(where.id) ?? null,
    updateMany: async () => ({ count: 0 }),
    update: async () => ({}),
  },
  pendingSignal: {
    create: async ({ data }: any) => { signals.push({ id: `s${++n}`, createdAt: new Date(), ...data }); },
    findMany: async ({ where }: any) => signals.filter((r) => matches(r, where)),
    deleteMany: async ({ where }: any) => { const before = signals.length; signals = signals.filter((r) => !matches(r, where)); return { count: before - signals.length }; },
  },
};
mock.module(SERVER + "/src/prismaClient.ts", () => ({ prisma, PrismaClient: class {} }));

test("rows addressed to a dead server id survive the startup sweep and keep accumulating", async () => {
  const DEAD = "11111111-1111-4111-8111-111111111111"; // the process that was SIGKILLed
  const offline = "00000000-0000-4000-8000-0000000000aa"; // never reconnected
  peers.set(offline, { id: offline, serverId: DEAD }); // claim never cleared: no shutdown hook ran
  // a row the dead process never drained, a week old
  signals.push({ id: "old", createdAt: new Date(Date.now() - 7 * 86400_000), targetServerId: DEAD, targetPeerId: offline, payload: '{"type":"description","sdp":"..."}' });

  const pubsub = await import(SERVER + "/src/pubsub.ts");
  expect(pubsub.SERVER_ID).not.toBe(DEAD);
  await pubsub.initPubSub(); // the restarted process: runs the "orphan" sweep
  const afterSweep = signals.length;

  // any member relays to the offline peer (introduction, offer, ICE): accepted and stored
  const results: boolean[] = [];
  for (let i = 0; i < 5; i++)
    results.push(await pubsub.sendToPeer(offline, JSON.stringify({ type: "candidate", candidate: "candidate:1 1 udp 2122260223 203.0.113.9 54321 typ host", i })));

  // give the 5 s safety poll no credit: call the drain path the poll would call
  const drained = pubsub.deliverPendingSignalsLocally(await prisma.pendingSignal.findMany({ where: { targetServerId: pubsub.SERVER_ID } }));

  console.log(JSON.stringify({
    pgConnects: connects,
    weekOldRowSurvivedStartupSweep: afterSweep === 1,
    sendToPeerReturned: results,
    rowsNowStored: signals.length,
    rowsAddressedToDeadServer: signals.filter((r) => r.targetServerId === DEAD).length,
    rowsThisProcessWillEverDrain: drained.length,
    storedPayloadSample: signals.at(-1)!.payload.slice(0, 80),
  }, null, 1));
  expect(signals.length).toBe(6);
  await pubsub.shutdownPubSub();
  console.log("after a CLEAN shutdown of the new process, rows still stored:", signals.length);
});
