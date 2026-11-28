// Scratch (audit only): cost of hydrating M stored messages into the room
// slice the way roomListenerMiddleware.ts:398-415 does (one setMessage
// dispatch per stored message), using the real reducer.
const REPO = "";
const mem: Record<string, string> = {};
(globalThis as any).localStorage ??= {
  getItem: (k: string) => (k in mem ? mem[k] : null),
  setItem: (k: string, v: string) => { mem[k] = String(v); },
  removeItem: (k: string) => { delete mem[k]; }, clear: () => {}, key: () => null, length: 0,
};
const slice = await import(`${REPO}/src/reducers/roomSlice.ts`);
const reducer = slice.default;
const { setMessage, incrementMessageStats } = slice;
const ROOM_ID = "00000000-0000-4000-8000-0000000000c1";
const hex = (i: number) => i.toString(16).padStart(128, "0");
const base = () => ([{ id: ROOM_ID, url: "c1".repeat(32), rtcConfig: { iceServers: [] }, signalingActive: true,
  handshakeStatusByPeer: {}, peers: [], knownPeers: [], channels: [], messages: [] }] as any);

for (const M of [1000, 2000, 4000, 8000]) {
  let state = base();
  const t0 = performance.now();
  for (let i = 0; i < M; i++)
    state = reducer(state, setMessage({ roomId: ROOM_ID, merkleRootHex: hex(i), sha512Hex: hex(i + 1e6),
      fromPeerId: "00000000-0000-4000-8000-000000000002", filename: "m", messageType: 1, chunkSize: 10,
      totalSize: 10, channelLabel: "chat", timestamp: 1000 + i }));
  const hydrate = performance.now() - t0;
  // per-chunk progress on a message that is NOT the newest (500 newer messages behind it)
  const target = Math.max(0, M - 500);
  const t1 = performance.now();
  for (let k = 0; k < 200; k++) {
    state = reducer(state, setMessage({ roomId: ROOM_ID, merkleRootHex: hex(target), sha512Hex: hex(target + 1e6),
      fromPeerId: "00000000-0000-4000-8000-000000000002", filename: "m", messageType: 1, chunkSize: 0,
      totalSize: 10, channelLabel: "chat", timestamp: 1000 + target }));
    state = reducer(state, incrementMessageStats({ roomId: ROOM_ID, merkleRootHex: hex(target), real: true }));
  }
  const perChunk = (performance.now() - t1) / 200;
  console.log(`M=${String(M).padStart(5)} stored messages: hydrate ${hydrate.toFixed(0)} ms (${(hydrate / M).toFixed(3)} ms/dispatch, messages in state=${state[0].messages.length}); per-chunk pair on a message 500 back: ${perChunk.toFixed(3)} ms`);
}
process.exit(0);
