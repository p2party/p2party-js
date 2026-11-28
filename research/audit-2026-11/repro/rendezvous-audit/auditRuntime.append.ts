
describe("AUDIT runtime", () => {
  const routes = (transport: Transport, fromMs: bigint, toMs: bigint) => {
    const inRange = transport.log.filter((r) => r.atMs >= fromMs && r.atMs < toMs);
    const by = (method: string, path: string) =>
      inRange.filter((r) => r.method === method && (r.path === path || r.path.startsWith(`${path}/`))).length;
    return {
      total: inRange.length,
      token: by("POST", PROTOTYPE_STORE_ROUTES.token),
      allocation: by("POST", PROTOTYPE_STORE_ROUTES.allocation),
      append: by("POST", PROTOTYPE_STORE_ROUTES.append),
      get: inRange.filter((r) => r.method === "GET").length,
    };
  };

  test("AUDIT late timers: requests per window under timer alignment/lateness", async () => {
    const rowsOut: unknown[] = [];
    const models: { name: string; align: bigint; phase: bigint; late: bigint }[] = [
      { name: "on-time", align: 0n, phase: 0n, late: 0n },
      { name: "every timer 201 ms late", align: 0n, phase: 0n, late: 201n },
      { name: "every timer 250 ms late", align: 0n, phase: 0n, late: 250n },
      ...[0n, 100n, 300n, 500n, 700n, 900n].map((phase) => ({
        name: `1 s aligned timers, phase ${phase}`, align: 1000n, phase, late: 0n,
      })),
    ];
    for (const model of models) {
      const world = await createWorld();
      try {
        const capability = new Uint8Array(32).fill(0x61);
        const room = await makeRoom(capability, START_MS);
        const carrier = await addCarrier(world, room, [0]);
        await world.advance(windowStartMs(W2));
        (world.scheduler as unknown as { audit: unknown }).audit = model;
        const from = windowStartMs(W2 + 2n);
        const to = windowStartMs(W2 + 6n);
        await world.advance(to);
        const r = routes(world.transports[0], from, to);
        const missed = carrier.events.filter((e) => e.kind === "missed" && e.window !== undefined && e.window >= W2 + 2n && e.window < W2 + 6n);
        const overdue = missed.filter((e) => (e.detail ?? "").includes("skew budget")).length;
        rowsOut.push({ model: model.name, perWindow: { total: r.total / 4, token: r.token / 4, allocation: r.allocation / 4, append: r.append / 4, get: r.get / 4 }, overdueMissedEvents: overdue, otherMissedEvents: missed.length - overdue });
      } finally {
        world.stop();
      }
    }
    for (const row of rowsOut) console.log("AUDIT-LATE", JSON.stringify(row));
  }, 300_000);

  test("AUDIT one read timer 201 ms late: the window is never read again", async () => {
    const world = await createWorld();
    try {
      const capability = new Uint8Array(32).fill(0x62);
      const room = await makeRoom(capability, START_MS);
      const sender = await addCarrier(world, room, [0]);
      const reader = await addCarrier(world, room, [0]);
      const presence = await presenceFor(capability, world.scheduler);
      await world.advance(windowStartMs(W1));
      sender.runtime.publish(presence, "PRESENCE");
      // Only the read of W1 (due at W2 + 600) is delivered late, once.
      const readDue = windowStartMs(W2) + profile.publicReadOffsetMs;
      (world.scheduler as unknown as { audit: unknown }).audit = { align: 0n, phase: 0n, late: 0n, lateOnceAt: readDue, lateOnceBy: 201n };
      await world.advance(windowStartMs(W2 + 6n));
      const w3 = routes(world.transports[1], windowStartMs(W3), windowStartMs(W3 + 1n));
      console.log("AUDIT-LOSTREAD", JSON.stringify({
        senderAppendsReal: sender.runtime.counters.appendsReal,
        readerReceivedOperations: reader.received.length,
        senderReceivedOwnEcho: sender.received.length,
        readerScanEventsForW1: reader.events.filter((e) => e.kind === "scan" && e.window === W1).length,
        readerMissed: reader.events.filter((e) => e.kind === "missed").map((e) => `${e.window}:${e.detail}`),
        readerAllocationRequestsInW2: countRequests(world.transports[1], windowStartMs(W2), windowStartMs(W3), "POST", PROTOTYPE_STORE_ROUTES.allocation),
        readerW3: w3,
      }));
    } finally {
      world.stop();
    }
  }, 120_000);
});
