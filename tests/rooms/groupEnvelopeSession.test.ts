import "./support/environment";
import { afterEach, describe, expect, setSystemTime, test } from "bun:test";
import {
  decodeGroupFrame,
  encodeGroupFrame,
  type DynamicFrame,
} from "../../src/rooms/dynamicGroupWire";
import { generateContactSigningKey } from "../../src/session/session";
import { nativeContactProvider } from "../../src/rooms/signing";
import { createRollingSigner } from "../../src/rooms/rollingGroupKeys";
import {
  packControl,
  readControl,
  envelopeControlBytes,
  envelopeKeyBytes,
  GroupEnvelopeSession,
  INSTANCE_LIFETIME_MS,
  instanceTime,
  type EnvelopeControl,
  type EnvelopeKeyCertificate,
} from "../../src/rooms/groupEnvelopeSession";
import {
  packParts,
  readParts,
  type SealedPart,
} from "../../src/rooms/roomContent";
import {
  fakeGroupEnvelopeModule,
  newFakeStats,
  type FakeEnvelopeStats,
} from "../support/roomTesting";
import { group, type Device } from "./support/rollingGroup";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
type Delivery = { text: string; envelope: string };
type Node = {
  name: string;
  id: string;
  device: Device;
  session: GroupEnvelopeSession;
  stats: FakeEnvelopeStats;
  forgotten: string[];
  delivered: Delivery[];
  unknown: string[];
  reseals: { from: string; envelope: string }[];
  /** Signatures by the member's certified group identity. */
  identitySigns: number;
  /** Control records this member read, and whether it accepted them. */
  read: { kind: string; from: string; ok: boolean }[];
  sent: { to: string; frame: DynamicFrame; wire: Uint8Array }[];
};

/** A, B and C; B coordinates. C is reachable from A only through B unless
 * `direct` adds the A–C link. Every record crosses the real wire encoding. */
// The SDK's timer audit fails a file that leaves a timer behind, and each
// session keeps opened content keys on a release timer until destroyed.
const sessions = new Set<GroupEnvelopeSession>();
async function network(direct = false) {
  const { devices, view } = await group(3);
  const [A, B, C] = devices.map((d) => d.card.identity);
  const links = new Set([`${A}|${B}`, `${B}|${C}`]);
  if (direct) links.add(`${A}|${C}`);
  const linked = (x: string, y: string) =>
    links.has(`${x}|${y}`) || links.has(`${y}|${x}`);
  const queue: { source: string; to: string; wire: Uint8Array }[] = [];
  const drop = {
    adverts: new Set<string>(),
    // Strip the certificate from the next record on these author>addressee pairs.
    certificates: new Set<string>(),
  };
  const nodes = new Map<string, Node>();
  const send = (source: string, to: string, frame: DynamicFrame) => {
    const pair = `${frame.from}>${frame.to}`;
    if (frame.notAfter !== undefined && drop.certificates.delete(pair)) {
      const { signature, body } = readControl(frame.bytes!)!;
      frame = { ...frame, bytes: packControl(signature, undefined, body) };
      delete frame.notAfter;
    }
    const wire = encodeGroupFrame(frame);
    nodes.get(source)!.sent.push({ to, frame, wire });
    if (
      frame.kind === "group-advert" &&
      drop.adverts.has(`${frame.from}>${frame.to}`)
    )
      return;
    queue.push({ source, to, wire });
  };
  const route = (self: string, to: string) =>
    linked(self, to)
      ? to
      : self !== B && linked(self, B) && linked(B, to)
        ? B
        : undefined;
  const make = async (device: Device, name: string) => {
    const id = device.card.identity;
    const stats = newFakeStats();
    const node: Node = {
      name,
      id,
      device,
      stats,
      forgotten: [],
      delivered: [],
      unknown: [],
      reseals: [],
      identitySigns: 0,
      read: [],
      sent: [],
      session: undefined as unknown as GroupEnvelopeSession,
    };
    node.session = await GroupEnvelopeSession.create(
      fakeGroupEnvelopeModule(stats),
      {
        self: id,
        anchor: view.anchor,
        signer: {
          identity: device.signer.identity,
          sign(bytes) {
            node.identitySigns++;
            return device.signer.sign(bytes);
          },
        },
        async send(to, frame) {
          const hop = route(id, to);
          if (!hop) throw Error("unreachable");
          send(id, hop, frame);
        },
        target: (peer) =>
          linked(id, peer) ? 7 : route(id, peer) ? 2 : undefined,
        member: (peer) => [A, B, C].includes(peer),
        forget: (peer) => node.forgotten.push(peer),
        stocked: () => {},
        reseal: (from, envelope) => node.reseals.push({ from, envelope }),
      },
    );
    sessions.add(node.session);
    nodes.set(id, node);
    return node;
  };
  const a = await make(devices[0], "A"),
    b = await make(devices[1], "B"),
    c = await make(devices[2], "C");
  async function handle(node: Node, source: string, f: DynamicFrame) {
    if (f.kind === "group-text") {
      // One part per recipient, each sealed for it alone: the coordinator
      // passes each target its own part and opens only its own.
      const parts = readParts(f, 3);
      if (node.id === B && source === f.author && Array.isArray(f.targets))
        for (const to of f.targets as string[]) {
          const name = (await node.session.digest(to)).hex;
          const part = parts.find((p) => p.to === name);
          if (part)
            send(
              B,
              to,
              packParts(
                {
                  kind: "group-text",
                  head: f.head,
                  epoch: f.epoch,
                  author: f.author,
                  index: f.index,
                },
                [part],
              ),
            );
        }
      const mine = parts.find((p) => p.to === node.session.self.hex);
      if (!mine) return;
      const plain = await node.session.open(
        f.author as string,
        mine.envelope,
        mine.capsule,
        f.index as number,
        mine.body,
      );
      if (plain === "unknown") {
        node.unknown.push(mine.envelope);
        await node.session.askReseal(f.author as string, mine.envelope);
        return;
      }
      node.delivered.push({
        text: decoder.decode(plain),
        envelope: mine.envelope,
      });
      return;
    }
    if (f.to !== node.id) {
      // The coordinator relays a member's own control record unchanged.
      if (node.id === B && source === f.from && linked(B, f.to as string))
        send(B, f.to as string, f);
      return;
    }
    if (source !== f.from && source !== B) return;
    node.read.push({
      kind: f.kind,
      from: f.from as string,
      ok: await node.session.receive(f),
    });
  }
  /** Deliver until nothing is in flight, including refills sent on open. */
  async function pump() {
    for (let idle = 0; idle < 5;) {
      const next = queue.shift();
      if (!next) {
        idle++;
        await new Promise((r) => setTimeout(r, 8));
        continue;
      }
      idle = 0;
      await handle(
        nodes.get(next.to)!,
        next.source,
        decodeGroupFrame(Uint8Array.from(next.wire)),
      );
    }
  }
  async function stockAll() {
    for (const node of [a, b, c])
      for (const peer of [A, B, C])
        if (peer !== node.id) await node.session.refresh(peer);
    await pump();
  }
  /** Seal for each of `to` alone and dispatch like the transport: direct
   * recipients get their own part; parts for members behind B travel in
   * one record to B, which forwards each target its own. */
  async function sendText(from: Node, to: string[], text: string) {
    const parts = new Map<string, SealedPart>();
    const starved: string[] = [];
    for (const id of to) {
      const one = await from.session.sealFor(id);
      if (!one) {
        starved.push(id);
        continue;
      }
      try {
        parts.set(id, {
          to: one.digest,
          envelope: one.envelope,
          capsule: one.capsule,
          body: await one.key.seal(0, encoder.encode(text)),
        });
      } finally {
        one.key.wipe();
      }
    }
    if (!parts.size) return { starved };
    await dispatch(from, parts);
    return { starved, parts, sealed: [...parts.values()][0] };
  }
  async function dispatch(from: Node, parts: ReadonlyMap<string, SealedPart>) {
    const header = {
      kind: "group-text" as const,
      head: view.head,
      epoch: view.epoch,
      author: from.id,
      index: 0,
    };
    const relayed = [...parts.keys()].filter((id) => !linked(from.id, id));
    for (const id of [...parts.keys()].filter((id) => linked(from.id, id))) {
      const forwarding = id === B ? relayed : [];
      send(
        from.id,
        id,
        packParts(
          { ...header, ...(forwarding.length && { targets: forwarding }) },
          [parts.get(id)!, ...forwarding.map((to) => parts.get(to)!)],
        ),
      );
    }
    if (relayed.length && !parts.has(B))
      send(
        from.id,
        B,
        packParts(
          { ...header, targets: relayed },
          relayed.map((to) => parts.get(to)!),
        ),
      );
  }
  return {
    a,
    b,
    c,
    ids: { A, B, C },
    anchor: view.anchor,
    queue,
    nodes,
    drop,
    pump,
    stockAll,
    sendText,
    dispatch,
    make,
  };
}
const contains = (haystack: Uint8Array, needle: Uint8Array) => {
  outer: for (let i = 0; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++)
      if (haystack[i + j] !== needle[j]) continue outer;
    return true;
  }
  return false;
};

afterEach(() => {
  setSystemTime();
  for (const session of sessions) session.destroy();
  sessions.clear();
});

describe("per-recipient group envelopes", () => {
  test("adverts are signed by the certified identity and keep the 7 and 2 targets", async () => {
    const net = await network();
    await net.stockAll();
    const { a, b, c, ids } = net;
    expect(await a.session.available(ids.B)).toBe(7);
    expect(await b.session.available(ids.A)).toBe(7);
    // A and C reach each other only through the coordinator.
    expect(await a.session.available(ids.C)).toBe(2);
    expect(await c.session.available(ids.A)).toBe(2);
    expect(a.stats.verifyCalls).toBe(a.stats.accepted);
    // The coordinator relayed both of those adverts and holds none of them.
    const relayed = b.sent.filter((s) => s.frame.kind === "group-advert");
    expect(
      relayed.some((s) => s.frame.from === ids.C && s.frame.to === ids.A),
    ).toBe(true);
    expect(await b.session.available(ids.C)).toBe(7);
  });

  test("a coordinator that is not a recipient forwards no plaintext and cannot open the envelope", async () => {
    const net = await network();
    await net.stockAll();
    const { a, b, c, ids } = net;
    const secret = "only for C: the gate code is 4417";
    const { sealed } = await net.sendText(a, [ids.C], secret);
    await net.pump();
    expect(c.delivered).toEqual([{ text: secret, envelope: sealed!.envelope }]);
    expect(b.delivered).toEqual([]);
    const plain = encoder.encode(secret);
    const carried = [
      ...a.sent.filter((s) => s.to === ids.B),
      ...b.sent.filter((s) => s.to === ids.C),
    ].filter((s) => s.frame.kind === "group-text");
    expect(carried.length).toBe(2);
    for (const { wire } of carried) expect(contains(wire, plain)).toBe(false);
    // The forwarded record carries exactly C's part: its capsule and body.
    const forwarded = b.sent.find((s) => s.frame.kind === "group-text")!;
    const parts = readParts(
      decodeGroupFrame(forwarded.wire as Uint8Array<ArrayBuffer>),
      3,
    );
    expect(parts.map((p) => p.to)).toEqual([
      (await c.session.digest(ids.C)).hex,
    ]);
    // B holds no part of its own and cannot open C's.
    const attempt = await b.session
      .open(ids.A, sealed!.envelope, parts[0].capsule, 0, parts[0].body)
      .catch(() => "refused");
    expect(attempt === "unknown" || attempt === "refused").toBe(true);
  });

  test("a coordinator that is a recipient opens only its own capsule and forwards exactly one per target", async () => {
    const net = await network();
    await net.stockAll();
    const { a, b, c, ids } = net;
    await net.sendText(a, [ids.B, ids.C], "to everyone");
    await net.pump();
    expect(b.delivered.map((d) => d.text)).toEqual(["to everyone"]);
    expect(c.delivered.map((d) => d.text)).toEqual(["to everyone"]);
    const toB = a.sent.find((s) => s.frame.kind === "group-text")!;
    const incoming = decodeGroupFrame(toB.wire as Uint8Array<ArrayBuffer>);
    expect(incoming.targets).toEqual([ids.C]);
    // One reader per ciphertext: B's part and C's part are two envelopes,
    // two capsules and two bodies, never one body for both.
    const both = readParts(incoming, 3);
    expect(both.length).toBe(2);
    expect(new Set(both.map((p) => p.envelope)).size).toBe(2);
    expect(Buffer.from(both[0].body).equals(Buffer.from(both[1].body))).toBe(
      false,
    );
    const forwarded = b.sent.filter((s) => s.frame.kind === "group-text");
    expect(forwarded.length).toBe(1);
    const out = decodeGroupFrame(forwarded[0].wire as Uint8Array<ArrayBuffer>);
    expect(out.targets).toBeUndefined();
    expect(readParts(out, 3).length).toBe(1);
    expect(contains(forwarded[0].wire, encoder.encode("to everyone"))).toBe(
      false,
    );
  });

  test("twenty quick sends each wait at most for one refill", async () => {
    const net = await network();
    await net.stockAll();
    const { a, b, ids } = net;
    let waits = 0;
    for (let i = 0; i < 20; i++) {
      let sent = await net.sendText(a, [ids.B], "quick " + i);
      if (sent.starved.length) {
        waits++;
        // One round of deliveries brings the refill B sends while opening.
        await net.pump();
        sent = await net.sendText(a, [ids.B], "quick " + i);
      }
      expect(sent.starved).toEqual([]);
      if (i % 3 === 2) await net.pump();
    }
    await net.pump();
    expect(b.delivered.map((d) => d.text)).toEqual(
      Array.from({ length: 20 }, (_, i) => "quick " + i),
    );
    expect(waits).toBeLessThanOrEqual(3);
    // Every prekey opened once. A asked early, at its low-water mark, never
    // from an empty pool, and B never reset the pair.
    expect(b.stats.opened).toBe(20);
    const requests = a.sent.filter(
      (s) => s.frame.kind === "group-advert-request",
    );
    expect(requests.length).toBeGreaterThan(0);
    expect(
      requests.every(
        (s) =>
          (s.frame as unknown as { held: number }).held > 0 &&
          s.frame.to === ids.B,
      ),
    ).toBe(true);
    expect(b.forgotten).toEqual([]);
  });

  test("a sender asks for prekeys at its low-water mark, before its pool runs out", async () => {
    const net = await network();
    await net.stockAll();
    const { a, b, ids } = net;
    setSystemTime(Date.now());
    for (let i = 0; i < 3; i++) await net.sendText(a, [ids.B], "early " + i);
    expect(
      a.sent.filter((s) => s.frame.kind === "group-advert-request"),
    ).toEqual([]);
    // Half of the target of 7, with no wait for a starvation window.
    await net.sendText(a, [ids.B], "early 3");
    expect(await a.session.available(ids.B)).toBe(3);
    const asked = () =>
      a.sent
        .filter((s) => s.frame.kind === "group-advert-request")
        .map((s) => (s.frame as unknown as { held: number }).held);
    for (let i = 0; i < 50 && !asked().length; i++)
      await new Promise((r) => setTimeout(r, 5));
    expect(asked()).toEqual([3]);
    await net.pump();
    // B keeps the pair: A still held stock, and the refill follows the opens.
    expect(b.forgotten).toEqual([]);
    expect(b.delivered.map((d) => d.text)).toEqual(
      Array.from({ length: 4 }, (_, i) => "early " + i),
    );
    expect(await a.session.available(ids.B)).toBe(7);
  });

  test("a recipient reload leads to an authenticated re-seal and one delivery", async () => {
    const net = await network();
    await net.stockAll();
    const { a, ids } = net;
    // A seals for C, but C reloads before the envelope arrives.
    const first = await net.sendText(a, [ids.C], "across a reload");
    const lost = net.nodes.get(ids.C)!;
    lost.session.destroy();
    const reloaded = await net.make(lost.device, "C again");
    await net.pump();
    expect(reloaded.unknown).toEqual([first.sealed!.envelope]);
    expect(reloaded.delivered).toEqual([]);
    // The request reached A through B, signed by C's certified identity.
    expect(a.reseals).toEqual([
      { from: ids.C, envelope: first.sealed!.envelope },
    ]);
    // C's new instance advertises; A forgets what it sealed for C's old one.
    await reloaded.session.refresh(ids.A);
    await reloaded.session.refresh(ids.B);
    await net.pump();
    expect(a.forgotten).toContain(ids.C);
    expect(await a.session.available(ids.C)).toBe(2);
    const again = await net.sendText(a, [ids.C], "across a reload");
    await net.pump();
    expect(reloaded.delivered).toEqual([
      { text: "across a reload", envelope: again.sealed!.envelope },
    ]);
    // Resending the old envelope cannot deliver a second copy.
    await net.dispatch(a, first.parts!);
    await net.pump();
    expect(reloaded.delivered.length).toBe(1);
    // A replayed re-seal request changes nothing.
    const request = reloaded.sent.find((s) => s.frame.kind === "group-reseal")!;
    expect(
      await a.session.receive(decodeGroupFrame(Uint8Array.from(request.wire))),
    ).toBe(false);
    expect(a.reseals.length).toBe(1);
  });

  test("a relay cannot alter, redirect or replay an advertisement", async () => {
    const net = await network();
    await net.stockAll();
    const { a, b, c, ids } = net;
    const advert = c.sent.find(
      (s) => s.frame.kind === "group-advert" && s.frame.to === ids.A,
    )!;
    const before = await a.session.available(ids.C);
    // Tampered body, forwarded by B.
    const tampered = decodeGroupFrame(Uint8Array.from(advert.wire));
    tampered.bytes![300] ^= 1;
    await a.session.receive(tampered);
    // The same batch presented as addressed to B.
    await b.session.receive({
      ...decodeGroupFrame(advert.wire as Uint8Array<ArrayBuffer>),
      to: ids.B,
    });
    // A replay of the batch A already holds.
    await a.session.receive(
      decodeGroupFrame(advert.wire as Uint8Array<ArrayBuffer>),
    );
    expect(await a.session.available(ids.C)).toBe(before);
    expect(await b.session.available(ids.C)).toBe(7);
    expect(a.stats.accepted).toBeGreaterThan(0);
  });

  test("a lost refill leads to a stock request and a reset of that pair only", async () => {
    const net = await network(true);
    await net.stockAll();
    const { a, b, ids } = net;
    let now = Date.now();
    setSystemTime(now);
    net.drop.adverts.add(`${ids.B}>${ids.A}`);
    for (let i = 0; i < 7; i++) await net.sendText(a, [ids.B], "drain " + i);
    await net.pump();
    expect(await a.session.available(ids.B)).toBe(0);
    // A starves; after the refill window it asks B. B tops the pool up to
    // its target, and that batch is lost as well.
    expect((await net.sendText(a, [ids.B], "blocked")).starved).toEqual([
      ids.B,
    ]);
    setSystemTime((now += 3000));
    await net.sendText(a, [ids.B], "blocked");
    await net.pump();
    expect(await a.session.available(ids.B)).toBe(0);
    expect(b.forgotten).toEqual([]);
    net.drop.adverts.clear();
    // B now counts a full pool at A while A holds none. B resets the pair
    // only once nothing from A opened for a while.
    setSystemTime((now += 4100));
    await net.sendText(a, [ids.B], "blocked");
    await net.pump();
    expect(b.forgotten).toEqual([]);
    setSystemTime(now + 4100);
    await net.sendText(a, [ids.B], "blocked");
    await net.pump();
    expect(b.forgotten).toContain(ids.A);
    expect(a.forgotten).toContain(ids.B);
    expect(await a.session.available(ids.B)).toBe(7);
    expect(await b.session.available(ids.A)).toBe(7);
    const sent = await net.sendText(a, [ids.B], "after reset");
    await net.sendText(b, [ids.A], "and back");
    await net.pump();
    expect(b.delivered.at(-1)).toEqual({
      text: "after reset",
      envelope: sent.sealed!.envelope,
    });
    expect(a.delivered.at(-1)?.text).toBe("and back");
    // C's pools were not touched.
    expect(await a.session.available(ids.C)).toBe(7);
  });
});

describe("the test envelope implementation", () => {
  test("prekeys are single use and a content key is bound to its index and ID", async () => {
    const net = await network(true);
    await net.stockAll();
    const { a, b, ids } = net;
    const { sealed } = await net.sendText(a, [ids.B], "once");
    await net.pump();
    expect(b.delivered.map((d) => d.text)).toEqual(["once"]);
    const toB = a.sent.find((s) => s.frame.kind === "group-text")!;
    const part = readParts(
      decodeGroupFrame(toB.wire as Uint8Array<ArrayBuffer>),
      3,
    ).find((p) => p.to === b.session.self.hex)!;
    const parts = { body: part.body };
    const capsule = part.capsule;
    // A retry of the same envelope opens from the cache.
    expect(
      decoder.decode(
        (await b.session.open(
          ids.A,
          sealed!.envelope,
          capsule,
          0,
          parts.body,
        )) as Uint8Array,
      ),
    ).toBe("once");
    // Another index or a forged ID does not open the body.
    await expect(
      b.session.open(ids.A, sealed!.envelope, capsule, 1, parts.body),
    ).rejects.toThrow();
    const forged = "ab".repeat(64);
    expect(await b.session.open(ids.A, forged, capsule, 0, parts.body)).toBe(
      "unknown",
    );
    expect(b.stats.opened).toBe(1);
  });
});

describe("signed envelope control records", () => {
  const later = (ms: number) =>
    (Date.now() + ms).toString(16).padStart(12, "0") + "00".repeat(8);
  const frames = (node: Node, kind: string, to?: string) =>
    node.sent
      .filter((s) => s.frame.kind === kind && (!to || s.frame.to === to))
      .map((s) => decodeGroupFrame(Uint8Array.from(s.wire)));
  /** A fresh delegated ML-DSA-65 key, certified by `certifier` for `member`. */
  async function delegate(
    certifier: Device,
    member: string,
    anchor: string,
    policy: string,
    instance: string,
    notAfter = instanceTime(instance) + INSTANCE_LIFETIME_MS,
  ) {
    const contact = await generateContactSigningKey(
      "ML-DSA-65",
      await nativeContactProvider(),
    );
    const signer = await createRollingSigner({ contact });
    const certificate: EnvelopeKeyCertificate = {
      notAfter,
      signature: await certifier.signer.sign(
        envelopeKeyBytes(
          anchor,
          policy,
          member,
          instance,
          signer.identity,
          notAfter,
        ),
      ),
    };
    return { signer, certificate };
  }
  async function record(
    anchor: string,
    policy: string,
    key: Awaited<ReturnType<typeof delegate>>,
    control: Omit<EnvelopeControl, "key">,
    // null sends the record without any certificate.
    certificate: EnvelopeKeyCertificate | null = key.certificate,
    body?: Uint8Array<ArrayBuffer>,
  ): Promise<DynamicFrame> {
    const signed = { ...control, key: key.signer.identity };
    return {
      ...signed,
      ...(certificate && { notAfter: certificate.notAfter }),
      bytes: packControl(
        await key.signer.sign(
          await envelopeControlBytes(anchor, policy, signed, body),
        ),
        certificate?.signature,
        body,
      ),
    };
  }

  test("a relay that rewrites a forwarded advertisement or swaps its certificate changes no pair state", async () => {
    const net = await network();
    await net.stockAll();
    const { a, b, c, ids } = net;
    const genuine = frames(c, "group-advert", ids.A)[0];
    expect(genuine.notAfter).toBeDefined();
    const parts = readControl(genuine.bytes!)!;
    const other = readControl(frames(b, "group-advert", ids.A)[0].bytes!)!;
    const otherBody = readControl(
      frames(c, "group-advert", ids.B)[0].bytes!,
    )!.body;
    const stock = await a.session.available(ids.C);
    const accepted = a.stats.accepted;
    const rewritten = [
      { ...genuine, instance: later(1000) },
      { ...genuine, reset: true, peer: a.session.instance },
      { ...genuine, peer: "" },
      { ...genuine, seq: (genuine.seq as number) + 100 },
      {
        ...genuine,
        bytes: packControl(parts.signature, parts.certificate, otherBody),
      },
      {
        ...genuine,
        notAfter: frames(b, "group-advert", ids.A)[0].notAfter,
        bytes: packControl(parts.signature, other.certificate, parts.body),
      },
      { ...genuine, key: frames(b, "group-advert", ids.A)[0].key },
    ];
    for (const frame of rewritten)
      expect(await a.session.receive(frame)).toBe(false);
    // Redirected to the relay itself.
    expect(await b.session.receive({ ...genuine, to: ids.B })).toBe(false);
    expect(a.forgotten).toEqual([]);
    expect(b.forgotten).toEqual([]);
    expect(a.stats.accepted).toBe(accepted);
    expect(await a.session.available(ids.C)).toBe(stock);
    // The member's own next record still counts: nothing moved its instance.
    for (let i = 0; i < 2; i++) await net.sendText(a, [ids.C], "drain " + i);
    await net.pump();
    expect(await a.session.available(ids.C)).toBe(2);
    expect(a.forgotten).toEqual([]);
  });

  test("a relay that rewrites a stock request is refused, and a replayed request changes nothing", async () => {
    const net = await network();
    await net.stockAll();
    const { a, c, ids } = net;
    const now = Date.now();
    setSystemTime(now);
    // Two envelopes to C empty A's pool; C's refills are held back.
    net.drop.adverts.add(`${ids.C}>${ids.A}`);
    for (let i = 0; i < 2; i++) await net.sendText(a, [ids.C], "use " + i);
    await net.pump();
    net.drop.adverts.clear();
    expect((await net.sendText(a, [ids.C], "wait")).starved).toEqual([ids.C]);
    setSystemTime(now + 3000);
    await net.sendText(a, [ids.C], "wait");
    const empty = () =>
      frames(a, "group-advert-request").find((f) => f.held === 0);
    for (let i = 0; i < 50 && !empty(); i++)
      await new Promise((r) => setTimeout(r, 5));
    const request = empty()!;
    expect(request.held).toBe(0);
    const sentBefore = c.sent.length;
    for (const frame of [
      { ...request, instance: later(1000) },
      { ...request, held: 7 },
      { ...request, to: ids.B },
      { ...request, peer: "" },
    ])
      expect(await c.session.receive(frame)).toBe(false);
    // At most a request for a certificate leaves C; no stock answer.
    expect(
      c.sent
        .slice(sentBefore)
        .every((s) => s.frame.kind === "group-envelope-key-request"),
    ).toBe(true);
    expect(c.forgotten).toEqual([]);
    // The genuine request is read once; its replay is ignored.
    await new Promise((r) => setTimeout(r, 20));
    expect(await c.session.receive(request)).toBe(true);
    const answered = c.sent.length;
    expect(await c.session.receive(request)).toBe(false);
    expect(c.sent.length).toBe(answered);
  });

  test("a replayed older signed record changes nothing, including a reset, even after the member was dropped", async () => {
    const net = await network(true);
    await net.stockAll();
    const { a, b, ids } = net;
    const first = frames(b, "group-advert", ids.A)[0];
    expect(await a.session.receive(first)).toBe(false);
    // Force a reset of the A–B pair, then replay the reset advertisement.
    let now = Date.now();
    setSystemTime(now);
    net.drop.adverts.add(`${ids.B}>${ids.A}`);
    for (let i = 0; i < 7; i++) await net.sendText(a, [ids.B], "drain " + i);
    await net.pump();
    await net.sendText(a, [ids.B], "blocked");
    setSystemTime((now += 3000));
    await net.sendText(a, [ids.B], "blocked");
    await net.pump();
    net.drop.adverts.clear();
    setSystemTime((now += 4100));
    await net.sendText(a, [ids.B], "blocked");
    await net.pump();
    setSystemTime(now + 4100);
    await net.sendText(a, [ids.B], "blocked");
    await net.pump();
    const reset = frames(b, "group-advert", ids.A).find((f) => f.reset);
    expect(reset).toBeDefined();
    expect(a.forgotten).toEqual([ids.B]);
    const stock = await a.session.available(ids.B);
    expect(await a.session.receive(reset!)).toBe(false);
    expect(a.forgotten).toEqual([ids.B]);
    expect(await a.session.available(ids.B)).toBe(stock);
    // A drops B. B's earlier advertisements, stock answers and reset still
    // cannot be replayed: the high-water marks outlive the drop.
    await a.session.dropPeer(ids.B);
    const sent = a.sent.length;
    for (const frame of frames(b, "group-advert", ids.A))
      expect(await a.session.receive(frame)).toBe(false);
    for (const frame of frames(a, "group-advert-request", ids.B))
      expect(await b.session.receive(frame)).toBe(false);
    await b.session.dropPeer(ids.A);
    for (const frame of frames(a, "group-advert-request", ids.B))
      expect(await b.session.receive(frame)).toBe(false);
    expect(await a.session.available(ids.B)).toBe(0);
    expect(a.forgotten).toEqual([ids.B]);
    expect(b.forgotten).toEqual([ids.A]);
    expect(a.sent.length).toBe(sent);
  });

  test("forged, expired and mismatched certificates are refused before any state changes", async () => {
    const net = await network();
    await net.stockAll();
    const { a, b, c, ids, anchor } = net;
    const policy = a.session.policy;
    // Every forged record claims a newer instance of C than the genuine one
    // that follows, so an accepted forgery would block the genuine record.
    const forgedInstance = later(2000),
      genuineInstance = later(1000);
    const base = {
      kind: "group-advert-request" as const,
      from: ids.C,
      to: ids.A,
      instance: forgedInstance,
      peer: a.session.instance,
      seq: 1,
      held: 0,
    };
    const byB = await delegate(b.device, ids.C, anchor, policy, forgedInstance);
    const expired = await delegate(
      c.device,
      ids.C,
      anchor,
      policy,
      forgedInstance,
      Date.now() - 1,
    );
    const tooLong = await delegate(
      c.device,
      ids.C,
      anchor,
      policy,
      forgedInstance,
      instanceTime(forgedInstance) + INSTANCE_LIFETIME_MS + 1,
    );
    const otherInstance = await delegate(
      c.device,
      ids.C,
      anchor,
      policy,
      later(3000),
    );
    const otherAnchor = await delegate(
      c.device,
      ids.C,
      "ab".repeat(64),
      policy,
      forgedInstance,
    );
    const forB = await delegate(
      c.device,
      ids.B,
      anchor,
      policy,
      forgedInstance,
    );
    const valid = await delegate(
      c.device,
      ids.C,
      anchor,
      policy,
      forgedInstance,
    );
    const uncertified = await delegate(
      c.device,
      ids.C,
      anchor,
      policy,
      forgedInstance,
    );
    const sent = a.sent.length;
    const forged = [
      await record(anchor, policy, byB, base),
      await record(anchor, policy, expired, base),
      await record(anchor, policy, tooLong, base),
      await record(anchor, policy, otherInstance, base),
      await record(anchor, policy, otherAnchor, base),
      await record(anchor, policy, forB, base),
      // Signed by a key whose certificate names another key.
      await record(anchor, policy, uncertified, base, valid.certificate),
      // Signed by a key with no certificate at all.
      await record(anchor, policy, uncertified, base, null),
      // A certificate for a key far in the future.
      await record(
        anchor,
        policy,
        await delegate(c.device, ids.C, anchor, policy, later(10 * 60_000)),
        { ...base, instance: later(10 * 60_000) },
      ),
    ];
    const results = [];
    for (const frame of forged) results.push(await a.session.receive(frame));
    expect(results).toEqual(forged.map(() => false));
    expect(a.forgotten).toEqual([]);
    expect(await a.session.available(ids.C)).toBe(2);
    // Only key requests may leave A; no pool or stock answer changed.
    expect(
      a.sent
        .slice(sent)
        .every((s) => s.frame.kind === "group-envelope-key-request"),
    ).toBe(true);
    // C's genuinely certified new instance is still read as a reload.
    const genuine = await delegate(
      c.device,
      ids.C,
      anchor,
      policy,
      genuineInstance,
    );
    expect(
      await a.session.receive(
        await record(anchor, policy, genuine, {
          ...base,
          instance: genuineInstance,
        }),
      ),
    ).toBe(true);
    expect(a.forgotten).toEqual([ids.C]);
  });

  test("records addressed to this browser's previous instance change nothing and get no answer", async () => {
    const net = await network();
    await net.stockAll();
    const { a, c, ids, anchor } = net;
    const policy = a.session.policy;
    const previous = a.session.instance;
    a.session.destroy();
    const reloaded = await net.make(a.device, "A again");
    const instance = later(1000);
    const key = await delegate(c.device, ids.C, anchor, policy, instance);
    const request = {
      kind: "group-advert-request" as const,
      from: ids.C,
      to: ids.A,
      instance,
      peer: previous,
      seq: 5,
      held: 0,
    };
    const advert = frames(c, "group-advert", ids.A)[0];
    const toPrevious = [
      await record(anchor, policy, key, request),
      await record(
        anchor,
        policy,
        key,
        {
          kind: "group-advert",
          from: ids.C,
          to: ids.A,
          instance,
          peer: previous,
          seq: 6,
        },
        key.certificate,
        readControl(advert.bytes!)!.body as Uint8Array<ArrayBuffer>,
      ),
      await record(anchor, policy, key, {
        kind: "group-reseal",
        from: ids.C,
        to: ids.A,
        instance,
        peer: previous,
        seq: 7,
        envelope: "cd".repeat(64),
      }),
    ];
    for (const frame of toPrevious)
      expect(await reloaded.session.receive(frame)).toBe(false);
    expect(reloaded.sent).toEqual([]);
    expect(reloaded.forgotten).toEqual([]);
    expect(reloaded.reseals).toEqual([]);
    expect(await reloaded.session.available(ids.C)).toBe(0);
    // Nothing advanced: a later record of the same instance, addressed to the
    // current instance, with a lower sequence number is still read.
    expect(
      await reloaded.session.receive(
        await record(anchor, policy, key, {
          ...request,
          peer: reloaded.session.instance,
          seq: 2,
        }),
      ),
    ).toBe(true);
  });

  test("a refill after the first costs no signature by the member's group identity", async () => {
    const net = await network(true);
    await net.stockAll();
    const { a, b, ids } = net;
    // One certificate per instance, nothing else.
    for (const node of [a, b, net.c]) expect(node.identitySigns).toBe(1);
    const adverts = b.stats.adverts;
    for (let i = 0; i < 12; i++) {
      await net.sendText(a, [ids.B], "refill " + i);
      await net.pump();
    }
    expect(b.delivered.length).toBe(12);
    expect(b.stats.adverts).toBeGreaterThan(adverts);
    for (const node of [a, b, net.c]) expect(node.identitySigns).toBe(1);
  });
});

describe("a certificate lost on the way", () => {
  test("the addressee asks for the key and then reads the member's records", async () => {
    const net = await network();
    const { a, c, ids } = net;
    net.drop.certificates.add(`${ids.C}>${ids.A}`);
    await net.stockAll();
    // C's first advertisement lost its certificate: A refused it and asked.
    expect(
      a.read.find((r) => r.kind === "group-advert" && r.from === ids.C)?.ok,
    ).toBe(false);
    expect(
      a.sent.some((s) => s.frame.kind === "group-envelope-key-request"),
    ).toBe(true);
    expect(
      a.read.find((r) => r.kind === "group-envelope-key" && r.from === ids.C)
        ?.ok,
    ).toBe(true);
    // C's later records carry no certificate and are read with the key:
    // C empties its pool of A's prekeys and asks A for more.
    const now = Date.now();
    setSystemTime(now);
    for (let i = 0; i < 2; i++) await net.sendText(c, [ids.A], "to A " + i);
    expect((await net.sendText(c, [ids.A], "to A 2")).starved).toEqual([ids.A]);
    setSystemTime(now + 3000);
    // Strip the certificate again: A now reads C's record with the key alone.
    net.drop.certificates.add(`${ids.C}>${ids.A}`);
    await net.sendText(c, [ids.A], "to A 2");
    const asked = () =>
      c.sent.find(
        (s) =>
          s.frame.kind === "group-advert-request" &&
          (s.frame as unknown as { held: number }).held === 0,
      );
    for (let i = 0; i < 50 && !asked(); i++)
      await new Promise((r) => setTimeout(r, 5));
    await net.pump();
    expect(
      decodeGroupFrame(Uint8Array.from(asked()!.wire)).notAfter,
    ).toBeUndefined();
    expect(
      a.read
        .filter((r) => r.kind === "group-advert-request" && r.from === ids.C)
        .every((r) => r.ok),
    ).toBe(true);
    expect(a.delivered.map((d) => d.text)).toEqual(["to A 0", "to A 1"]);
  });
});

describe("a member whose first records were lost", () => {
  test("asks the peer to name its instance, then recovers its pool", async () => {
    const net = await network();
    const { a, c, ids } = net;
    // C's first advertisement to A never arrives, so A never learns C's
    // instance and holds none of C's prekeys.
    net.drop.adverts.add(`${ids.C}>${ids.A}`);
    await net.stockAll();
    net.drop.adverts.clear();
    expect(await a.session.available(ids.C)).toBe(0);
    let now = Date.now();
    setSystemTime(now);
    expect((await net.sendText(a, [ids.C], "late")).starved).toEqual([ids.C]);
    setSystemTime((now += 3000));
    await net.sendText(a, [ids.C], "late");
    await net.pump();
    // A could not address a stock request, so it asked C to name itself.
    expect(
      a.sent.some(
        (s) =>
          s.frame.kind === "group-envelope-key-request" && s.frame.peer === "",
      ),
    ).toBe(true);
    expect(
      a.read.find((r) => r.kind === "group-envelope-key" && r.from === ids.C)
        ?.ok,
    ).toBe(true);
    // Now its stock request names C's instance; C resets the pair.
    setSystemTime(now + 9000);
    await net.sendText(a, [ids.C], "late");
    await net.pump();
    expect(await a.session.available(ids.C)).toBe(2);
    const sent = await net.sendText(a, [ids.C], "after recovery");
    await net.pump();
    expect(c.delivered.at(-1)).toEqual({
      text: "after recovery",
      envelope: sent.sealed!.envelope,
    });
  });
});
