import { describe, expect, test } from "bun:test";
import { privateTransport, openGateway, idleCover } from "../src/routing";
import { encode, random, SWARM_PATH } from "../src/wire";
import { pieceQueue } from "../src/limits";
import type { Transport } from "../src/client";

describe("private transfer observers", () => {
  test("a cold join, pickup and retry expose only the next hop to each relay", async () => {
    const middle = await openGateway(random(64));
    const exit = await openGateway(random(64));
    const hops = [
      { gateway: "https://middle.example", key: middle.key },
      { gateway: "https://exit.example", key: exit.key },
    ];
    const routes = ["https://first.example", "https://second.example"].map(
      (origin) => ({
        forwarder: { origin, admission: encode(random(32)), alias: "swarm" },
        hops,
      }),
    );
    const object = encode(random(16)),
      reader = encode(random(32));
    const sensitive = [
      reader,
      object,
      "private-file.txt",
      "storage.example",
      "box.example",
    ];
    const ciphertexts: Uint8Array[] = [],
      grants = new Map<string, number>();
    const finalRequests: { url: string; auth: string | null }[] = [];
    let cut = false,
      failAll = false;
    const fetchOuter: Transport = async (req) => {
      const url = new URL(req.url);
      expect(routes.some((r) => r.forwarder.origin === url.origin)).toBe(true);
      expect(req.headers.has("x-forwarded-for")).toBe(false);
      expect(req.headers.has("referer")).toBe(false);
      if (url.pathname === SWARM_PATH + "/grant") {
        grants.set(url.origin, (grants.get(url.origin) ?? 0) + 1);
        return Response.json({
          token: encode(random(32)),
          expires: Date.now() + 60000,
        });
      }
      expect(url.pathname).toBe(SWARM_PATH + "/forward/swarm");
      expect(req.method).toBe("POST");
      expect(req.headers.get("authorization")).not.toContain(reader);
      const opaque = new Uint8Array(await req.arrayBuffer());
      ciphertexts.push(opaque);
      for (const value of sensitive)
        expect(Buffer.from(opaque).includes(value)).toBe(false);
      if (failAll || (cut && url.origin === routes[0].forwarder.origin))
        return new Response(null, { status: 503 });
      const outer = await middle.gateway.decapsulateRequest(
        new Request(hops[0].gateway + SWARM_PATH + "/gateway", {
          method: "POST",
          headers: { "content-type": "message/ohttp-req" },
          body: opaque,
        }),
      );
      expect(outer.request.url).toBe(hops[1].gateway + SWARM_PATH + "/gateway");
      expect(outer.request.headers.has("authorization")).toBe(false);
      for (const value of sensitive)
        expect(
          Buffer.from(await outer.request.clone().arrayBuffer()).includes(
            value,
          ),
        ).toBe(false);
      const inner = await exit.gateway.decapsulateRequest(outer.request);
      expect(inner.request.headers.has("x-forwarded-for")).toBe(false);
      finalRequests.push({
        url: inner.request.url,
        auth: inner.request.headers.get("authorization"),
      });
      return outer.context.encapsulateResponse(
        await inner.context.encapsulateResponse(new Response("ok")),
      );
    };
    const send = privateTransport(routes, fetchOuter);
    const box = "https://box.example" + SWARM_PATH + "/box/" + object;
    const piece =
      "https://storage.example" + SWARM_PATH + "/piece/" + object + "/0/1";
    const pickup = () =>
      send(
        new Request(piece, { headers: { authorization: "Bearer " + reader } }),
      );
    expect(await (await send(new Request(box))).text()).toBe("ok");
    await Promise.all([pickup(), pickup()]);
    expect(grants.get(routes[0].forwarder.origin)).toBe(1);
    expect(ciphertexts[1].length).toBe(ciphertexts[2].length);
    expect(ciphertexts[1]).not.toEqual(ciphertexts[2]);
    cut = true;
    expect(await (await pickup()).text()).toBe("ok");
    expect(grants.get(routes[1].forwarder.origin)).toBe(1);
    expect(finalRequests.map((r) => r.url)).toEqual([box, piece, piece, piece]);
    expect(
      finalRequests.slice(1).every((r) => r.auth === "Bearer " + reader),
    ).toBe(true);
    failAll = true;
    await expect(pickup()).rejects.toThrow("unavailable");
    expect(finalRequests).toHaveLength(4);
  });

  test("idle cover waits for a quiet private route and stops at the volunteered budget", async () => {
    let calls = 0,
      idle = false;
    const send = Object.assign(
      async (request: Request) => {
        expect(new URL(request.url).pathname).toBe(SWARM_PATH + "/cover");
        calls++;
        return new Response(null, { status: 204 });
      },
      { idleFor: () => idle },
    );
    const spent: number[] = [];
    const budget = 3 * (4096 + 512) + 4096;
    const stop = idleCover(
      send,
      "https://box.example",
      budget,
      (n) => spent.push(n),
      100,
    );
    const stopZero = idleCover(
      send,
      "https://box.example",
      0,
      () => {
        throw Error("zero budget spent");
      },
      100,
    );
    try {
      await Bun.sleep(125);
      expect(calls).toBe(0);
      idle = true;
      await Bun.sleep(320);
      expect(calls).toBe(1);
      expect(spent).toEqual([budget]);
    } finally {
      stop();
      stopZero();
    }
  });

  test("piece concurrency covers helper and operator work sharing one member budget", async () => {
    const queue = pieceQueue(2);
    let active = 0,
      peak = 0;
    const tasks = Array.from({ length: 7 }, () =>
      queue(1000, undefined, async () => {
        active++;
        peak = Math.max(peak, active);
        try {
          await Bun.sleep(5);
        } finally {
          active--;
        }
      }),
    );
    await Promise.all(tasks);
    expect(peak).toBe(2);
    await expect(
      queue(1, AbortSignal.abort(), async () => 1),
    ).rejects.toBeDefined();
    expect(() => pieceQueue(0)).toThrow();
  });
});
