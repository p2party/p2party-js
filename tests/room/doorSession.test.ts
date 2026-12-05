import { wasmBinary } from "./support/environment";
import { describe, expect, test } from "bun:test";
import * as session from "../../src/session";
import { DoorKnockEnded } from "../../src/room/doorSignaling";
import {
  DoorHandshakeFailed,
  DoorRefusals,
  holdDoorSession,
  openDoorSession,
} from "../../src/room/doorSession";
import { knockPair } from "./support/doorFakes";

const pin = crypto.getRandomValues(new Uint8Array(32));
const key = () => crypto.getRandomValues(new Uint8Array(32));
const origin = "https://signal.example";
/** The SDK, counting the PIN handshakes it starts. */
function countingSdk() {
  const counted = { handshakes: 0 };
  const sdk = {
    ...session,
    createSession: (...args: Parameters<typeof session.createSession>) => {
      counted.handshakes++;
      return session.createSession(...args);
    },
  };
  return { sdk, counted };
}
const options = (sdk = session, guess = pin) => ({
  sdk,
  wasmBinary,
  origin,
  pin: guess,
  signalingKey: key(),
});

describe("the door's PIN session", () => {
  test("the right PIN opens a session that carries messages both ways", async () => {
    const { arrival, holder, accepted, knockId } = knockPair();
    const refusals = new DoorRefusals();
    const [a, h] = await Promise.all([
      openDoorSession(arrival, options()),
      holdDoorSession(holder, { ...options(), refusals }),
    ]);
    expect(h).toBeDefined();
    expect(accepted).toEqual([knockId]);
    expect(Buffer.from(a.binding)).toEqual(Buffer.from(h!.binding));
    await a.send({ t: "request", kind: "join" });
    expect(await h!.receive()).toEqual({ t: "request", kind: "join" });
    await h!.send({ t: "carry", d: "AQ" });
    expect(await a.receive()).toEqual({ t: "carry", d: "AQ" });
    // A confirmed PIN gives its place in the window back.
    expect(refusals.busy).toBe(false);
    await Promise.all([a.destroy(), h!.destroy()]);
  });

  test("a wrong PIN ends the knock as refused and counts against the door", async () => {
    const { arrival, holder, accepted } = knockPair();
    const refusals = new DoorRefusals(1);
    const [a, h] = await Promise.allSettled([
      openDoorSession(arrival, options(session, key())).then(async (c) => {
        await c.receive();
      }),
      holdDoorSession(holder, { ...options(), refusals }),
    ]);
    expect(h).toEqual({ status: "fulfilled", value: undefined });
    // The arrival learns it from its own key confirmation, or from the
    // holder's refusal, whichever comes first.
    expect(a.status).toBe("rejected");
    const reason = (a as PromiseRejectedResult).reason as Error;
    expect(
      reason instanceof DoorHandshakeFailed ||
        (reason instanceof DoorKnockEnded && reason.reason === "refused"),
    ).toBe(true);
    expect(accepted).toEqual([]);
    expect(refusals.busy).toBe(true);
  });

  test("an arrival that abandons mid-handshake uses up a guess like a wrong PIN", async () => {
    let now = 1_000_000;
    const refusals = new DoorRefusals(3, 300_000, () => now);
    for (let i = 0; i < 3; i++) {
      const { arrival, holder } = knockPair();
      const held = holdDoorSession(holder, { ...options(), refusals });
      // The arrival sends its introduction, then gives up.
      arrival.send(new Uint8Array(66).fill(1));
      arrival.end("gone");
      expect(await held).toBeUndefined();
    }
    expect(refusals.busy).toBe(true);
    // The door turns the next knock, even a right one, away as busy.
    const { arrival, holder } = knockPair();
    const turned = holdDoorSession(holder, { ...options(), refusals });
    expect(await turned).toBeUndefined();
    await expect(openDoorSession(arrival, options())).rejects.toMatchObject({
      reason: "busy",
    });
    // Once the window ends, the right PIN gets in, and is not charged.
    now += 300_001;
    const next = knockPair();
    const [a, h] = await Promise.all([
      openDoorSession(next.arrival, options()),
      holdDoorSession(next.holder, { ...options(), refusals }),
    ]);
    expect(h).toBeDefined();
    expect(refusals.busy).toBe(false);
    await Promise.all([a.destroy(), h!.destroy()]);
  });

  test("50 concurrent wrong-PIN knocks start at most the window's handshakes; the rest are busy", async () => {
    let now = 5_000_000;
    const limit = 30;
    const refusals = new DoorRefusals(limit, 300_000, () => now);
    const { sdk, counted } = countingSdk();
    const knocks = Array.from({ length: 50 }, () => knockPair());
    const outcomes = await Promise.all(
      knocks.map(async ({ arrival, holder }) => {
        const [a] = await Promise.allSettled([
          openDoorSession(arrival, options(session, key())).then(async (c) => {
            await c.receive();
          }),
          holdDoorSession(holder, { ...options(sdk), refusals }),
        ]);
        const reason = (a as PromiseRejectedResult).reason as Error;
        return reason instanceof DoorKnockEnded && reason.reason === "busy"
          ? "busy"
          : "refused";
      }),
    );
    expect(counted.handshakes).toBeLessThanOrEqual(limit);
    expect(counted.handshakes).toBeGreaterThan(0);
    expect(outcomes.filter((r) => r === "busy").length).toBe(
      50 - counted.handshakes,
    );
    expect(outcomes.filter((r) => r === "refused").length).toBe(
      counted.handshakes,
    );
    // After the window, a right PIN still gets in.
    now += 300_001;
    const { arrival, holder } = knockPair();
    const [a, h] = await Promise.all([
      openDoorSession(arrival, options()),
      holdDoorSession(holder, { ...options(), refusals }),
    ]);
    expect(h).toBeDefined();
    await Promise.all([a.destroy(), h!.destroy()]);
  });
});
