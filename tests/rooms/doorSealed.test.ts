/**
 * The sealed channel between an arrival and the coordinator at a door
 * (doorAdmission.ts): after the arrival's capsule every message is sealed,
 * each way under its own key and counter, so a holder that forwards for a
 * coordinator can read, alter, insert, reorder or replay nothing.
 */
import { wasmBinary } from "./support/environment";
import { describe, expect, test } from "bun:test";
import * as envelopes from "../../src/rooms/groupEnvelopes";
import {
  admissionPrekey,
  sealAdmission,
  sealedAnswering,
  sealedLane,
  sealedOffering,
  type AdmissionPrekey,
} from "../../src/rooms/doorAdmission";
import {
  exchangeMessage,
  memoryCarriers,
  readExchangeMessage,
  type IntroductionCarrier,
} from "../../src/rooms/linkExchange";
import { rollingInviteLink } from "../../src/rooms/rollingGroupInvite";
import { BASE64URL } from "../../src/rooms/doorSignaling";
import { Room } from "./support/doorRoom";

type To = "arrival" | "coordinator";
type Meddle = (
  message: Uint8Array,
  to: To,
) => Uint8Array | Uint8Array[] | undefined;
const signal = () => AbortSignal.timeout(10_000);
const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes);
const SEALED = 2;

/** Both sealed ends of one knock, with someone in between. */
async function knock(meddle?: Meddle) {
  const room = await Room.create();
  const knockId = crypto
    .getRandomValues(new Uint8Array(16))
    .toBase64(BASE64URL);
  const bound = {
    knockId,
    anchor: room.view.anchor,
    coordinator: room.view.host,
  };
  const made = await admissionPrekey(envelopes, {
    ...bound,
    signer: room.founder.signer,
    wasmBinary,
  });
  // Count what the coordinator's end does with the capsule's secret.
  const secrets = { opened: 0, wiped: 0 };
  const prekey: AdmissionPrekey = {
    ...made,
    async open(envelope, capsule) {
      const secret = await made.open(envelope, capsule);
      secrets.opened++;
      return {
        receipt: (label) => secret.receipt(label),
        wipe() {
          secrets.wiped++;
          secret.wipe();
        },
      };
    },
  };
  const [rawCoordinator, rawArrival] = memoryCarriers();
  const between = (end: IntroductionCarrier, to: To): IntroductionCarrier =>
    !meddle
      ? end
      : {
          ...end,
          async *receive(s) {
            for await (const message of end.receive(s)) {
              const out = meddle(message, to);
              if (out instanceof Uint8Array) yield out;
              else if (out) yield* out;
            }
          },
        };
  const coordinator = sealedOffering(
    between(rawCoordinator, "coordinator"),
    prekey,
    bound,
  );
  const arrival = sealedAnswering(between(rawArrival, "arrival"), {
    module: envelopes,
    knockId,
    wasmBinary,
  });
  const invite = await room.group.createInvite(
    undefined,
    undefined,
    false,
    undefined,
    { door: 1 },
  );
  const offer = exchangeMessage({ invite: rollingInviteLink(invite) });
  const fromArrival = coordinator.receive(signal())[Symbol.asyncIterator]();
  const fromCoordinator = arrival.receive(signal())[Symbol.asyncIterator]();
  return {
    room,
    bound,
    made,
    secrets,
    coordinator,
    arrival,
    offer,
    fromArrival,
    fromCoordinator,
    rawArrival,
    rawCoordinator,
  };
}
/** Run the opening: the offer out, the capsule back, the offer confirmed. */
async function opened(meddle?: Meddle) {
  const k = await knock(meddle);
  await k.coordinator.send(k.offer);
  // The coordinator's reader takes the capsule and waits for more. A test
  // that expects it to fail looks at it later.
  const next = k.fromArrival.next();
  next.catch(() => {});
  const first = await k.fromCoordinator.next();
  expect(text(first.value as Uint8Array)).toBe(text(k.offer));
  return { ...k, next };
}
const ice = (n: number) =>
  exchangeMessage({
    ice: `candidate:${String(n)} 1 udp 1 192.0.2.${String(n)} 5000 typ host`,
  });

describe("a door's channel is sealed both ways", () => {
  test("honest: the offer is confirmed, then each end's messages arrive in order", async () => {
    const k = await opened();
    await k.arrival.send(exchangeMessage({ answer: "A" }));
    expect(text((await k.next).value as Uint8Array)).toBe('{"answer":"A"}');
    for (let n = 1; n <= 5; n++) {
      void k.coordinator.send(ice(n));
      void k.arrival.send(ice(100 + n));
    }
    await k.coordinator.send(exchangeMessage({ joined: true }));
    for (let n = 1; n <= 5; n++) {
      expect(text((await k.fromCoordinator.next()).value as Uint8Array)).toBe(
        text(ice(n)),
      );
      expect(text((await k.fromArrival.next()).value as Uint8Array)).toBe(
        text(ice(100 + n)),
      );
    }
    expect(text((await k.fromCoordinator.next()).value as Uint8Array)).toBe(
      '{"joined":true}',
    );
    // The capsule's secret is kept for the life of the knock, wiped once.
    expect(k.secrets).toEqual({ opened: 1, wiped: 0 });
    k.coordinator.close();
    expect(k.secrets).toEqual({ opened: 1, wiped: 1 });
    await expect(k.coordinator.send(ice(9))).rejects.toThrow();
    k.arrival.close();
    await expect(k.arrival.send(ice(9))).rejects.toThrow();
  });

  test("what the coordinator says before the capsule is here waits, and leaves sealed", async () => {
    const seen: { to: To; first: number; size: number }[] = [];
    const k = await knock((message, to) => {
      seen.push({ to, first: message[0], size: message.length });
      return message;
    });
    await k.coordinator.send(k.offer);
    // Candidates found at once, before the arrival answered anything.
    void k.coordinator.send(ice(1));
    void k.coordinator.send(ice(2));
    const next = k.fromArrival.next();
    expect(text((await k.fromCoordinator.next()).value as Uint8Array)).toBe(
      text(k.offer),
    );
    expect(text((await k.fromCoordinator.next()).value as Uint8Array)).toBe(
      text(ice(1)),
    );
    expect(text((await k.fromCoordinator.next()).value as Uint8Array)).toBe(
      text(ice(2)),
    );
    void next;
    // In clear: the offer one way and the capsule the other. Nothing else.
    const clear = seen.filter((m) => m.first !== SEALED);
    expect(clear.map((m) => m.to)).toEqual(["arrival", "coordinator"]);
    k.coordinator.close();
    k.arrival.close();
  });

  test("the capsule is accepted once: a replay, a second one, a second reader", async () => {
    // The holder repeats the arrival's first message.
    let capsule: Uint8Array | undefined;
    const replay = await opened((message, to) => {
      if (to !== "coordinator" || message[0] === SEALED) return message;
      capsule = message;
      return [message, message];
    });
    expect(capsule).toBeDefined();
    await expect(replay.next).rejects.toThrow("unsealed message");
    expect(replay.secrets.opened).toBe(1);
    // A second capsule, for the same prekey, after the first.
    let injected = false;
    const second = await opened((message, to) => {
      if (to !== "coordinator" || message[0] !== SEALED || injected)
        return message;
      injected = true;
      return [another, message];
    });
    const other = await sealAdmission(envelopes, {
      ...second.bound,
      advert: second.made.advert,
      wasmBinary,
    }).catch(() => undefined);
    const another = exchangeMessage({
      envelope: other?.envelope ?? "00".repeat(64),
      capsule: (other?.capsule ?? new Uint8Array(8)).toBase64(BASE64URL),
      body: "AAAA",
    });
    await second.arrival.send(exchangeMessage({ answer: "A" }));
    await expect(second.next).rejects.toThrow("unsealed message");
    expect(second.secrets.opened).toBe(1);
    // A second reader of either end.
    const k = await opened();
    const again = (end: IntroductionCarrier) =>
      end.receive(signal())[Symbol.asyncIterator]().next();
    await expect(again(k.coordinator)).rejects.toThrow("one reader");
    await expect(again(k.arrival)).rejects.toThrow("one reader");
    for (const end of [replay, second, k]) {
      end.coordinator.close();
      end.arrival.close();
    }
  });

  test("a counter that repeats, skips or runs backwards is refused, each way", async () => {
    for (const to of ["coordinator", "arrival"] as const) {
      for (const how of ["repeat", "swap", "skip", "alter"] as const) {
        const held: Uint8Array[] = [];
        let count = 0;
        const k = await opened((message, direction) => {
          // Leave the opening alone: meddle with what follows it.
          if (direction !== to || message[0] !== SEALED) return message;
          if (to === "arrival" && count++ === 0) return message;
          if (how === "repeat") return [message, message];
          if (how === "alter") {
            const copy = Uint8Array.from(message);
            copy[copy.length - 1] ^= 1;
            return copy;
          }
          held.push(message);
          if (held.length < 2) return undefined;
          return how === "swap" ? [held[1], held[0]] : [held[1]];
        });
        const sender = to === "coordinator" ? k.arrival : k.coordinator;
        const reader = to === "coordinator" ? k.fromArrival : k.fromCoordinator;
        const got: string[] = [];
        const reading = (async () => {
          // The coordinator's reader is already waiting.
          if (to === "coordinator") {
            const first = await k.next;
            if (!first.done) got.push(text(first.value));
          }
          for (;;) {
            const read = await reader.next();
            if (read.done) return;
            got.push(text(read.value));
          }
        })();
        void sender.send(ice(1));
        void sender.send(ice(2));
        await expect(reading).rejects.toThrow();
        // A repeat delivers the first once; nothing else gets through.
        expect(got).toEqual(how === "repeat" ? [text(ice(1))] : []);
        k.coordinator.close();
        k.arrival.close();
      }
    }
  });

  test("the arrival is handed no offer the coordinator did not confirm", async () => {
    // The holder changes the offer on its way to the arrival.
    const k = await knock((message, to) => {
      if (to !== "arrival" || message[0] !== 0x7b) return message;
      const offer = readExchangeMessage(message);
      return exchangeMessage({ ...offer, proof: { pieces: 0 } });
    });
    await k.coordinator.send(k.offer);
    const coordinator = k.fromArrival.next();
    const arrival = k.fromCoordinator.next();
    // The coordinator sees, sealed, that the arrival was shown another.
    await expect(coordinator).rejects.toThrow("another offer");
    k.coordinator.close();
    k.rawCoordinator.close();
    expect((await arrival).done).toBe(true);
    // A confirmation that is not the coordinator's: plain, or anyone's.
    const forged = await knock((message, to) =>
      to === "arrival" && message[0] === SEALED
        ? exchangeMessage({ offer: "00".repeat(64) })
        : message,
    );
    await forged.coordinator.send(forged.offer);
    void forged.fromArrival.next().catch(() => {});
    await expect(forged.fromCoordinator.next()).rejects.toThrow(
      "unsealed message",
    );
    forged.coordinator.close();
    forged.arrival.close();
    k.arrival.close();
  });
});

test("an arrival takes no confirmation of an offer it was not shown, even from the coordinator", async () => {
  const k = await knock();
  // The test plays the coordinator: it offers the real invitation with the
  // prekey, opens the arrival's capsule, and confirms another offer.
  const [coordinatorEnd, arrivalEnd] = memoryCarriers();
  const arrival = sealedAnswering(arrivalEnd, {
    module: envelopes,
    knockId: k.bound.knockId,
    wasmBinary,
  });
  const offered = arrival.receive(signal())[Symbol.asyncIterator]();
  const reading = offered.next();
  await coordinatorEnd.send(
    exchangeMessage({
      ...readExchangeMessage(k.offer),
      prekey: k.made.advert.toBase64(BASE64URL),
    }),
  );
  const replies = coordinatorEnd.receive(signal())[Symbol.asyncIterator]();
  const capsule = readExchangeMessage(
    (await replies.next()).value as Uint8Array,
  );
  const secret = await k.made.open(
    capsule.envelope as string,
    Uint8Array.fromBase64(capsule.capsule as string, BASE64URL),
  );
  const lane = await sealedLane(secret, k.bound, false);
  await coordinatorEnd.send(
    await lane.seal(exchangeMessage({ offer: "00".repeat(64) })),
  );
  await expect(reading).rejects.toThrow("another offer");
  arrival.close();
  coordinatorEnd.close();
  secret.wipe();
});

describe("a holder that forwards cannot steer an arrival", () => {
  const evil = "candidate:9 1 udp 1 203.0.113.66 6666 typ host";
  const honest = [1, 2, 3].map(
    (n) => `candidate:${String(n)} 1 udp 1 192.0.2.${String(n)} 5000 typ host`,
  );
  async function admitted(relay?: Meddle) {
    const room = await Room.create();
    room.ice.coordinator.push(...honest);
    room.ice.arrival.push(
      ...honest.map((c) => c.replace("192.0.2", "198.51.100")),
    );
    const arrival = await room.arrival("Arrival");
    const outcome = await room
      .admit(arrival, { relay })
      .then(() => "joined" as const)
      .catch((error: unknown) => error as Error);
    return { room, arrival, outcome };
  }

  test("honest trickle reaches both ends, in order, with the end of candidates", async () => {
    const { room, outcome } = await admitted();
    expect(outcome).toBe("joined");
    expect(room.ice.appliedByArrival).toEqual([...honest, null]);
    expect(room.ice.appliedByCoordinator).toEqual([...room.ice.arrival, null]);
  });

  test("an inserted candidate, outcome or refusal is not applied", async () => {
    for (const inserted of [
      { ice: evil },
      { ice: null },
      { joined: true },
      { refused: "go away" },
    ]) {
      let done = false;
      const { room, arrival, outcome } = await admitted((message, to) => {
        // After the opening, slip one message of the holder's own in.
        if (to !== "arrival" || message[0] !== SEALED || done) return message;
        done = true;
        return [message, exchangeMessage(inserted)];
      });
      // The channel ends at the forgery. The admission is decided over the
      // link, which the holder is not part of.
      expect(outcome).toBe("joined");
      expect(arrival.seen.refusal).toBeUndefined();
      expect(room.ice.appliedByArrival).not.toContain(evil);
      // Only a prefix of what the coordinator really sent was applied.
      expect(
        [...honest, null].slice(0, room.ice.appliedByArrival.length),
      ).toEqual(room.ice.appliedByArrival);
    }
  }, 30_000);

  test("altered, reordered, replayed or substituted records are not applied", async () => {
    for (const how of ["alter", "swap", "replay", "substitute"] as const) {
      const seen: Uint8Array[] = [];
      const { room, outcome } = await admitted((message, to) => {
        if (to !== "arrival" || message[0] !== SEALED) return message;
        seen.push(message);
        // The first sealed record confirms the offer; meddle after it.
        if (seen.length === 2) {
          if (how === "alter") {
            const copy = Uint8Array.from(message);
            copy[8] ^= 1;
            return copy;
          }
          if (how === "replay") return [message, message];
          if (how === "substitute") return seen[0];
          return undefined;
        }
        if (seen.length === 3 && how === "swap") return [message, seen[1]];
        return message;
      });
      expect(outcome).toBe("joined");
      const applied = room.ice.appliedByArrival;
      expect([...honest, null].slice(0, applied.length)).toEqual(applied);
      // The stream stopped at the meddled record: the rest never arrived.
      expect(applied.length).toBeLessThan(honest.length + 1);
    }
  }, 30_000);

  test("the same holds for what the arrival sends the coordinator", async () => {
    let done = false;
    const { room, outcome } = await admitted((message, to) => {
      if (to !== "coordinator" || message[0] !== SEALED || done) return message;
      done = true;
      return [exchangeMessage({ ice: evil }), message];
    });
    // The coordinator never got an answer it could open in order.
    expect(outcome).not.toBe("joined");
    expect(room.ice.appliedByCoordinator).toEqual([]);
    expect(room.view.members.length).toBe(1);
  }, 30_000);
});
