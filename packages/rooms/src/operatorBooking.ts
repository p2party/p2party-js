import { blindSecretBytes } from "./blindChatInvite";
import {
  activateOperator,
  finishGroupOpening,
  reserveSponsored,
  waitingSeats,
} from "./hostedBlindChat";
import { operatorFields, type OperatorPair } from "./introductionOperators";
import { BASE64URL } from "@p2party/protocol";

type Pair = [string, string];
const encoder = new TextEncoder();
/** Only this operator receives the corresponding bearer. The invitation's source
 * secrets never go into a reservation, even when both services keep request logs. */
export async function operatorBearers(
  pair: OperatorPair,
  root: string,
  purpose: "checkout" | "claim",
): Promise<Pair> {
  const key = await crypto.subtle.importKey(
    "raw",
    blindSecretBytes(root),
    { name: "HMAC", hash: "SHA-512" },
    false,
    ["sign"],
  );
  const derive = async (index: number) => {
    const context = [
      "p2party/private-room/operator/v1",
      purpose,
      index,
      ...operatorFields(pair[index]),
    ];
    const bytes = await crypto.subtle.sign(
      "HMAC",
      key,
      encoder.encode(JSON.stringify(context)),
    );
    return new Uint8Array(bytes, 0, 32).toBase64(BASE64URL);
  };
  return Promise.all([derive(0), derive(1)]);
}

export async function finishOperatorBooking(
  pair: OperatorPair,
  key: string,
  claim: string,
  count = 2,
) {
  const [keys, claims] = await Promise.all([
    operatorBearers(pair, key, "checkout"),
    operatorBearers(pair, claim, "claim"),
  ]);
  // An aborted request may have committed. Finish every redemption that was attempted.
  await Promise.allSettled(
    pair
      .slice(0, count)
      .map((operator, i) =>
        finishGroupOpening(
          keys[i],
          claims[i],
          AbortSignal.timeout(3000),
          operator.store,
        ),
      ),
  );
}

export async function bookOperators(
  pair: OperatorPair,
  key: string,
  claim: string,
  signal: AbortSignal,
  waiting?: () => void,
) {
  const [keys, claims] = await Promise.all([
    operatorBearers(pair, key, "checkout"),
    operatorBearers(pair, claim, "claim"),
  ]);
  let attempted = 0;
  const reserve = async (i: 0 | 1) => {
    signal.throwIfAborted();
    attempted++;
    const result = await reserveSponsored(keys[i], signal, waiting, claims[i], {
      origin: pair[i].store,
      role: i === 0 ? "primary" : "secondary",
    });
    if (!result.host || !result.guest)
      throw Error("The operator did not issue both seats.");
    return { host: result.host, guest: result.guest };
  };
  try {
    const a = await reserve(0);
    const b = await reserve(1);
    return {
      host: [a.host, b.host] as Pair,
      guest: [a.guest, b.guest] as Pair,
    };
  } catch (error) {
    await finishOperatorBooking(pair, key, claim, attempted);
    throw error;
  }
}
export async function operatorSeats(
  pair: OperatorPair,
  key: string,
  signal: AbortSignal,
) {
  const keys = await operatorBearers(pair, key, "checkout");
  const [a, b] = await Promise.all(
    pair.map((operator, i) => waitingSeats(keys[i], signal, operator.store)),
  );
  return { host: [a.host, b.host] as Pair, guest: [a.guest, b.guest] as Pair };
}
export async function operatorAccess(
  pair: OperatorPair,
  seats: Pair,
  signal: AbortSignal,
) {
  const active = new AbortController();
  const bounded = AbortSignal.any([signal, active.signal]);
  try {
    const activate = async (i: number) => {
      const { ticket, remainingMs, contactedStore } = await activateOperator(
        pair[i].store,
        seats[i],
        bounded,
      );
      return { ticket, contactedStore, end: performance.now() + remainingMs };
    };
    const [a, b] = await Promise.all([activate(0), activate(1)]);
    const remainingMs = Math.floor(Math.min(a.end, b.end) - performance.now());
    if (remainingMs < 1)
      throw Error(
        "The introduction window has ended. Open the invitation again.",
      );
    return {
      tickets: [a.ticket, b.ticket] as Pair,
      contactedStores: [a.contactedStore, b.contactedStore],
      remainingMs,
    };
  } finally {
    active.abort();
  }
}
