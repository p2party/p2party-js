import { blindSecretBytes } from "./blindChatInvite";
import {
  checkoutKey,
  dailyAllowanceReset,
  groupOpeningStatus,
  openingOccupied,
  reserveSponsored,
  waitForService,
} from "./hostedBlindChat";
import type { GroupEntry } from "./groupIntroduction";
import { bookOperators, operatorBearers } from "./operatorBooking";
import { roomPilot } from "./environment";
import { BASE64URL } from "@p2party/protocol";

export type GroupOpening = {
  key: string;
  secret: string;
  guestSeat?: string;
  operatorGuestSeats?: [string, string];
};
const windowMs = () => roomPilot().startWithinSeconds * 1000;
const encoder = new TextEncoder();

// Different openings have unrelated checkout keys at the operator. The blind
// store capability comes from a second secret that never enters a booking.
export async function groupOpenings(
  entry: Pick<GroupEntry, "key" | "secret" | "service">,
  membersOnly = false,
) {
  const pair =
    entry.service?.kind === "operators" ? entry.service.operators : undefined;
  const importKey = (pass: string) =>
    crypto.subtle.importKey(
      "raw",
      blindSecretBytes(pass),
      { name: "HMAC", hash: "SHA-512" },
      false,
      ["sign"],
    );
  const [bookings, discovery] = await Promise.all([
    importKey(entry.key),
    importKey(entry.secret),
  ]);
  const at = async (
    window: number,
    position: number,
  ): Promise<GroupOpening> => {
    const bytes = encoder.encode(
      JSON.stringify([
        membersOnly
          ? "p2party/private-group/recovery-opening/v1"
          : pair
            ? "p2party/private-group/opening/v2"
            : "p2party/private-group/opening/v3",
        window,
        position,
      ]),
    );
    const derive = async (key: CryptoKey) =>
      new Uint8Array(
        await crypto.subtle.sign("HMAC", key, bytes),
        0,
        32,
      ).toBase64(BASE64URL);
    const [key, secret] = await Promise.all([
      derive(bookings),
      derive(discovery),
    ]);
    return { key, secret };
  };
  const status = async (key: string, signal: AbortSignal, wait = true) =>
    pair
      ? groupOpeningStatus(
          (await operatorBearers(pair, key, "checkout"))[0],
          signal,
          wait,
          pair[0].store,
        )
      : groupOpeningStatus(key, signal, wait);
  // Claims only occupy the first free position. Locate the end of a busy
  // window with read-only probes before attempting the atomic reservation.
  const nextAvailable = async (
    window: number,
    start: number,
    signal: AbortSignal,
  ) => {
    const taken = async (position: number) => {
      const opening = await at(window, position);
      return (await status(opening.key, signal, false)) !== "waiting";
    };
    let low = start,
      high = start,
      stride = 1;
    while (await taken(high)) {
      low = high + 1;
      high += stride;
      stride *= 2;
    }
    while (low < high) {
      const mid = low + Math.floor((high - low) / 2);
      if (await taken(mid)) low = mid + 1;
      else high = mid;
    }
    return low;
  };
  const cursors = new Map<number, number>();
  return {
    async claim(signal: AbortSignal, waiting?: (until?: number) => void) {
      const claim = checkoutKey();
      let window = Math.floor(Date.now() / windowMs()),
        position = 0;
      for (;;) {
        signal.throwIfAborted();
        const current = Math.floor(Date.now() / windowMs());
        if (window !== current) {
          window = current;
          position = 0;
        }
        const opening = await at(window, position++);
        const boundary = AbortSignal.timeout(
          Math.max(1, (window + 1) * windowMs() - Date.now() + 1),
        );
        const active = AbortSignal.any([signal, boundary]);
        try {
          if (pair) {
            const seats = await bookOperators(
              pair,
              opening.key,
              claim,
              active,
              waiting,
            );
            return {
              opening: { ...opening, operatorGuestSeats: seats.guest },
              claim,
            };
          }
          const seat = await reserveSponsored(
            opening.key,
            active,
            waiting,
            claim,
          );
          if (!seat.guest)
            throw Error("The sponsored introduction has no guest seat.");
          return { opening: { ...opening, guestSeat: seat.guest }, claim };
        } catch (e) {
          signal.throwIfAborted();
          if (boundary.aborted) continue;
          const reset = dailyAllowanceReset(e);
          if (reset !== undefined) {
            waiting?.(reset);
            await waitForService(Math.max(1, reset - Date.now()), signal);
            position = 0;
            continue;
          }
          if (!openingOccupied(e)) throw e;
          if (position >= 3)
            position = await nextAvailable(window, position, signal);
        }
      }
    },
    async next(signal: AbortSignal) {
      for (;;) {
        signal.throwIfAborted();
        const now = Date.now(),
          current = Math.floor(now / windowMs());
        for (const window of cursors.keys())
          if (window < current - 1) cursors.delete(window);
        const turn = new AbortController();
        const boundary = AbortSignal.timeout(
          (current + 1) * windowMs() - now + 1,
        );
        const active = AbortSignal.any([signal, turn.signal, boundary]);
        const watch = async (window: number) => {
          for (;;) {
            active.throwIfAborted();
            const position = cursors.get(window) ?? 0;
            const opening = await at(window, position);
            const state = await status(opening.key, active);
            if (state === "ready") return { window, position, opening };
            if (state === "closed") cursors.set(window, position + 1);
          }
        };
        try {
          const found = await Promise.race([
            watch(current - 1),
            watch(current),
          ]);
          cursors.set(found.window, found.position + 1);
          return found.opening;
        } catch (error) {
          if (!boundary.aborted || signal.aborted) throw error;
        } finally {
          turn.abort();
        }
      }
    },
  };
}
