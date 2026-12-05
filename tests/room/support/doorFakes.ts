import {
  DoorKnock,
  DoorKnockEnded,
  type DoorEndReason,
  type DoorSignaling,
} from "../../../src/room/doorSignaling";
import { toBase64Url } from "../../../src/room/doorSignaling";

/**
 * Two ends of one knock joined in memory, as the server relays them: frames
 * one way, `doorEnd` to both, `doorAccept` noted. The arrival's frames reach
 * the holder only once the holder's end exists, like a real knock.
 */
export function knockPair(locator = "ab".repeat(64)) {
  const knockId = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
  const accepted: string[] = [];
  const ends: { arrival?: DoorKnock; holder?: DoorKnock } = {};
  const socket = (other: () => DoorKnock): DoorSignaling =>
    ({
      send(frame: Record<string, unknown>) {
        queueMicrotask(() => {
          const peer = other();
          if (frame.type === "doorFrame") peer.deliver(frame.seq, frame.data);
          else if (frame.type === "doorEnd")
            peer.finish(new DoorKnockEnded(frame.reason as DoorEndReason));
          else if (frame.type === "doorAccept") accepted.push(knockId);
        });
      },
      forget() {},
    }) as unknown as DoorSignaling;
  const arrival = (ends.arrival = new DoorKnock(
    socket(() => ends.holder!),
    knockId,
    locator,
    "arrival",
  ));
  const holder = (ends.holder = new DoorKnock(
    socket(() => ends.arrival!),
    knockId,
    locator,
    "holder",
  ));
  return { arrival, holder, accepted, knockId };
}
