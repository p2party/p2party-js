import {
  DoorClosedError,
  DoorKnock,
  DoorKnockEnded,
  type DoorEndReason,
  type DoorSignaling,
} from "../../../src/room/doorSignaling";
import { BASE64URL } from "../../../src/room/doorSignaling";

/**
 * Two ends of one knock joined in memory, as the server relays them: frames
 * one way, `doorEnd` to both, `doorAccept` noted. The arrival's frames reach
 * the holder only once the holder's end exists, like a real knock.
 */
export function knockPair(
  locator = "ab".repeat(64),
  /** Sees every frame either end hands the server, as the operator does. */
  tap?: (frame: Record<string, unknown>) => void,
) {
  const knockId = crypto
    .getRandomValues(new Uint8Array(16))
    .toBase64(BASE64URL);
  const accepted: string[] = [];
  const ends: { arrival?: DoorKnock; holder?: DoorKnock } = {};
  const socket = (other: () => DoorKnock): DoorSignaling =>
    ({
      send(frame: Record<string, unknown>) {
        tap?.(frame);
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

/**
 * Signaling servers in memory, one per origin, with only what a door keeper
 * and an arrival use: doors by locator and key, `replace`, `doorReplaced`
 * naming the new key, and knocks that end with a scripted answer.
 */
export class FakeDoorServers {
  readonly doors = new Map<string, { key: string; socket: FakeDoorSocket }>();
  /** Knocks per origin, in order. */
  readonly knocks: string[] = [];
  /** How a knock at an origin ends; absent where no door is held. */
  readonly answer = new Map<
    string,
    () => "absent" | "busy" | "busy-server" | "gone"
  >();
  /** Opens per origin, in order. */
  readonly opens: string[] = [];
  /** How many of an origin's next opens get no answer, as on a socket the
   * server is closing: the request times out. */
  readonly unanswered = new Map<string, number>();
  connect = async (_url: string, origin: string) =>
    new FakeDoorSocket(this, origin) as unknown as DoorSignaling;
  /** Someone else takes the door at `origin` under `key`, with replace. */
  take(origin: string, locator: string, key: string) {
    const existing = this.doors.get(origin + locator);
    const socket = new FakeDoorSocket(this, origin);
    this.doors.set(origin + locator, { key, socket });
    existing?.socket.replaced?.(locator, key);
  }
}
export class FakeDoorSocket {
  isOpen = true;
  loginKey = crypto.getRandomValues(new Uint8Array(32));
  replaced?: (locator: string, key?: string) => void;
  private ended!: () => void;
  readonly closedAt = new Promise<void>((resolve) => (this.ended = resolve));
  constructor(
    private readonly server: FakeDoorServers,
    readonly origin: string,
  ) {}
  async open(
    locator: string,
    doorKey: { publicKey: Uint8Array },
    replace = false,
  ) {
    this.server.opens.push(this.origin);
    const silent = this.server.unanswered.get(this.origin) ?? 0;
    if (silent > 0) {
      this.server.unanswered.set(this.origin, silent - 1);
      throw new DoorClosedError("The signaling server did not answer.");
    }
    const key = doorKey.publicKey.toBase64(BASE64URL);
    const name = this.origin + locator;
    const existing = this.server.doors.get(name);
    if (!existing || !existing.socket.isOpen) {
      this.server.doors.set(name, { key, socket: this });
      return { kind: "opened" as const };
    }
    if (existing.key === key && replace) {
      this.server.doors.set(name, { key, socket: this });
      existing.socket.replaced?.(locator, key);
      return { kind: "opened" as const };
    }
    return { kind: "held" as const, doorKey: existing.key };
  }
  async close(locator: string) {
    const name = this.origin + locator;
    if (this.server.doors.get(name)?.socket === this)
      this.server.doors.delete(name);
  }
  knock(locator: string) {
    this.server.knocks.push(this.origin);
    const knock = new DoorKnock(
      this as unknown as DoorSignaling,
      crypto.getRandomValues(new Uint8Array(16)).toBase64(BASE64URL),
      locator,
      "arrival",
    );
    const held = this.server.doors.get(this.origin + locator);
    const answer =
      this.server.answer.get(this.origin)?.() ??
      (held?.socket.isOpen ? "gone" : "absent");
    setTimeout(() =>
      knock.finish(
        new DoorKnockEnded(answer, answer === "busy-server" ? 0 : undefined),
      ),
    );
    return knock;
  }
  onKnock() {}
  onReplaced(handler: (locator: string, key?: string) => void) {
    this.replaced = handler;
  }
  send() {}
  forget() {}
  disconnect() {
    if (!this.isOpen) return;
    this.isOpen = false;
    for (const [name, door] of this.server.doors)
      if (door.socket === this) this.server.doors.delete(name);
    this.ended();
  }
}
