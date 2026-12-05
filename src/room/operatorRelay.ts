import type { DoorSignaling } from "./doorSignaling";
import type { TurnCredentials } from "../utils/interfaces";
import {
  HOSTED_RELAY_LIFETIME_MS,
  readRelayGrant,
  relayElapsedMs,
  retryRelayReturn,
  type RelayIssuer,
} from "../utils/relayIssuer";

/**
 * One relay grant of the operator whose door this browser came through,
 * held over that door's socket. A member that entered through an operator
 * has already shown it its address, and so has the coordinator that holds
 * the door there: their link may run through that operator's relay. A
 * member that entered privately never asks for one, and its links never
 * take a relay candidate.
 *
 * The room takes the grant for the one link it negotiates through the door
 * ({@link take}). It keeps the grant, and the socket, only while that
 * link's selected path runs through the relay: once the link is direct or
 * ends, the grant is returned and the socket closed ({@link release}).
 */
export class OperatorRelay {
  #owner?: object;
  #released = false;
  readonly servers: RTCIceServer[];
  private constructor(
    readonly origin: string,
    private readonly socket: DoorSignaling,
    private readonly issuer: RelayIssuer,
    private readonly grant: TurnCredentials,
    private readonly issuedAt: number,
  ) {
    this.servers = [readRelayGrant(grant)];
  }
  /**
   * Ask the operator for a grant over a door socket whose knock its holder
   * accepted (the operator gives such an arrival a small budget). Undefined
   * when the operator refuses or runs no relay: the link stays direct.
   */
  static async request(
    socket: DoorSignaling,
    origin: string,
    signal: AbortSignal,
  ): Promise<OperatorRelay | undefined> {
    try {
      const issuer = socket.relay();
      const grant = await issuer.requestRelay({ signal });
      return new OperatorRelay(origin, socket, issuer, grant, relayElapsedMs());
    } catch {
      signal.throwIfAborted();
      return undefined;
    }
  }
  /** The room takes the grant for one link. False when it is taken or
   * returned already. */
  take(owner: object) {
    if (this.#released || this.#owner) return false;
    this.#owner = owner;
    return true;
  }
  get taken() {
    return this.#owner !== undefined;
  }
  /** Return the grant, then close the socket. Once. */
  release() {
    if (this.#released) return;
    this.#released = true;
    // A socket the operator closed cannot return it: the grant ends at its
    // own expiry, as one whose return is never confirmed does.
    if (!this.socket.isOpen) return;
    void retryRelayReturn(this.issuedAt + HOSTED_RELAY_LIFETIME_MS, () =>
      this.issuer.returnRelay(this.grant),
    )
      .catch(() => {})
      .finally(() => this.socket.disconnect());
  }
}
