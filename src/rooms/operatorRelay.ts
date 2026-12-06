import type { DoorSignaling } from "./doorSignaling";
import {
  HOSTED_RELAY_LIFETIME_MS,
  readRelayGrant,
  RelayRefusal,
  relayElapsedMs,
  retryRelayReturn,
  type RelayIssuer,
  type TurnCredentials,
} from "../session/session";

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
/** Asks again while the holder's acceptance is on its way: 0.2, 0.4, 0.8
 * and 1.6 s, 3 s in all. */
const ACCEPT_TRIES = 4;
const ACCEPT_WAIT_MS = 200;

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
   * accepted. The operator counts door grants per source (four an hour per
   * address or /64, eight per /24 or /48), gives them to an admitted
   * arrival only while its socket stays open, and revokes them when it
   * closes. Undefined when the operator refuses (`relay_busy` among others,
   * which `refused` hears) or runs no relay: the link stays direct.
   *
   * The holder accepts the knock after its own key confirmation, which can
   * come after this arrival's: until the server has seen that, it answers
   * `invalid_account`, and the request is asked again a few times.
   */
  static async request(
    socket: DoorSignaling,
    origin: string,
    signal: AbortSignal,
    refused?: (code: string) => void,
  ): Promise<OperatorRelay | undefined> {
    for (let tries = 0; ; tries++) {
      try {
        const issuer = socket.relay();
        const grant = await issuer.requestRelay({ signal });
        return new OperatorRelay(
          origin,
          socket,
          issuer,
          grant,
          relayElapsedMs(),
        );
      } catch (error) {
        signal.throwIfAborted();
        const code = error instanceof RelayRefusal ? error.code : undefined;
        if (code === "invalid_account" && tries < ACCEPT_TRIES) {
          await new Promise((resolve) =>
            setTimeout(resolve, ACCEPT_WAIT_MS * 2 ** tries),
          );
          signal.throwIfAborted();
          continue;
        }
        if (code) refused?.(code);
        return undefined;
      }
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
