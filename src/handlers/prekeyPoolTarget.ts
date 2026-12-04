import {
  NAMED_PREKEY_POOL_DIRECT,
  NAMED_PREKEY_POOL_RELAY,
} from "../cryptography/namedPrekeys";
import {
  onSelectedIcePair,
  selectedIcePair,
  type PairTypes,
} from "../utils/iceObservation";

/** What this module reads of a live edge. */
export interface PrekeyPoolPath {
  readonly createdRelayOnly?: boolean;
  readonly relayPath?: { readonly acceptsRelay: boolean };
  readonly iceConnectionState?: RTCIceConnectionState;
  readonly sctp?: RTCSctpTransport | null;
  getStats?: () => Promise<RTCStatsReport>;
  addEventListener?: RTCPeerConnection["addEventListener"];
}

/**
 * The owner's pool sizes: 2 when the selected ICE candidate pair runs through
 * a TURN relay on either end, 7 on a direct pair. Before any pair is known, a
 * transport that may use a relay (relay-only, or after the TURN fallback was
 * applied) is sized as relayed.
 */
export const prekeyPoolTarget = (
  pair: PairTypes | undefined,
  mayRelay: boolean,
): number =>
  (pair ? pair.localType === "relay" || pair.remoteType === "relay" : mayRelay)
    ? NAMED_PREKEY_POOL_RELAY
    : NAMED_PREKEY_POOL_DIRECT;

/**
 * Track the prekey pool target of one edge generation until `signal` aborts.
 * Every getStats() sample anyone takes of this connection updates the pair;
 * this watcher takes its own when ICE (re)connects or the selected pair
 * changes. `changed` runs whenever the target moves.
 */
export const watchPrekeyPoolTarget = (
  pc: PrekeyPoolPath,
  changed: () => void,
  signal: AbortSignal,
): (() => number) => {
  let pair: PairTypes | undefined;
  const current = (): number =>
    prekeyPoolTarget(
      pair,
      pc.createdRelayOnly === true || pc.relayPath?.acceptsRelay === true,
    );
  let reported = current();
  const observe = (next: PairTypes): void => {
    if (signal.aborted) return;
    pair = { localType: next.localType, remoteType: next.remoteType };
    const target = current();
    if (target === reported) return;
    reported = target;
    changed();
  };
  const sample = async (): Promise<void> => {
    if (signal.aborted || typeof pc.getStats !== "function") return;
    try {
      const next = selectedIcePair(await pc.getStats());
      if (next) observe(next);
    } catch {
      /* Some engines omit candidate-pair stats; the fallback stays. */
    }
  };
  onSelectedIcePair(pc as unknown as RTCPeerConnection, observe, signal);
  if (typeof pc.addEventListener === "function")
    pc.addEventListener(
      "iceconnectionstatechange",
      () => {
        if (
          pc.iceConnectionState === "connected" ||
          pc.iceConnectionState === "completed"
        )
          void sample();
      },
      { signal },
    );
  const ice = pc.sctp?.transport?.iceTransport;
  if (typeof ice?.addEventListener === "function")
    ice.addEventListener("selectedcandidatepairchange", () => void sample(), {
      signal,
    });
  void sample();
  return current;
};
