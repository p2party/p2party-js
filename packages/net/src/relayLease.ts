import { relayElapsedMs, type RelayIssuer } from "./relayIssuer";
import type { TurnCredentials } from "./turnCredentials";

/** Operators explicitly eligible for this connection, in local preference order. */
export interface EligibleRelay {
  issuer: RelayIssuer;
  seconds: number;
}
export interface RelayLease {
  credentials: TurnCredentials;
  renewAt: number;
  release(): Promise<void>;
}
/** Request a replacement before returning the active allocation. The caller commits
 * the handoff only after the new ICE path works. A refused operator yields to the next. */
export function relayLeasePool(
  operators: readonly EligibleRelay[],
  now = relayElapsedMs,
) {
  if (
    !operators.length ||
    operators.some(
      (o) =>
        !Number.isSafeInteger(o.seconds) || o.seconds < 2 || o.seconds > 86400,
    )
  )
    throw Error("Configure eligible TURN operators and their grant lifetimes");
  let next = 0;
  async function acquire(signal: AbortSignal): Promise<RelayLease> {
    const start = next;
    for (let n = 0; n < operators.length; n++) {
      signal.throwIfAborted();
      const index = (start + n) % operators.length,
        operator = operators[index],
        requested = now();
      let grant: TurnCredentials;
      try {
        grant = await operator.issuer.requestRelay({ signal });
      } catch {
        signal.throwIfAborted();
        continue;
      }
      let returned: Promise<void> | undefined;
      const release = () => (returned ??= operator.issuer.returnRelay(grant));
      if (signal.aborted) {
        await release().catch(() => {});
        signal.throwIfAborted();
      }
      next = (index + 1) % operators.length;
      return {
        credentials: grant,
        renewAt:
          requested +
          operator.seconds * 1000 -
          Math.min(60000, operator.seconds * 250),
        release,
      };
    }
    throw Error("All eligible TURN operators are busy");
  }
  return { acquire };
}
