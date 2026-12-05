import { roomPilot } from "./environment";
import type { BlindService } from "./roomOptions";

export const DEFAULT_STUN_URLS = ["stun:stun.p2party.com:3478"];

/** What can be disclosed locally before the operator has seen this join. */
export type IntroductionLookup = {
  origin: string;
  name: string;
  store: string;
  key?: string;
  url?: string;
};

export function stunHost(value: string) {
  const parsed =
    /^(stuns?):([a-z0-9.-]+|\[[0-9a-f:]+\])(?::([1-9][0-9]{0,4}))?$/iu.exec(
      value,
    );
  if (!parsed || Number(parsed[3] ?? 3478) > 65535) return;
  try {
    return new URL("https://" + parsed[2]).hostname.toLowerCase();
  } catch {
    return;
  }
}
export function introductionLookup(
  service?: BlindService,
): IntroductionLookup | undefined {
  if (service?.kind === "custom") return;
  if (service?.kind === "operators") {
    const { origin, name, key, store, lookup } = service.operators[0];
    return { origin, name, key, store, ...(lookup && { url: lookup }) };
  }
  const pilot = roomPilot();
  return {
    origin: pilot.stores[0],
    store: pilot.stores[0],
    name: pilot.operator,
    url: DEFAULT_STUN_URLS[0],
  };
}

export function introductionLookupConsent(operator: IntroductionLookup) {
  return (
    "urn:p2party:lookup-after-introduction:v1:" +
    encodeURIComponent(
      JSON.stringify([
        operator.origin,
        operator.store,
        operator.name,
        operator.key ?? null,
        operator.url ?? null,
      ]),
    )
  );
}
