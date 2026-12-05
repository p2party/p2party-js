/** Aggregate observations of the current data connection. Addresses, candidate
 * lines, browser stats IDs and descriptions never leave this function. */
export interface IceObservation {
  stage: "ice-gathering" | "ice-connected" | "ice-failed";
  detail: {
    hostCandidates: number;
    srflxCandidates: number;
    prflxCandidates: number;
    relayCandidates: number;
    globalIPv6: boolean;
    localType?: RTCIceCandidateType;
    remoteType?: RTCIceCandidateType;
  };
}
const candidateType = (type: unknown): type is RTCIceCandidateType =>
  type === "host" || type === "srflx" || type === "prflx" || type === "relay";

export type PairTypes = {
  localType: RTCIceCandidateType;
  remoteType: RTCIceCandidateType;
};
type PairListener = (pair: PairTypes) => void;
const selectedPairs = new WeakMap<RTCPeerConnection, Set<PairListener>>();

/** The candidate pair the connection uses, from a getStats() report. */
function selectedPairRow(stats: RTCStatsReport) {
  const selectedIds = new Set<string>();
  const nominatedIds = new Set<string>();
  stats.forEach((row) => {
    if (row.type === "transport" && row.selectedCandidatePairId)
      selectedIds.add(row.selectedCandidatePairId);
    if (
      row.type === "candidate-pair" &&
      row.state === "succeeded" &&
      row.nominated
    )
      nominatedIds.add(row.id);
  });
  // Both ICE generations may still have nominated pairs during a restart.
  // Iteration order cannot show which pair carries the data channel.
  const ids = selectedIds.size ? selectedIds : nominatedIds;
  if (ids.size !== 1) return;
  const [id] = ids;
  const pair = stats.get(id);
  return pair ? { id: String(id), pair } : undefined;
}

/** An early diagnostic getStats() can leave Chromium's certificate check with a
 * cached pre-DTLS snapshot. Read the report already taken by the handshake. */
export function selectedIcePair(stats: RTCStatsReport) {
  try {
    const selected = selectedPairRow(stats);
    if (!selected) return;
    const { id, pair } = selected;
    const localType: unknown = stats.get(pair.localCandidateId)?.candidateType;
    const remoteType: unknown = stats.get(
      pair.remoteCandidateId,
    )?.candidateType;
    if (candidateType(localType) && candidateType(remoteType))
      return { id, localType, remoteType };
  } catch {
    /* Optional observations cannot interrupt certificate verification. */
  }
  return undefined;
}

/**
 * An IP address in one form, or undefined for anything else (a host name,
 * an mDNS name, a zone): IPv4 dotted decimal; IPv6 as the URL standard
 * serializes it (lowercase, compressed); an IPv4-mapped IPv6 address as its
 * IPv4 address.
 */
export function canonicalIp(value: string): string | undefined {
  const text = value
    .trim()
    .replace(/^\[|\]$/gu, "")
    .toLowerCase();
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/u.test(text)) {
    const parts = text.split(".").map(Number);
    return parts.every((part) => part <= 255) ? parts.join(".") : undefined;
  }
  if (!text.includes(":") || !URL.canParse(`http://[${text}]`)) return;
  const host = new URL(`http://[${text}]`).hostname.slice(1, -1);
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/u.exec(host);
  if (!mapped) return host;
  const [high, low] = [parseInt(mapped[1]!, 16), parseInt(mapped[2]!, 16)];
  return [high >> 8, high & 255, low >> 8, low & 255].join(".");
}

/**
 * Whether a link that may not use a relay runs through one, from its
 * selected pair. Each rule alone makes it relayed:
 * - a relayed candidate at either end;
 * - a remote address among the operators' relay addresses this browser
 *   knows (canonicalIp), whatever type the peer claimed for it;
 * - a peer-reflexive remote the peer never named (`signalled`): that is how
 *   a peer that reaches this browser from a relay without naming it shows.
 * A browser cannot tell a relay's address from any other it does not know:
 * a peer that names its allocation's address as a host or server-reflexive
 * candidate passes unless that address is known. Addresses are compared
 * here and never reported.
 */
export function throughRelay(
  stats: RTCStatsReport,
  relayAddresses: ReadonlySet<string>,
  signalled: ReadonlySet<string>,
): boolean | undefined {
  try {
    const selected = selectedPairRow(stats);
    const local = selected && stats.get(selected.pair.localCandidateId);
    const remote = selected && stats.get(selected.pair.remoteCandidateId);
    if (!local || !remote) return undefined;
    if (local.candidateType === "relay" || remote.candidateType === "relay")
      return true;
    const raw: unknown = remote.address ?? remote.ip;
    const address = typeof raw === "string" ? canonicalIp(raw) : undefined;
    return (
      (!!address && relayAddresses.has(address)) ||
      (remote.candidateType === "prflx" && !(address && signalled.has(address)))
    );
  } catch {
    return undefined;
  }
}

/** Hear every selected pair a getStats() sample of this connection reports. */
export function onSelectedIcePair(
  pc: RTCPeerConnection,
  listener: PairListener,
  signal: AbortSignal,
) {
  if (signal.aborted) return;
  const listeners = selectedPairs.get(pc) ?? new Set<PairListener>();
  listeners.add(listener);
  selectedPairs.set(pc, listeners);
  signal.addEventListener(
    "abort",
    () => {
      listeners.delete(listener);
      if (!listeners.size && selectedPairs.get(pc) === listeners)
        selectedPairs.delete(pc);
    },
    { once: true },
  );
}

export function reportIceStats(pc: RTCPeerConnection, stats: RTCStatsReport) {
  const pair = selectedIcePair(stats);
  if (pair)
    for (const listener of selectedPairs.get(pc) ?? [])
      listener({ localType: pair.localType, remoteType: pair.remoteType });
}

export function observeIceConnection(
  pc: RTCPeerConnection,
  observe: (event: IceObservation) => void,
  signal: AbortSignal,
) {
  if (signal.aborted) return;
  const counts = { host: 0, srflx: 0, prflx: 0, relay: 0 };
  let globalIPv6 = false;
  let phase: IceObservation["stage"] | undefined;
  let selected: PairTypes | undefined;
  function report() {
    if (!phase || signal.aborted) return;
    try {
      observe({
        stage: phase,
        detail: {
          hostCandidates: counts.host,
          srflxCandidates: counts.srflx,
          prflxCandidates: counts.prflx,
          relayCandidates: counts.relay,
          globalIPv6,
          ...(phase === "ice-connected" && selected),
        },
      });
    } catch {
      /* An observer cannot interrupt negotiation. */
    }
  }
  function state() {
    const ice = pc.iceConnectionState;
    const next =
      ice === "failed"
        ? "ice-failed"
        : ice === "connected" || ice === "completed"
          ? "ice-connected"
          : pc.iceGatheringState === "gathering" && !phase
            ? "ice-gathering"
            : undefined;
    if (!next) return;
    if (phase !== next) {
      phase = next;
      report();
    }
  }
  pc.addEventListener("icegatheringstatechange", state, { signal });
  pc.addEventListener("iceconnectionstatechange", state, { signal });
  pc.addEventListener(
    "icecandidate",
    ({ candidate }) => {
      if (!candidate || !candidateType(candidate.type)) return;
      counts[candidate.type]++;
      globalIPv6 ||= /^\[?[23][0-9a-f]{3}:/i.test(candidate.address ?? "");
      phase ??= "ice-gathering";
      report();
    },
    { signal },
  );
  const receive = (pair: PairTypes) => {
    selected = pair;
    if (phase === "ice-connected") report();
  };
  const listeners = selectedPairs.get(pc) ?? new Set<PairListener>();
  listeners.add(receive);
  selectedPairs.set(pc, listeners);
  signal.addEventListener(
    "abort",
    () => {
      listeners.delete(receive);
      if (!listeners.size) selectedPairs.delete(pc);
    },
    { once: true },
  );
  state();
  // Standalone sessions that do their own binding can take a sample once
  // authenticated. Named rooms and blind introductions share their existing one.
  return async () => {
    if (signal.aborted) return;
    try {
      reportIceStats(pc, await pc.getStats());
    } catch {
      /* Some engines omit candidate-pair stats. */
    }
  };
}
