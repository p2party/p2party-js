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

type PairTypes = {
  localType: RTCIceCandidateType;
  remoteType: RTCIceCandidateType;
};
type PairListener = (pair: PairTypes) => void;
const selectedPairs = new WeakMap<RTCPeerConnection, Set<PairListener>>();

/** An early diagnostic getStats() can leave Chromium's certificate check with a
 * cached pre-DTLS snapshot. Read the report already taken by the handshake. */
export function reportIceStats(pc: RTCPeerConnection, stats: RTCStatsReport) {
  const listeners = selectedPairs.get(pc);
  if (!listeners) return;
  try {
    let selectedId: string | undefined;
    let nominatedId: string | undefined;
    stats.forEach((row) => {
      if (row.type === "transport" && row.selectedCandidatePairId)
        selectedId = row.selectedCandidatePairId;
      if (
        row.type === "candidate-pair" &&
        row.state === "succeeded" &&
        row.nominated
      )
        nominatedId = row.id;
    });
    const id = selectedId ?? nominatedId;
    const pair = id && stats.get(id);
    if (!pair) return;
    const localType: unknown = stats.get(pair.localCandidateId)?.candidateType;
    const remoteType: unknown = stats.get(
      pair.remoteCandidateId,
    )?.candidateType;
    if (candidateType(localType) && candidateType(remoteType))
      for (const listener of listeners) listener({ localType, remoteType });
  } catch {
    /* Optional observations cannot interrupt certificate verification. */
  }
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
