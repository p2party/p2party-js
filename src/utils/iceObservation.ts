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

export function observeIceConnection(
  pc: RTCPeerConnection,
  observe: (event: IceObservation) => void,
  signal: AbortSignal,
) {
  if (signal.aborted) return;
  const counts = { host: 0, srflx: 0, prflx: 0, relay: 0 };
  let globalIPv6 = false;
  let phase: IceObservation["stage"] | undefined;
  function report(pair?: {
    localType: RTCIceCandidateType;
    remoteType: RTCIceCandidateType;
  }) {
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
          ...pair,
        },
      });
    } catch {
      /* An observer cannot interrupt negotiation. */
    }
  }
  async function selectedPair() {
    try {
      const stats = await pc.getStats();
      if (phase !== "ice-connected" || signal.aborted) return;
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
      const localType: unknown = stats.get(
        pair.localCandidateId,
      )?.candidateType;
      const remoteType: unknown = stats.get(
        pair.remoteCandidateId,
      )?.candidateType;
      if (candidateType(localType) && candidateType(remoteType))
        report({ localType, remoteType });
    } catch {
      /* Some engines omit candidate-pair stats. */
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
    if (next === "ice-connected") void selectedPair();
  }
  pc.addEventListener("icegatheringstatechange", state, { signal });
  pc.addEventListener("iceconnectionstatechange", state, { signal });
  pc.addEventListener(
    "icecandidate",
    ({ candidate }) => {
      if (!candidate || !candidateType(candidate.type)) return;
      counts[candidate.type]++;
      globalIPv6 ||= /^[23][0-9a-f]{3}:/i.test(candidate.address ?? "");
      phase ??= "ice-gathering";
      report();
    },
    { signal },
  );
  state();
}
