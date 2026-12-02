/**
 * A gateway stamps its anonymous HTTPS descriptor response immediately before
 * sending it. Its UTC reading happened somewhere between our request and reply.
 * Intersect the two stores' intervals without assuming symmetric mobile paths.
 * This clock is for the carrier schedule; credential validity stays on device time.
 */
export function pairedStoreClock(maxSkewMs: number) {
  const samples = new Map<string, { earliest: number; latest: number }>();
  let originMs: number | undefined;
  let problem: Error | undefined;
  let uncertain = false;
  return {
    nowMs: () =>
      BigInt(
        Math.floor(
          originMs === undefined ? Date.now() : originMs + performance.now(),
        ),
      ),
    get uncertain() {
      return uncertain;
    },
    get problem() {
      return problem;
    },
    observe(
      store: string,
      value: string | null,
      sent: number,
      received: number,
    ) {
      if (!value || !/^\d{13}$/u.test(value) || samples.has(store)) return;
      const stamp = Number(value);
      samples.set(store, {
        earliest: stamp - received,
        latest: stamp + 1 - sent,
      });
      if (samples.size !== 2) return;
      const [a, b] = [...samples.values()];
      const low = Math.max(a.earliest, b.earliest);
      const high = Math.min(a.latest, b.latest);
      if (low - high > maxSkewMs) {
        problem = Error(
          "The introduction servers disagree about the time. Try again shortly.",
        );
        return;
      }
      const local = Date.now() - performance.now();
      if (high - low > 2 * maxSkewMs) {
        // A wide interval still corrects a whole-window offset. Keep plausible
        // device time; otherwise make a best-effort scheduling estimate. The
        // signed store checks remain mandatory on every carrier exchange.
        uncertain = true;
        if (local >= low - maxSkewMs && local <= high + maxSkewMs) return;
      }
      originMs = (low + high) / 2;
    },
  };
}
