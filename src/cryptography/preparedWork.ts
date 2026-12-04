/**
 * Secret material computed in the background for exactly one later use, such
 * as the KEM encapsulations to a peer's advertised prekey. An encapsulation
 * does not depend on the message, so it can run as soon as the prekey arrives,
 * and the send only derives keys and seals.
 *
 * Exactly one party owns the result: whoever takes it, or nobody once it is
 * cancelled. A cancelled result is wiped at once if it exists, otherwise as
 * soon as it arrives. Work that fails yields null, and the caller computes the
 * material itself.
 */
export interface PreparedWork<T> {
  /** Hand the result to the caller, who must wipe it. Null after a cancel or a second take. */
  take(): Promise<T | null>;
  /** Wipe the result now, or when it arrives. Idempotent; a no-op after take. */
  cancel(): void;
}

export const prepareWork = <T extends object>(
  work: () => Promise<T>,
  wipe: (value: T) => void,
): PreparedWork<T> => {
  // Asserted, not narrowed: take() and cancel() change it during `work`.
  let state = "pending" as "pending" | "taken" | "cancelled";
  /** A finished result nobody has taken yet. */
  let ready: T | undefined;
  const result = (async (): Promise<T | null> => {
    let produced: T;
    try {
      produced = await work();
    } catch {
      return null;
    }
    if (state === "cancelled") {
      wipe(produced);
      return null;
    }
    if (state === "pending") ready = produced;
    return produced;
  })();
  return {
    take() {
      if (state !== "pending") return Promise.resolve(null);
      state = "taken";
      ready = undefined;
      return result;
    },
    cancel() {
      if (state !== "pending") return;
      state = "cancelled";
      const value = ready;
      ready = undefined;
      if (value) wipe(value);
    },
  };
};
