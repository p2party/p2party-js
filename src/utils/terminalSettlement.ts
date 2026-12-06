export type TerminalSettlementStep = () => void | Promise<void>;

/**
 * Run every fail-closed teardown step in order, even when an earlier storage or
 * transport cleanup fails. The caller receives all failures only after the
 * local terminal state has been attempted everywhere.
 */
export const runTerminalSettlement = async (
  message: string,
  steps: readonly TerminalSettlementStep[],
): Promise<void> => {
  const failures: unknown[] = [];
  for (const step of steps) {
    try {
      await step();
    } catch (error) {
      failures.push(error);
    }
  }
  if (failures.length > 0) throw new AggregateError(failures, message);
};

export interface IdentityPurgeSettlement {
  /** The X25519 identity the Ed25519 key cross-signed (D2=B). */
  readonly deleteIdentityX25519: TerminalSettlementStep;
  readonly deleteIdentityEd25519: TerminalSettlementStep;
  /**
   * The non-secret record of how the purged identity was created. It describes
   * a key that no longer exists, so leaving it behind would let the next
   * identity inherit a stale claim about whether it can be backed up.
   */
  readonly deleteIdentityDerivation: TerminalSettlementStep;
}

/** Delete the identity, every step attempted, the failures rejected together. */
export const runIdentityPurgeSettlement = async (
  steps: IdentityPurgeSettlement,
): Promise<void> =>
  runTerminalSettlement("Identity purge did not fully settle", [
    steps.deleteIdentityX25519,
    steps.deleteIdentityEd25519,
    steps.deleteIdentityDerivation,
  ]);
