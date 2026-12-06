import {
  RATCHET_ROOT_SUITE_MLKEM512,
  RATCHET_ROOT_SUITE_MLKEM768,
  RATCHET_ROOT_SUITE_MLKEM1024,
  type RatchetRootSuite,
} from "@p2party/protocol";

/**
 * The post-quantum mode of a session: the one authenticated hybrid bootstrap
 * suite a room fixes for every edge in it. Peers never negotiate, downgrade, or fall back: a policy
 * mismatch changes the transcript and makes the handshake fail closed.
 */
export type PqMode = "hybrid-mlkem512" | "hybrid-mlkem768" | "hybrid-mlkem1024";
export const pqModeToParameterSet = (mode: PqMode): 512 | 768 | 1024 => {
  if (mode === "hybrid-mlkem512") return 512;
  if (mode === "hybrid-mlkem768") return 768;
  if (mode === "hybrid-mlkem1024") return 1024;
  throw new Error("pqMode: unsupported PQ mode");
};

export const pqModeToRootSuite = (mode: PqMode): RatchetRootSuite => {
  if (mode === "hybrid-mlkem512") return RATCHET_ROOT_SUITE_MLKEM512;
  if (mode === "hybrid-mlkem768") return RATCHET_ROOT_SUITE_MLKEM768;
  if (mode === "hybrid-mlkem1024") return RATCHET_ROOT_SUITE_MLKEM1024;
  throw new Error("pqMode: unsupported PQ mode");
};

export const rootSuiteToPqMode = (suite: RatchetRootSuite): PqMode => {
  if (suite === RATCHET_ROOT_SUITE_MLKEM512) return "hybrid-mlkem512";
  if (suite === RATCHET_ROOT_SUITE_MLKEM768) return "hybrid-mlkem768";
  if (suite === RATCHET_ROOT_SUITE_MLKEM1024) return "hybrid-mlkem1024";
  throw new Error("pqMode: unsupported ratchet root suite");
};
