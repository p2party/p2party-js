export interface AdmissionChallenge {
  challenge: string;
  difficulty: number;
  expiresAt: number;
}

export function readAdmissionChallenge(value: unknown): AdmissionChallenge {
  if (!value || typeof value !== "object")
    throw new Error("Missing admission challenge");
  const { challenge, difficulty, expiresAt } =
    value as Partial<AdmissionChallenge>;
  if (
    typeof challenge !== "string" ||
    !challenge.length ||
    challenge.length > 2048 ||
    typeof difficulty !== "number" ||
    !Number.isInteger(difficulty) ||
    difficulty < 1 ||
    difficulty > 24 ||
    typeof expiresAt !== "number" ||
    !Number.isSafeInteger(expiresAt) ||
    expiresAt <= 0
  )
    throw new Error("Invalid admission challenge");
  return { challenge, difficulty, expiresAt };
}

/** Search the server's SHA-512/v2 nonce space with the browser's native digest. */
export async function solveAdmissionWork(
  value: AdmissionChallenge,
  { signal }: { signal?: AbortSignal } = {},
): Promise<{ challenge: string; nonce: string }> {
  const { challenge, difficulty } = readAdmissionChallenge(value);
  signal?.throwIfAborted();
  // The issuer enforces its signed expiry on its clock. A client with a skewed
  // wall clock still spends at most one challenge lifetime on this search.
  const deadline = performance.now() + 30_000;
  const encoder = new TextEncoder();
  const domain = encoder.encode("p2party/admission/work/v2\0");
  const hash = await crypto.subtle.digest("SHA-512", encoder.encode(challenge));
  const input = new Uint8Array(domain.length + hash.byteLength + 8);
  input.set(domain);
  input.set(new Uint8Array(hash), domain.length);
  const nonce = new DataView(input.buffer, input.length - 8);
  const batchSize = 64;
  // 2^32 candidates is far beyond a single 30 s grant. The high nonce word
  // stays zero; the low word is big endian, as it is in the server verifier.
  for (let base = 0; base < 2 ** 32; base += batchSize) {
    signal?.throwIfAborted();
    if (performance.now() >= deadline) break;
    const batch: Promise<ArrayBuffer>[] = [];
    for (let i = 0; i < batchSize; i++) {
      nonce.setUint32(4, base + i);
      // WebCrypto copies the input when digest() is invoked.
      batch.push(crypto.subtle.digest("SHA-512", input));
    }
    const results = await Promise.all(batch);
    signal?.throwIfAborted();
    for (let i = 0; i < results.length; i++) {
      const digest = new Uint8Array(results[i]);
      const prefix = (digest[0] << 16) | (digest[1] << 8) | digest[2];
      if (prefix >>> (24 - difficulty) === 0)
        return { challenge, nonce: (base + i).toString(16).padStart(16, "0") };
    }
  }
  throw new Error("Admission challenge timed out");
}
