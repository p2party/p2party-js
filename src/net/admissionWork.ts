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

/**
 * Search the server's SHA-512/v2 nonce space with the native digest for `ms`:
 * the nonce in hex, or undefined. A worker runs this function's own source,
 * so it uses nothing outside itself. Without a worker it runs on the page,
 * whose event loop a digest may not reach until the search ends (Chromium
 * resolves one without a turn): `turn` is called every few ms of work.
 */
async function search(
  challenge: string,
  difficulty: number,
  ms: number,
  turn?: () => Promise<void>,
): Promise<string | undefined> {
  const deadline = performance.now() + ms;
  const encoder = new TextEncoder();
  const domain = encoder.encode("p2party/admission/work/v2\0");
  const hash = await crypto.subtle.digest("SHA-512", encoder.encode(challenge));
  const input = new Uint8Array(domain.length + hash.byteLength + 8);
  input.set(domain);
  input.set(new Uint8Array(hash), domain.length);
  const nonce = new DataView(input.buffer, input.length - 8);
  const batchSize = 64;
  let since = performance.now();
  // 2^32 candidates is far beyond a single 30 s grant. The high nonce word
  // stays zero; the low word is big endian, as it is in the server verifier.
  for (let base = 0; base < 2 ** 32; base += batchSize) {
    const now = performance.now();
    if (now >= deadline) return undefined;
    if (turn && now - since >= 8) {
      await turn();
      since = performance.now();
    }
    const batch: Promise<ArrayBuffer>[] = [];
    for (let i = 0; i < batchSize; i++) {
      nonce.setUint32(4, base + i);
      // WebCrypto copies the input when digest() is invoked.
      batch.push(crypto.subtle.digest("SHA-512", input));
    }
    const results = await Promise.all(batch);
    for (let i = 0; i < results.length; i++) {
      const digest = new Uint8Array(results[i]);
      const prefix = (digest[0] << 16) | (digest[1] << 8) | digest[2];
      if (prefix >>> (24 - difficulty) === 0)
        return (base + i).toString(16).padStart(16, "0");
    }
  }
  return undefined;
}

/** What a worker says: the search's result, or that it could not search. */
type Found = { nonce?: string; failed?: true };

/**
 * {@link search} in a worker of its own, which ends with the search or the
 * signal. Undefined when no worker could do it (none in this runtime, one a
 * content policy refuses, one without WebCrypto): the page searches then.
 */
async function inWorker(
  challenge: string,
  difficulty: number,
  ms: number,
  signal?: AbortSignal,
): Promise<Found | undefined> {
  if (typeof Worker !== "function") return undefined;
  const url = URL.createObjectURL(
    new Blob(
      [
        `const search = ${search.toString()};
onmessage = async ({ data }) => {
  try {
    postMessage({ nonce: await search(...data) });
  } catch {
    postMessage({ failed: true });
  }
};`,
      ],
      { type: "text/javascript" },
    ),
  );
  let worker: Worker;
  try {
    worker = new Worker(url, { name: "p2party-admission-work" });
  } catch {
    URL.revokeObjectURL(url);
    return undefined;
  }
  const found = Promise.withResolvers<Found | undefined>();
  const stop = () => found.reject(signal!.reason);
  signal?.addEventListener("abort", stop, { once: true });
  worker.onmessage = ({ data }: MessageEvent<Found>) =>
    found.resolve(data.failed ? undefined : data);
  worker.onerror = (event) => {
    event.preventDefault();
    found.resolve(undefined);
  };
  worker.postMessage([challenge, difficulty, ms]);
  try {
    return await found.promise;
  } finally {
    signal?.removeEventListener("abort", stop);
    worker.terminate();
    URL.revokeObjectURL(url);
  }
}

/**
 * Solve the server's admission challenge: in a worker, so that the page goes
 * on (loading what comes next, drawing) while it searches; on the page,
 * turn by turn, where there is none.
 */
export async function solveAdmissionWork(
  value: AdmissionChallenge,
  { signal }: { signal?: AbortSignal } = {},
): Promise<{ challenge: string; nonce: string }> {
  const { challenge, difficulty } = readAdmissionChallenge(value);
  signal?.throwIfAborted();
  // The issuer enforces its signed expiry on its clock. A client with a skewed
  // wall clock still spends at most one challenge lifetime on this search.
  const deadline = performance.now() + 30_000;
  const found =
    (await inWorker(challenge, difficulty, 30_000, signal)) ??
    ({
      nonce: await search(
        challenge,
        difficulty,
        deadline - performance.now(),
        async () => {
          signal?.throwIfAborted();
          await new Promise((resolve) => setTimeout(resolve, 0));
          signal?.throwIfAborted();
        },
      ),
    } satisfies Found);
  signal?.throwIfAborted();
  if (found.nonce === undefined)
    throw new Error("Admission challenge timed out");
  return { challenge, nonce: found.nonce };
}
