import {
  contactSuites,
  type ContactSignatureProvider,
} from "../../packages/rooms/src/sdk";

/**
 * The test contact signer of tests/rooms/support/contactProvider.ts, for the
 * browser: the same keys and the same signatures, byte for byte. It is not a
 * signature scheme; read that file before relying on it.
 *
 * The provider interface is synchronous and the browser has no synchronous
 * SHA-512 (WebCrypto's is asynchronous, and Bun's browser stand-in for
 * `node:crypto` cannot build a hash), so this file carries a plain one.
 */

// SHA-512 (FIPS 180-4) in 32-bit halves. The constants are the first 64
// bits of the fractional parts of the square roots (initial value) and cube
// roots (round constants) of the first primes, computed here.
const primes: bigint[] = [];
for (let n = 2n; primes.length < 80; n++)
  if (primes.every((p) => n % p !== 0n)) primes.push(n);
const root = (value: bigint, degree: bigint) => {
  // Integer Newton iteration from above: floor(value ** (1 / degree)).
  let x = 1n << (BigInt(value.toString(2).length) / degree + 1n);
  for (;;) {
    const next = ((degree - 1n) * x + value / x ** (degree - 1n)) / degree;
    if (next >= x) return x;
    x = next;
  }
};
const halves = (values: bigint[]) => {
  const out = new Int32Array(values.length * 2);
  values.forEach((value, i) => {
    out[2 * i] = Number((value >> 32n) & 0xffffffffn) | 0;
    out[2 * i + 1] = Number(value & 0xffffffffn) | 0;
  });
  return out;
};
const MASK = (1n << 64n) - 1n;
const IV = halves(primes.slice(0, 8).map((p) => root(p << 128n, 2n) & MASK));
const K = halves(primes.map((p) => root(p << 192n, 3n) & MASK));

const rotate = (h: number, l: number, n: number): [number, number] =>
  n < 32
    ? [(h >>> n) | (l << (32 - n)), (l >>> n) | (h << (32 - n))]
    : [(l >>> (n - 32)) | (h << (64 - n)), (h >>> (n - 32)) | (l << (64 - n))];
const shift = (h: number, l: number, n: number): [number, number] => [
  h >>> n,
  (l >>> n) | (h << (32 - n)),
];
const xor3 = (
  a: [number, number],
  b: [number, number],
  c: [number, number],
): [number, number] => [a[0] ^ b[0] ^ c[0], a[1] ^ b[1] ^ c[1]];
/** The 64-bit sum of the given (high, low) pairs. */
const add = (...terms: [number, number][]): [number, number] => {
  let high = 0,
    low = 0;
  for (const [h, l] of terms) {
    high += h >>> 0;
    low += l >>> 0;
  }
  return [(high + Math.floor(low / 0x100000000)) | 0, low | 0];
};

function compress(state: Int32Array, block: DataView, w: Int32Array) {
  for (let t = 0; t < 16; t++) {
    w[2 * t] = block.getInt32(8 * t);
    w[2 * t + 1] = block.getInt32(8 * t + 4);
  }
  const at = (t: number): [number, number] => [w[2 * t], w[2 * t + 1]];
  for (let t = 16; t < 80; t++) {
    const [h2, l2] = at(t - 2),
      [h15, l15] = at(t - 15);
    const s1 = xor3(rotate(h2, l2, 19), rotate(h2, l2, 61), shift(h2, l2, 6));
    const s0 = xor3(
      rotate(h15, l15, 1),
      rotate(h15, l15, 8),
      shift(h15, l15, 7),
    );
    [w[2 * t], w[2 * t + 1]] = add(s1, at(t - 7), s0, at(t - 16));
  }
  const v: [number, number][] = Array.from({ length: 8 }, (_, i) => [
    state[2 * i],
    state[2 * i + 1],
  ]);
  for (let t = 0; t < 80; t++) {
    const [a, b, c, d, e, f, g, h] = v;
    const sum1 = xor3(
      rotate(e[0], e[1], 14),
      rotate(e[0], e[1], 18),
      rotate(e[0], e[1], 41),
    );
    const choose: [number, number] = [
      (e[0] & f[0]) ^ (~e[0] & g[0]),
      (e[1] & f[1]) ^ (~e[1] & g[1]),
    ];
    const t1 = add(h, sum1, choose, [K[2 * t], K[2 * t + 1]], at(t));
    const sum0 = xor3(
      rotate(a[0], a[1], 28),
      rotate(a[0], a[1], 34),
      rotate(a[0], a[1], 39),
    );
    const majority: [number, number] = [
      (a[0] & b[0]) ^ (a[0] & c[0]) ^ (b[0] & c[0]),
      (a[1] & b[1]) ^ (a[1] & c[1]) ^ (b[1] & c[1]),
    ];
    const t2 = add(sum0, majority);
    v.splice(0, 8, add(t1, t2), a, b, c, add(d, t1), e, f, g);
  }
  for (let i = 0; i < 8; i++)
    [state[2 * i], state[2 * i + 1]] = add(
      [state[2 * i], state[2 * i + 1]],
      v[i],
    );
}

/** SHA-512 of the parts, concatenated. */
export function sha512(...parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((n, part) => n + part.length, 0);
  const padded = new Uint8Array(Math.ceil((length + 17) / 128) * 128);
  let offset = 0;
  for (const part of parts) {
    padded.set(part, offset);
    offset += part.length;
  }
  padded[length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, Math.floor(length / 0x20000000));
  view.setUint32(padded.length - 4, (length * 8) >>> 0);
  const state = IV.slice(),
    w = new Int32Array(160);
  for (let at = 0; at < padded.length; at += 128)
    compress(state, new DataView(padded.buffer, at, 128), w);
  const out = new Uint8Array(64),
    digest = new DataView(out.buffer);
  state.forEach((word, i) => digest.setInt32(4 * i, word));
  return out;
}

// The rest follows tests/rooms/support/contactProvider.ts.
const suites = new Map<
  number,
  (typeof contactSuites)[keyof typeof contactSuites]
>(Object.values(contactSuites).map((profile) => [profile.id, profile]));
const expand = (length: number, ...parts: Uint8Array[]) => {
  const out = new Uint8Array(length);
  for (let block = 0, at = 0; at < length; block++) {
    const bytes = sha512(Uint8Array.of(block), ...parts);
    out.set(bytes.subarray(0, Math.min(bytes.length, length - at)), at);
    at += bytes.length;
  }
  return out;
};
const label = (text: string) => new TextEncoder().encode(text);
const profile = (suite: number) => {
  const found = suites.get(suite);
  if (!found) throw new Error("Unknown native signing suite");
  return found;
};
const signature = (
  suite: number,
  publicKey: Uint8Array,
  digest: Uint8Array,
  context: Uint8Array,
) =>
  expand(
    profile(suite).signature,
    label("test-signature"),
    Uint8Array.of(suite, context.length),
    context,
    publicKey,
    digest,
  );

export const browserContactProvider: ContactSignatureProvider = {
  openNativeKey(suite, seed) {
    if (seed.length !== profile(suite).seed)
      throw new Error("Wrong native seed length");
    const secret = Uint8Array.from(seed);
    const publicKey = expand(
      profile(suite).publicKey,
      label("test-public-key"),
      Uint8Array.of(suite),
      secret,
    );
    return {
      publicKey,
      sign: (digest, context) => signature(suite, publicKey, digest, context),
      lock: () => secret.fill(0),
    };
  },
  verifyNativeSignature(suite, received, digest, publicKey, context) {
    const expected = signature(suite, publicKey, digest, context);
    return (
      received.length === expected.length &&
      received.every((byte, index) => byte === expected[index])
    );
  },
};
