/**
 * A big-endian byte writer and reader, one of each for every package: the
 * canonical encodings of @p2party/rendezvous and the encrypted checkpoints
 * of @p2party/session write and read through them.
 *
 * Both hold copies, never a caller's buffer: the writer copies each part it
 * is given and wipes the copies once `finish` has joined them; the reader
 * reads its own copy of the input, hands out copies, and `destroy` wipes it.
 * What either refuses goes to the caller's `fail`, which throws the
 * caller's own error.
 */

/** What a ByteWriter or ByteReader refuses. */
export type ByteRefusal =
  | { readonly problem: "too long"; readonly maximum: number }
  | {
      readonly problem: "out of range";
      readonly width: "u8" | "u16" | "u32" | "u64";
    }
  | { readonly problem: "truncated"; readonly at: string };

/** Throws the caller's error for a refusal; never returns. */
export type ByteFailure = (refusal: ByteRefusal) => never;

const WIDTHS = { u8: 1, u16: 2, u32: 4 } as const;

export class ByteWriter {
  readonly #parts: Uint8Array[] = [];
  #length = 0;
  readonly #maximum: number;
  readonly #fail: ByteFailure;

  /**
   * @param maximum - The most bytes the writer holds; one more is refused
   *   as "too long", before it is copied
   * @param fail - Throws the caller's error for a refusal
   */
  constructor(maximum: number, fail: ByteFailure) {
    this.#maximum = maximum;
    this.#fail = fail;
  }

  /** The bytes written so far. */
  get length(): number {
    return this.#length;
  }

  /** A copy of `value`, appended. */
  bytes(value: Uint8Array): void {
    if (this.#length + value.length > this.#maximum)
      this.#fail({ problem: "too long", maximum: this.#maximum });
    this.#parts.push(Uint8Array.from(value));
    this.#length += value.length;
  }

  #unsigned(width: keyof typeof WIDTHS, value: number): void {
    const size = WIDTHS[width];
    if (!Number.isInteger(value) || value < 0 || value >= 2 ** (8 * size))
      this.#fail({ problem: "out of range", width });
    const bytes = new Uint8Array(size);
    for (let index = size - 1, rest = value; index >= 0; index--) {
      bytes[index] = rest % 256;
      rest = Math.floor(rest / 256);
    }
    this.bytes(bytes);
    bytes.fill(0);
  }

  /** One byte, 0 to 255. */
  u8(value: number): void {
    this.#unsigned("u8", value);
  }

  /** Two bytes, big-endian. */
  u16(value: number): void {
    this.#unsigned("u16", value);
  }

  /** Four bytes, big-endian. */
  u32(value: number): void {
    this.#unsigned("u32", value);
  }

  /** Eight bytes, big-endian. */
  u64(value: bigint): void {
    if (
      typeof value !== "bigint" ||
      value < 0n ||
      value > 0xffff_ffff_ffff_ffffn
    )
      this.#fail({ problem: "out of range", width: "u64" });
    const bytes = new Uint8Array(8);
    new DataView(bytes.buffer).setBigUint64(0, value, false);
    this.bytes(bytes);
    bytes.fill(0);
  }

  /** Everything written, in one new array; the writer's copies are wiped
   * and it starts empty again. */
  finish(): Uint8Array<ArrayBuffer> {
    const output = new Uint8Array(this.#length);
    let offset = 0;
    try {
      for (const part of this.#parts) {
        output.set(part, offset);
        offset += part.length;
      }
      return output;
    } finally {
      for (const part of this.#parts) part.fill(0);
      this.#parts.length = 0;
      this.#length = 0;
    }
  }
}

export class ByteReader {
  readonly #bytes: Uint8Array;
  #offset = 0;
  readonly #fail: ByteFailure;

  /**
   * @param value - The bytes to read, copied at once
   * @param fail - Throws the caller's error for a refusal
   */
  constructor(value: Uint8Array, fail: ByteFailure) {
    this.#bytes = Uint8Array.from(value);
    this.#fail = fail;
  }

  /** The bytes read so far. */
  get offset(): number {
    return this.#offset;
  }

  /** The length of the input. */
  get length(): number {
    return this.#bytes.length;
  }

  /** A copy of the next `count` bytes; fewer left is refused as
   * "truncated", at `at`. */
  take(count: number, at = ""): Uint8Array<ArrayBuffer> {
    if (
      !Number.isSafeInteger(count) ||
      count < 0 ||
      this.#offset + count > this.#bytes.length
    )
      this.#fail({ problem: "truncated", at });
    const result = this.#bytes.slice(this.#offset, this.#offset + count);
    this.#offset += count;
    return result;
  }

  #unsigned(width: keyof typeof WIDTHS, at: string): number {
    const bytes = this.take(WIDTHS[width], at);
    let value = 0;
    for (const byte of bytes) value = value * 256 + byte;
    bytes.fill(0);
    return value;
  }

  /** One byte. */
  u8(at = ""): number {
    return this.#unsigned("u8", at);
  }

  /** Two bytes, big-endian. */
  u16(at = ""): number {
    return this.#unsigned("u16", at);
  }

  /** Four bytes, big-endian. */
  u32(at = ""): number {
    return this.#unsigned("u32", at);
  }

  /** Eight bytes, big-endian. */
  u64(at = ""): bigint {
    const bytes = this.take(8, at);
    const value = new DataView(bytes.buffer).getBigUint64(0, false);
    bytes.fill(0);
    return value;
  }

  /** Wipes the reader's copy; nothing more can be read. */
  destroy(): void {
    this.#bytes.fill(0);
    this.#offset = this.#bytes.length;
  }
}
