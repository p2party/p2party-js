import type { P2PartySession } from "../session";

/**
 * An unpadded lane beside a session's uniform cells: short records under
 * AES-256-GCM keys the session exports, one per direction, with the record's
 * sequence number as its nonce. The receiver accepts only the next number,
 * so a record is never replayed, dropped unnoticed or reordered.
 *
 * A room hop carries every record that is not sealed content this way; a
 * door session carries trickled connection candidates and its outcome.
 */
export class ControlLane {
  private sent = 0;
  private received = 0;
  private constructor(
    private readonly tag: number,
    private readonly sendKey: CryptoKey,
    private readonly receiveKey: CryptoKey,
  ) {}
  /**
   * @param label the export label of this lane; each direction appends the
   *   name of the side that sends on it.
   * @param first whether this end is the first of `sides`.
   * @param tag the record's first byte, bound into every record.
   */
  static async create(
    session: Pick<P2PartySession, "exportSecret">,
    label: string,
    sides: readonly [string, string],
    first: boolean,
    tag: number,
  ) {
    const key = async (side: string, usage: KeyUsage) => {
      const secret = await session.exportSecret(label + side);
      try {
        return await crypto.subtle.importKey(
          "raw",
          Uint8Array.from(secret.subarray(0, 32)),
          "AES-GCM",
          false,
          [usage],
        );
      } finally {
        secret.fill(0);
      }
    };
    const [mine, theirs] = first ? sides : [sides[1], sides[0]];
    return new ControlLane(
      tag,
      await key(mine, "encrypt"),
      await key(theirs, "decrypt"),
    );
  }
  private params(seq: number): AesGcmParams {
    const iv = new Uint8Array(12);
    new DataView(iv.buffer).setUint32(8, seq);
    const aad = new Uint8Array(5);
    aad[0] = this.tag;
    new DataView(aad.buffer).setUint32(1, seq);
    return { name: "AES-GCM", iv, additionalData: aad };
  }
  /** `tag ‖ u32 seq ‖ AES-256-GCM(piece)`. */
  async seal(piece: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
    const seq = this.sent++;
    if (seq > 0xffff_ffff) throw Error("The lane used up its records.");
    const sealed = new Uint8Array(
      await crypto.subtle.encrypt(
        this.params(seq),
        this.sendKey,
        Uint8Array.from(piece),
      ),
    );
    const record = new Uint8Array(5 + sealed.length);
    record[0] = this.tag;
    new DataView(record.buffer).setUint32(1, seq);
    record.set(sealed, 5);
    return record;
  }
  async open(record: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
    if (record.length < 5 + 16 || record[0] !== this.tag)
      throw Error("Invalid control record.");
    const seq = new DataView(record.buffer, record.byteOffset + 1, 4).getUint32(
      0,
    );
    if (seq !== this.received) throw Error("A control record is out of order.");
    const plain = new Uint8Array(
      await crypto.subtle.decrypt(
        this.params(seq),
        this.receiveKey,
        Uint8Array.from(record.subarray(5)),
      ),
    );
    this.received++;
    return plain;
  }
}
