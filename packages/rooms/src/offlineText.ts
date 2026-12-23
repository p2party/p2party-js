import { joinBytes, randomBytes } from "@p2party/crypto";
import type { GroupReload } from "./groupReload";
import {
  rollingBytes,
  verifyRollingSignature,
  type RollingSigner,
} from "./rollingGroupKeys";
import {
  applyRollingCertificate,
  type RollingCertificate,
  type RollingView,
} from "./rollingGroupMembership";
import { verifyRollingText, type RollingText } from "./rollingGroupDelivery";
import { TEXT_BOARD_MAX_BYTES } from "./textBoard";

export const OFFLINE_TEXT_MS = 24 * 60 * 60_000;
const utf8 = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
type Bytes = Uint8Array<ArrayBuffer>;
type Key = { key: CryptoKey; epoch: number; ticket?: string };
const importSeed = (seed: Bytes) =>
  crypto.subtle.importKey("raw", seed, "HKDF", false, [
    "deriveKey",
    "deriveBits",
  ]);

// Either endpoint can clear one copy after delivery. Hashing a separate
// HKDF output supplies the public 32-byte salt without enlarging the cell.
// Publishing its preimage gives no message key or reusable room credential.
async function removal(
  seed: CryptoKey,
  iv: Bytes,
  signed: RollingText,
  to: string,
) {
  const proof = new Uint8Array(
    await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-512",
        salt: iv,
        info: rollingBytes("offline-text-removal/v1", [
          signed.anchor,
          signed.from,
          to,
          signed.id,
        ]),
      },
      seed,
      256,
    ),
  );
  const commitment = new Uint8Array(
    await crypto.subtle.digest("SHA-256", proof),
  );
  return { proof, commitment };
}

async function messageKey(
  seed: CryptoKey,
  salt: Bytes,
  anchor: string,
  from: string,
  to: string,
) {
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-512",
      salt,
      info: rollingBytes("offline-text/v1", [anchor, from, to]),
    },
    seed,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}
const offerBytes = (
  anchor: string,
  from: string,
  to: string,
  epoch: number,
  head: string,
  seed: string,
  ticket: string,
) =>
  rollingBytes("offline-text-key/v1", [
    anchor,
    from,
    to,
    epoch,
    head,
    seed,
    ticket,
  ]);

// The room and author are already bound to the direction key. Store the
// signed fields once, in binary, and recover the original record for normal
// signature and roster verification.
function unpack(
  raw: ArrayBuffer,
  roomId: string,
  anchor: string,
  from: string,
) {
  const bytes = new Uint8Array(raw);
  try {
    const end = 4 + new DataView(raw).getUint32(0);
    if (end + 144 >= bytes.length) throw Error("Truncated text.");
    const [expires, epoch, n, after, size, suffix] = JSON.parse(
      decoder.decode(bytes.subarray(4, end)),
    );
    const body = end + 144 + size;
    if (
      !Number.isSafeInteger(expires) ||
      !Number.isSafeInteger(epoch) ||
      !Number.isSafeInteger(size) ||
      size <= 0 ||
      body >= bytes.length ||
      !Array.isArray(suffix) ||
      suffix.length > 32
    )
      throw Error("Invalid stored text.");
    const record: RollingText = {
      roomId,
      anchor,
      from,
      epoch,
      n,
      after,
      head: bytes.subarray(end, end + 64).toHex(),
      salt: bytes.subarray(end + 64, end + 80).toHex(),
      id: bytes.subarray(end + 80, end + 144).toHex(),
      signature: bytes.subarray(end + 144, body).toHex(),
      text: decoder.decode(bytes.subarray(body)),
    };
    return { expires, record, suffix };
  } finally {
    bytes.fill(0);
  }
}

async function decrypt(
  cell: Bytes,
  seed: CryptoKey,
  anchor: string,
  from: string,
  to: string,
) {
  const key = await messageKey(seed, cell.subarray(0, 32), anchor, from, to);
  return crypto.subtle
    .decrypt(
      { name: "AES-GCM", iv: cell.subarray(32, 44) },
      key,
      cell.subarray(44),
    )
    .catch(() => undefined);
}

export class OfflineTextKeys {
  private incoming = new Map<string, CryptoKey>();
  private outgoing = new Map<string, Key>();
  constructor(
    private readonly vault: GroupReload,
    private readonly signer: RollingSigner,
    private readonly anchor: string,
  ) {}
  get peers() {
    return [...this.outgoing.keys()];
  }
  ticket(peer: string) {
    return this.outgoing.get(peer)?.ticket;
  }
  get canRead() {
    return !!this.incoming.size;
  }
  private path(from: string, to: string) {
    return [this.anchor, from, to];
  }
  async restore(peer: string) {
    const me = this.signer.identity;
    const inbound = await this.vault.loadTextKey(this.path(peer, me));
    if (inbound) {
      try {
        this.incoming.set(peer, await importSeed(inbound));
      } finally {
        inbound.fill(0);
      }
    }
    const outbound = await this.vault.loadTextKey(this.path(me, peer));
    if (outbound) {
      try {
        this.outgoing.set(peer, {
          key: await importSeed(outbound.subarray(8, 40)),
          ticket: decoder.decode(outbound.subarray(40)),
          epoch: Number(new DataView(outbound.buffer).getBigUint64(0)),
        });
      } finally {
        outbound.fill(0);
      }
    }
  }
  async forget(peer: string) {
    this.incoming.delete(peer);
    this.outgoing.delete(peer);
    const me = this.signer.identity;
    await Promise.all(
      [this.path(me, peer), this.path(peer, me)].map((path) =>
        this.vault.drop("offline-key", ...path),
      ),
    );
  }
  /** Save the inbound seed before advertising it, so pickup works even
   * if the recipient immediately loses its connection. */
  async offer(peer: string, v: RollingView, ticket = "") {
    const me = this.signer.identity;
    const path = this.path(peer, me);
    const prior = await this.vault.loadTextKey(path);
    const seed = prior ?? randomBytes(32);
    try {
      if (!prior) await this.vault.saveTextKey(path, seed);
      this.incoming.set(peer, await importSeed(seed));
      const hex = seed.toHex();
      const signature = await this.signer.sign(
        offerBytes(this.anchor, me, peer, v.epoch, v.head, hex, ticket),
      );
      return utf8.encode(JSON.stringify({ seed: hex, ticket, signature }));
    } finally {
      seed.fill(0);
    }
  }
  async accept(peer: string, v: RollingView, plain: Uint8Array) {
    const { seed, signature, ticket } = JSON.parse(decoder.decode(plain));
    if (typeof ticket !== "string" || !/^[a-zA-Z0-9_-]{0,4096}$/u.test(ticket))
      throw Error("Invalid alert ticket.");
    if (typeof seed !== "string" || !/^[0-9a-f]{64}$/u.test(seed))
      throw Error("Invalid offline key.");
    const me = this.signer.identity;
    await verifyRollingSignature(
      peer,
      offerBytes(this.anchor, peer, me, v.epoch, v.head, seed, ticket),
      signature,
    );
    if ((this.outgoing.get(peer)?.epoch ?? -1) > v.epoch) return;
    const bytes = new Uint8Array(40 + ticket.length);
    bytes.set(utf8.encode(ticket), 40);
    new DataView(bytes.buffer).setBigUint64(0, BigInt(v.epoch));
    bytes.set(Uint8Array.fromHex(seed), 8);
    try {
      await this.vault.saveTextKey(this.path(me, peer), bytes);
      this.outgoing.set(peer, {
        key: await importSeed(bytes.subarray(8, 40)),
        ticket,
        epoch: v.epoch,
      });
    } finally {
      bytes.fill(0);
    }
  }
  async seal(
    peer: string,
    signed: RollingText,
    chain: readonly RollingCertificate[],
    expires: number,
  ) {
    const target = this.outgoing.get(peer);
    if (
      !target ||
      signed.from !== this.signer.identity ||
      signed.anchor !== this.anchor
    )
      throw Error("No recipient key for this text.");
    const iv = randomBytes(12);
    const { commitment: salt } = await removal(target.key, iv, signed, peer);
    const key = await messageKey(
      target.key,
      salt,
      this.anchor,
      signed.from,
      peer,
    );
    // Keep UTF-8 separate so JSON escaping never multiplies a 256 KiB text.
    // Send a bounded certified suffix when the recipient missed a pause or
    // succession. A longer history must sync through the live room first.
    const body = joinBytes(
      Uint8Array.fromHex(signed.head),
      Uint8Array.fromHex(signed.salt),
      Uint8Array.fromHex(signed.id),
      Uint8Array.fromHex(signed.signature),
      utf8.encode(signed.text),
    );
    const pack = (suffix: RollingCertificate[]) =>
      utf8.encode(
        JSON.stringify([
          expires,
          signed.epoch,
          signed.n,
          signed.after,
          signed.signature.length / 2,
          suffix,
        ]),
      );
    let header = pack([]);
    if (target.epoch < signed.epoch && signed.epoch - target.epoch <= 32) {
      const extended = pack(chain.slice(target.epoch, signed.epoch));
      if (extended.length + body.length + 64 <= TEXT_BOARD_MAX_BYTES)
        header = extended;
    }
    const length = new Uint8Array(4);
    new DataView(length.buffer).setUint32(0, header.length);
    const plain = joinBytes(length, header, body);
    body.fill(0);
    try {
      const cipher = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        key,
        plain,
      );
      return joinBytes(salt, iv, new Uint8Array(cipher));
    } finally {
      plain.fill(0);
    }
  }
  /** Reconstruct only the receipt for the copy matching this live delivery. */
  async sentProof(peer: string, signed: RollingText, cell: Bytes) {
    const target = this.outgoing.get(peer);
    if (!target || cell.length < 65) return;
    const { proof, commitment } = await removal(
      target.key,
      cell.subarray(32, 44),
      signed,
      peer,
    );
    if (commitment.toHex() === cell.subarray(0, 32).toHex()) return proof;
    return;
  }
  /** Before retrying a stored wire, check it against the locally verified
   * outbox entry and the key for this particular recipient. */
  async matches(
    peer: string,
    signed: RollingText,
    cell: Bytes,
    expires: number,
  ) {
    const target = this.outgoing.get(peer);
    if (
      !target ||
      !(cell instanceof Uint8Array) ||
      cell.length < 65 ||
      cell.length > TEXT_BOARD_MAX_BYTES ||
      !Number.isSafeInteger(expires) ||
      expires > Date.now() + OFFLINE_TEXT_MS + 60_000
    )
      return false;
    const raw = await decrypt(cell, target.key, this.anchor, signed.from, peer);
    if (!raw) return false;
    const decoded = unpack(raw, signed.roomId, this.anchor, signed.from);
    const record = decoded.record;
    return (
      decoded.expires === expires &&
      record.id === signed.id &&
      record.head === signed.head &&
      record.epoch === signed.epoch &&
      record.n === signed.n &&
      record.after === signed.after &&
      record.salt === signed.salt &&
      record.signature === signed.signature &&
      record.text === signed.text
    );
  }
  /** No tag, address, membership ID, or message ID in the clear. Only
   * authenticated plaintext reaches the parser or the signature verifier. */
  async open(
    cell: Bytes,
    current: RollingView,
    historical: (
      epoch: number,
      head: string,
    ) => RollingView | Promise<RollingView> | undefined,
    signal: AbortSignal,
  ): Promise<
    { signed: RollingText; proof: Bytes; expires: number } | undefined
  > {
    if (cell.length < 65 || cell.length > TEXT_BOARD_MAX_BYTES) return;
    const me = this.signer.identity;
    for (const [peer, seed] of this.incoming) {
      signal.throwIfAborted();
      const raw = await decrypt(cell, seed, this.anchor, peer, me);
      if (!raw) continue;
      const { expires, record, suffix } = unpack(
        raw,
        current.roomId,
        this.anchor,
        peer,
      );
      if (
        expires <= Date.now() ||
        expires > Date.now() + OFFLINE_TEXT_MS + 60_000
      )
        return;
      let v = await historical(record.epoch, record.head);
      if (!v && record.epoch > current.epoch) {
        const needed = record.epoch - current.epoch;
        if (suffix.length < needed) throw Error("Room history pending.");
        // Verify from our own certified head. The board cannot install a
        // membership change, authorize sending, or advance the vote journal.
        v = current;
        for (const cert of suffix.slice(-needed))
          v = await applyRollingCertificate(v, cert, signal);
      }
      if (!v) return;
      const signed = await verifyRollingText(v, record, me);
      const { proof, commitment } = await removal(
        seed,
        cell.subarray(32, 44),
        signed,
        me,
      );
      if (commitment.toHex() !== cell.subarray(0, 32).toHex()) return;
      return { signed, proof, expires };
    }
    return;
  }
}
