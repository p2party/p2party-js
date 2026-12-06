import { rollingAncestor } from "./rollingGroupContext";
import { isRollingDigest } from "./rollingGroupProtocol";
import { hex } from "./volunteerChannels";
import { ROLLING_TEXT_BYTES } from "./rollingGroupProtocol";
export { ROLLING_TEXT_BYTES } from "./rollingGroupProtocol";
import {
  PrivateGroupReceiveWindow,
  PRIVATE_GROUP_RECEIVE_WIDTH,
} from "./privateGroupDelivery";
import { exact, type RollingView } from "./rollingGroupRecords";
import {
  assertRollingView,
  observeRollingView,
  rollingContext as contextOf,
  rollingContextFields as contextFields,
  rollingEpochKeys as contextKeys,
  checkRollingContext as matchContext,
  requireRollingMember as member,
  type RollingEpochContext as Context,
} from "./rollingGroupMembership";
import {
  isSignature,
  rollingBytes,
  rollingHash,
  verifyRollingSignature,
  type RollingSigner,
} from "./rollingGroupKeys";

export type RollingText = Context &
  Readonly<{
    from: string;
    n: string;
    /** 128 random bits. A relay that sees the digest in a receipt cannot test
     * guesses of a short text against it. */
    salt: string;
    /** The sequence of the sender's previous text while that one was still
     * in flight, or "0". Receivers show this text only after it, so a window
     * of texts in flight still appears in the order it was sent. */
    after: string;
    text: string;
    id: string;
    signature: string;
  }>;
export type RollingReceipt = Context &
  Readonly<{
    from: string;
    to: string;
    n: string;
    id: string;
    signature: string;
  }>;
const encoder = new TextEncoder();
const maxSequence = (1n << 64n) - 1n;
const checkedTexts = new WeakMap<RollingText, string>();
const fileDigests = new WeakMap<RollingText, string>();
export const verifiedFileDigest = (text: RollingText) => fileDigests.get(text);
const digestOf = async (bytes?: Uint8Array<ArrayBuffer>) =>
  bytes && hex(new Uint8Array(await crypto.subtle.digest("SHA-512", bytes)));

function sequence(n: unknown): string {
  if (
    typeof n !== "string" ||
    !n.length ||
    n.length > 20 ||
    !/^[1-9][0-9]*$/u.test(n) ||
    BigInt(n) > maxSequence
  )
    throw Error("Invalid group delivery sequence.");
  return n;
}
function messageText(body: unknown): string {
  if (
    typeof body !== "string" ||
    !body.length ||
    body.length > ROLLING_TEXT_BYTES ||
    !body.isWellFormed() ||
    encoder.encode(body).length > ROLLING_TEXT_BYTES
  )
    throw Error("Invalid group message text.");
  return body;
}
function textSalt(value: unknown): string {
  if (typeof value !== "string" || !/^[0-9a-f]{32}$/u.test(value))
    throw Error("Invalid group message salt.");
  return value;
}
function recipient(view: RollingView, id: unknown) {
  const seat =
    typeof id === "string" && view.paused?.find((m) => m.identity === id);
  return seat ? seat.identity : member(view, id);
}
function distinct(author: string, recipient: string) {
  if (author === recipient)
    throw Error("A sender cannot acknowledge its own group broadcast.");
}
function previous(value: unknown, n: string): string {
  if (value === "0") return value;
  const after = sequence(value);
  if (BigInt(after) >= BigInt(n))
    throw Error("A group text can only follow an earlier one.");
  return after;
}
async function textId(
  view: RollingView,
  from: string,
  n: string,
  salt: string,
  after: string,
  text: string,
  digest?: string,
) {
  // The genesis-anchored head commits to the complete roster. This domain
  // selects everyone except the origin without serializing every key per text.
  if (view.members.length + (view.paused?.length ?? 0) < 2)
    throw Error("This broadcast needs another certified member.");
  // A text that follows nothing hashes as before `after` existed, so a
  // record saved by an older release keeps its id when it is re-signed.
  const fields = [
    ...contextFields(view),
    from,
    n,
    salt,
    ...(after === "0" ? [] : [after]),
    text,
  ];
  if (!digest)
    return rollingHash("broadcast-to-certified-roster-except-author", fields);
  if (!/^[a-f0-9]{32}$/.test(text))
    throw Error("Invalid group file transfer ID.");
  fields.push(digest);
  return rollingHash(
    "room-file-write-to-certified-roster-except-author",
    fields,
  );
}
function remember(text: RollingText, digest?: string): RollingText {
  const frozen = Object.freeze(text);
  checkedTexts.set(frozen, text.head);
  if (digest) fileDigests.set(frozen, digest);
  return frozen;
}

/** Sign one immutable message for the complete certified room. The transport
 * seals the signed record in a per-recipient envelope; a forwarding
 * coordinator that is not a recipient carries it without reading it. */
export async function signRollingText(
  view: RollingView,
  signer: RollingSigner,
  n: string,
  body: string,
  bytes?: Uint8Array<ArrayBuffer>,
  afterText = "0",
): Promise<RollingText> {
  const c = contextOf(view),
    from = member(view, signer.identity),
    seq = sequence(n),
    after = previous(afterText, seq),
    text = messageText(body);
  const digest = await digestOf(bytes);
  const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
  const id = await textId(view, from, seq, salt, after, text, digest);
  observeRollingView(signer, view);
  const signature = await signer.sign(
    rollingBytes("broadcast-signature", [id]),
  );
  return remember(
    { ...c, from, n: seq, salt, after, text, id, signature },
    digest,
  );
}
/** Bring this browser's own unsent text, saved by a release before `after`,
 * into the current format: it follows nothing and keeps its id, signed again
 * with the member's identity. Anything else is refused. */
export async function resignRollingText(
  view: RollingView,
  signer: RollingSigner,
  value: unknown,
): Promise<RollingText> {
  const raw = exact(value, [
    ...contextKeys,
    "from",
    "n",
    "salt",
    "text",
    "id",
    "signature",
  ]);
  const c = matchContext(view, raw),
    from = member(view, raw.from),
    n = sequence(raw.n),
    salt = textSalt(raw.salt),
    text = messageText(raw.text);
  if (from !== signer.identity)
    throw Error("Only this member's own texts can be signed again.");
  const id = await textId(view, from, n, salt, "0", text);
  if (raw.id !== id) throw Error("The saved text does not match its id.");
  // Its epoch may be older than the head this signer has seen since. The
  // id already binds that epoch, and nothing here is a vote.
  const signature = await signer.sign(
    rollingBytes("broadcast-signature", [id]),
  );
  return remember({ ...c, from, n, salt, after: "0", text, id, signature });
}
export async function verifyRollingText(
  view: RollingView,
  value: unknown,
  recipientIdentity?: string,
  bytes?: Uint8Array<ArrayBuffer>,
): Promise<RollingText> {
  const raw = exact(value, [
    ...contextKeys,
    "from",
    "n",
    "salt",
    "after",
    "text",
    "id",
    "signature",
  ]);
  const c = matchContext(view, raw),
    from = member(view, raw.from),
    n = sequence(raw.n),
    salt = textSalt(raw.salt),
    after = previous(raw.after, n),
    text = messageText(raw.text);
  if (recipientIdentity !== undefined)
    distinct(from, recipient(view, recipientIdentity));
  const { id, signature } = raw;
  const digest = await digestOf(bytes);
  if (
    !isRollingDigest(id) ||
    !isSignature(signature) ||
    id !== (await textId(view, from, n, salt, after, text, digest))
  )
    throw Error("The message does not match the signed room broadcast.");
  await verifyRollingSignature(
    from,
    rollingBytes("broadcast-signature", [id]),
    signature,
  );
  return remember({ ...c, from, n, salt, after, text, id, signature }, digest);
}
function requireChecked(view: RollingView, text: RollingText) {
  assertRollingView(view);
  if (checkedTexts.get(text) !== view.head)
    throw Error("Use the verified original message in its certified epoch.");
}
function receiptFields(
  c: Context,
  from: string,
  to: string,
  n: string,
  id: string,
) {
  return [...contextFields(c), from, to, n, id];
}
export async function signRollingReceipt(
  view: RollingView,
  signer: RollingSigner,
  text: RollingText,
  current = view,
): Promise<RollingReceipt> {
  requireChecked(view, text);
  const c = contextOf(view),
    from = recipient(view, signer.identity),
    to = text.from;
  distinct(to, from);
  if (current !== view) {
    if (!rollingAncestor(current, view.epoch, view.head))
      throw Error("The message belongs to another room history.");
  }
  member(current, from);
  member(current, to);
  observeRollingView(signer, current);
  const signature = await signer.sign(
    rollingBytes(
      "recipient-receipt",
      receiptFields(c, from, to, text.n, text.id),
    ),
  );
  return Object.freeze({ ...c, from, to, n: text.n, id: text.id, signature });
}
/** An intermediary may authenticate a receipt for forwarding. A sender uses
 * verifyRollingReceipt to match the exact outstanding message and recipient. */
export async function inspectRollingReceipt(
  view: RollingView,
  value: unknown,
): Promise<RollingReceipt> {
  const raw = exact(value, [
    ...contextKeys,
    "from",
    "to",
    "n",
    "id",
    "signature",
  ]);
  const c = matchContext(view, raw),
    from = recipient(view, raw.from),
    to = member(view, raw.to),
    n = sequence(raw.n);
  distinct(to, from);
  const { id, signature } = raw;
  if (!isRollingDigest(id) || !isSignature(signature))
    throw Error("Invalid group recipient receipt.");
  await verifyRollingSignature(
    from,
    rollingBytes("recipient-receipt", receiptFields(c, from, to, n, id)),
    signature,
  );
  return Object.freeze({ ...c, from, to, n, id, signature });
}
export async function verifyRollingReceipt(
  view: RollingView,
  value: unknown,
  original: RollingText,
  expectedRecipient: string,
): Promise<RollingReceipt> {
  requireChecked(view, original);
  const r = await inspectRollingReceipt(view, value);
  if (
    r.from !== expectedRecipient ||
    r.to !== original.from ||
    r.n !== original.n ||
    r.id !== original.id
  )
    throw Error(
      "The receipt is for a different message or intended recipient.",
    );
  return r;
}

/** One instance per room sender. Retried text can change route and keep its id.
 * A second, differently signed message using that sequence earns no receipt. */
export class RollingTextWindow {
  constructor(private readonly floor = 0n) {}
  checkpoint() {
    return String(this.highest > this.floor ? this.highest : this.floor);
  }
  private readonly received = new PrivateGroupReceiveWindow();
  private readonly digests = new Map<bigint, string>();
  private readonly applications = new Map<bigint, Promise<void>>();
  /** A retry waits for the original write, including its whole-file integrity check. */
  async deliver(text: RollingText, apply: () => void | Promise<void>) {
    const status = this.accept(text);
    if (status === "stale") return false;
    const seq = BigInt(text.n);
    if (status === "new")
      this.applications.set(seq, Promise.resolve().then(apply));
    await this.applications.get(seq);
    return true;
  }
  private highest = 0n;
  private author?: string;
  private anchor?: string;
  accept(text: RollingText): "new" | "duplicate" | "stale" {
    if (!checkedTexts.has(text))
      throw Error("Verify the group message before recording it.");
    if (
      this.author !== undefined &&
      (this.author !== text.from || this.anchor !== text.anchor)
    )
      throw Error("Use a separate receive window for each room sender.");
    this.author = text.from;
    this.anchor = text.anchor;
    const n = BigInt(text.n),
      result = n <= this.floor ? "stale" : this.received.accept(n);
    if (result === "duplicate" && this.digests.get(n) !== text.id)
      throw Error("The sender reused a sequence for different content.");
    if (result === "new") {
      if (n > this.highest) {
        this.highest = n;
        for (const seq of this.digests.keys())
          if (n - seq >= PRIVATE_GROUP_RECEIVE_WIDTH) {
            this.digests.delete(seq);
            this.applications.delete(seq);
          }
      }
      this.digests.set(n, text.id);
    }
    return result;
  }
}
