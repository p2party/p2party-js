import type { DynamicFrame } from "./dynamicGroupWire";
import {
  generateContactSigningKey,
  readSigningIdentityId,
  type ContactSigningKey,
} from "../session";
import type {
  GroupContentKey,
  GroupEnvelopeModule,
  GroupEnvelopes,
} from "./groupEnvelopeApi";
import { groupPolicyDigest } from "./groupMessagePolicy";
import {
  createRollingSigner,
  isGroupIdentity,
  isSignature,
  rollingBytes,
  verifyRollingSignature,
  type RollingSigner,
} from "./rollingGroupKeys";
import { isRollingDigest } from "./rollingGroupProtocol";
import { hex, unhex } from "./volunteerChannels";
import { nativeContactProvider } from "./signing";

/**
 * Per-recipient envelopes for one peer-hosted group.
 *
 * Every member keeps, for every other member, a small pool of that member's
 * single-use prekeys. A sender wraps a fresh content key once per recipient,
 * so a coordinator that forwards a message carries capsules it cannot open.
 * This class owns the pools, the advertisements that refill them and the
 * re-seal requests that follow a reload. The group transport owns routing,
 * the outbox and delivery receipts.
 *
 * Each page instance signs its records with a fresh ML-DSA-65 key that the
 * member's certified group identity certifies once, like a signed prekey. A
 * member with a slow identity suite (SLH-DSA) pays one identity signature
 * per instance instead of two per refill.
 */

export const ENVELOPE_CONTROL_KINDS: ReadonlySet<string> = new Set([
  "group-advert",
  "group-advert-request",
  "group-reseal",
  "group-envelope-key-request",
  "group-envelope-key",
]);
/** A direct link keeps seven prekeys in stock, a coordinator path two. */
export type EnvelopeTarget = 2 | 7;
export type MemberDigest = { hex: string; bytes: Uint8Array<ArrayBuffer> };
/** A content key wrapped for a fixed set of recipients. */
export type EnvelopeKey = {
  /** Lowercase hex of the 64-byte message ID bound into every capsule. */
  envelope: string;
  key: GroupContentKey;
  /** Capsule per recipient member digest (lowercase hex). */
  capsules: ReadonlyMap<string, Uint8Array>;
  /** Recipient identities. */
  recipients: ReadonlySet<string>;
};
export type EnvelopeHost = {
  self: string;
  anchor: string;
  signer: RollingSigner;
  /** Route a control record to a member, directly or through the coordinator. */
  send(to: string, frame: DynamicFrame): Promise<void>;
  /** 7 over a direct link, 2 through the coordinator, undefined when unreachable. */
  target(peer: string): EnvelopeTarget | undefined;
  /** A current or paused member of the certified roster. */
  member(id: string): boolean;
  /** The member reloaded or reset its pools: drop anything sealed to it. */
  forget(peer: string): void;
  /** New prekeys of this member arrived: queued work may continue. */
  stocked(peer: string): void;
  /** An authenticated request to seal this envelope again for the member. */
  reseal(from: string, envelope: string): void;
};

// A sender asks for prekeys only after a refill had time to arrive.
const STARVED_MS = 2500;
const REQUEST_MS = 4000;
// A member resets a pair only when the pools disagree and nothing from that
// member opened recently. In-flight envelopes keep opening until then.
const RESET_QUIET_MS = 8000;
const RESET_MS = 10_000;
const RESEAL_MS = 10_000;
const RESEAL_PER_AUTHOR = 4;
const KEY_REQUEST_MS = 5000;
const RELEASE_MS = 120_000;
const OPENED = 1024;
const instancePattern = /^[0-9a-f]{28}$/u;
// A member's instance starts with its page's clock. One far in the future
// would let a single record block that member's later instances.
const INSTANCE_SKEW_MS = 5 * 60_000;
/** An instance and its delegated key live at most this long; a page that
 * stays open longer starts a new instance, as after a reload. */
export const INSTANCE_LIFETIME_MS = 24 * 60 * 60_000;
export const ENVELOPE_KEY_DOMAIN = "p2party/group-envelope-key/v1";
const DELEGATE_SUITE = "ML-DSA-65";
class Retry extends Error {}

/** SHA-512 digest identifying a member inside one group. */
export async function memberDigest(
  anchor: string,
  identity: string,
): Promise<MemberDigest> {
  const bytes = new Uint8Array(
    await crypto.subtle.digest(
      "SHA-512",
      rollingBytes("envelope-member", [anchor, identity]),
    ),
  );
  return { hex: hex(bytes), bytes };
}
/** Sortable per-page instance: milliseconds, then 64 random bits. A reload
 * gets a later instance, and a replayed older one cannot roll a pair back. */
function newInstance() {
  return (
    Date.now().toString(16).padStart(12, "0") +
    hex(crypto.getRandomValues(new Uint8Array(8)))
  );
}
export const instanceTime = (instance: string) =>
  parseInt(instance.slice(0, 12), 16);

const encoder = new TextEncoder();
/** What a member's certified group identity signs once per page instance:
 * the delegated ML-DSA-65 key (its signing identity commits to the suite and
 * the SHA-512 of the complete public key) and its not-after time. */
export function envelopeKeyBytes(
  anchor: string,
  policy: string,
  member: string,
  instance: string,
  key: string,
  notAfter: number,
) {
  return encoder.encode(
    JSON.stringify([
      ENVELOPE_KEY_DOMAIN,
      anchor,
      policy,
      member,
      instance,
      key,
      notAfter,
    ]),
  );
}
export type EnvelopeKeyCertificate = { notAfter: number; signature: string };
/** A control record as its author's delegated key signs it. */
export type EnvelopeControl = {
  kind:
    | "group-advert"
    | "group-advert-request"
    | "group-reseal"
    | "group-envelope-key-request"
    | "group-envelope-key";
  from: string;
  to: string;
  /** The author's page instance. */
  instance: string;
  /** The addressee's instance as the author knew it, or "". */
  peer: string;
  /** Rises with every record from this instance. */
  seq: number;
  /** The delegated key that signs this record. */
  key: string;
  reset?: true;
  /** Stock requests: how many of the addressee's prekeys the author holds. */
  held?: number;
  /** Re-seal requests: the envelope to seal again. */
  envelope?: string;
  certificate?: EnvelopeKeyCertificate;
};
/** Every field that changes pair state is signed, bound to the group and its
 * policy, with the SHA-512 of an advertisement's batch. A relay that
 * rewrites any of them is rejected. */
export async function envelopeControlBytes(
  anchor: string,
  policy: string,
  c: EnvelopeControl,
  body?: Uint8Array,
) {
  return rollingBytes("envelope-control", [
    anchor,
    policy,
    c.kind,
    c.from,
    c.to,
    c.instance,
    c.peer,
    c.seq,
    c.key,
    c.reset ? "reset" : "",
    c.held ?? "",
    c.envelope ?? "",
    body
      ? hex(
          new Uint8Array(
            await crypto.subtle.digest("SHA-512", Uint8Array.from(body)),
          ),
        )
      : "",
  ]);
}
const delegatedKey = (value: unknown): value is string =>
  readSigningIdentityId(value)?.credential?.suite === DELEGATE_SUITE;
/**
 * A control record's binary part: its signature by the delegated key, the
 * certificate's signature when it travels, then an advertisement's batch.
 * Signatures travel as bytes, not hex, so a refill costs little beside its
 * prekeys.
 */
export function packControl(
  signature: string,
  certificate: string | undefined,
  body?: Uint8Array,
): Uint8Array<ArrayBuffer> {
  const sig = unhex(signature),
    cert = certificate ? unhex(certificate) : new Uint8Array(0);
  const out = new Uint8Array(
    4 + sig.length + cert.length + (body?.length ?? 0),
  );
  const view = new DataView(out.buffer);
  view.setUint16(0, sig.length);
  out.set(sig, 2);
  view.setUint16(2 + sig.length, cert.length);
  out.set(cert, 4 + sig.length);
  if (body) out.set(body, 4 + sig.length + cert.length);
  return out;
}
export function readControl(bytes: Uint8Array) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (bytes.length < 4) return;
  const sigLength = view.getUint16(0);
  if (bytes.length < 4 + sigLength) return;
  const certLength = view.getUint16(2 + sigLength);
  const start = 4 + sigLength + certLength;
  if (bytes.length < start) return;
  return {
    signature: hex(bytes.subarray(2, 2 + sigLength)),
    certificate: certLength
      ? hex(bytes.subarray(4 + sigLength, start))
      : undefined,
    body: start < bytes.length ? bytes.subarray(start) : undefined,
  };
}
/** The checked control fields of a record, or undefined. */
function controlFields(
  f: DynamicFrame,
): (EnvelopeControl & { signature: string; body?: Uint8Array }) | undefined {
  const { kind, from, to, instance, peer, seq, key, reset, held, envelope } = f;
  const binary =
    f.bytes instanceof Uint8Array ? readControl(f.bytes) : undefined;
  if (!binary) return;
  const notAfter = f.notAfter;
  const certificate =
    notAfter === undefined
      ? undefined
      : ({ notAfter, signature: binary.certificate } as Record<
          string,
          unknown
        >);
  if (
    typeof kind !== "string" ||
    !ENVELOPE_CONTROL_KINDS.has(kind) ||
    !isGroupIdentity(from) ||
    !isGroupIdentity(to) ||
    typeof instance !== "string" ||
    !instancePattern.test(instance) ||
    typeof peer !== "string" ||
    (peer !== "" && !instancePattern.test(peer)) ||
    typeof seq !== "number" ||
    !Number.isSafeInteger(seq) ||
    seq < 1 ||
    !delegatedKey(key) ||
    (reset !== undefined && (reset !== true || kind !== "group-advert")) ||
    (kind === "group-advert-request"
      ? typeof held !== "number" ||
        !Number.isSafeInteger(held) ||
        held < 0 ||
        held > 64
      : held !== undefined) ||
    (kind === "group-reseal"
      ? !isRollingDigest(envelope)
      : envelope !== undefined) ||
    (kind === "group-advert") !== !!binary.body ||
    !isSignature(binary.signature) ||
    (certificate === undefined) !== (binary.certificate === undefined) ||
    (certificate !== undefined &&
      (typeof certificate.notAfter !== "number" ||
        !Number.isSafeInteger(certificate.notAfter) ||
        !isSignature(certificate.signature)))
  )
    return;
  return {
    kind: kind as EnvelopeControl["kind"],
    from,
    to,
    instance,
    peer,
    seq,
    key,
    ...(reset && { reset }),
    ...(kind === "group-advert-request" && { held: held as number }),
    ...(kind === "group-reseal" && { envelope: envelope as string }),
    ...(certificate && {
      certificate: {
        notAfter: certificate.notAfter as number,
        signature: certificate.signature as string,
      },
    }),
    signature: binary.signature,
    ...(binary.body && { body: binary.body }),
  };
}

type Peer = {
  // This tab's certificate reached the member's current instance.
  certKnown: boolean;
  // A member accepts a record without its instance only as the first record
  // from this tab's instance. Until the member's own record names it, hold
  // further records back instead of sending ones it would refuse.
  blindSent: boolean;
  refreshPending: boolean;
  lastKeyRequest: number;
  outstanding: number;
  target?: EnvelopeTarget;
  starvedSince?: number;
  lastRequest: number;
  // Early requests at the low-water mark keep their own pace, so they never
  // delay the request of an empty pool.
  lastEarlyRequest: number;
  lastReset: number;
  lastOpen: number;
  // Accepting this member's prekeys and advertising this tab's own run in
  // separate lanes: a slow signature never holds up incoming stock. A reset
  // takes both lanes, so it never overlaps either one.
  inbound: Promise<unknown>;
  outbound: Promise<unknown>;
};
type Lane = "in" | "out" | "both";
type Certified = { instance: string; key: string; notAfter: number };
type Delegate = {
  signer: RollingSigner;
  contact: ContactSigningKey;
  certificate: EnvelopeKeyCertificate;
};

export class GroupEnvelopeSession {
  private readonly peers = new Map<string, Peer>();
  // High-water marks and certified keys per author. They outlive dropPeer
  // for the whole session, so a dropped member's records cannot be replayed.
  private readonly marks = new Map<string, { instance: string; seq: number }>();
  private readonly delegates = new Map<string, Certified>();
  // This tab's record counter, rising across every member and every drop.
  private sent = 0;
  private readonly digests = new Map<string, Promise<MemberDigest>>();
  private readonly identities = new Map<string, string>();
  private readonly opened = new Set<string>();
  private readonly releases = new Map<
    string,
    { timer: ReturnType<typeof setTimeout>; author: string }
  >();
  private readonly resealAsked = new Map<string, number>();
  private sealing: Promise<unknown> = Promise.resolve();
  private closed = false;

  /** `wasmBinary` is the page's pinned cryptography module, embedded in the
   * saved client and fetched under its SHA-512 integrity on the website. */
  static async create(
    module: GroupEnvelopeModule,
    host: EnvelopeHost,
    wasmBinary?: ArrayBuffer | Uint8Array,
  ) {
    const instance = newInstance();
    const [policyDigest, self, contact] = await Promise.all([
      groupPolicyDigest(),
      memberDigest(host.anchor, host.self),
      nativeContactProvider().then((provider) =>
        generateContactSigningKey(DELEGATE_SUITE, provider),
      ),
    ]);
    try {
      const signer = await createRollingSigner({ contact });
      const policy = hex(policyDigest);
      const notAfter = instanceTime(instance) + INSTANCE_LIFETIME_MS;
      // The one signature by the member's certified identity this instance.
      const certificate = {
        notAfter,
        signature: await host.signer.sign(
          envelopeKeyBytes(
            host.anchor,
            policy,
            host.self,
            instance,
            signer.identity,
            notAfter,
          ),
        ),
      };
      const envelopes = await module.createGroupEnvelopes(
        {
          groupAnchor: unhex(host.anchor),
          policyDigest,
          self: self.bytes,
          // The record that carries a batch is signed with this same
          // delegated key over the batch's SHA-512, and nothing accepts a
          // batch without that record: the batch's own slot holds one zero
          // byte instead of a second 3,309-byte signature.
          sign: async () => Uint8Array.of(0),
        },
        wasmBinary && { wasmBinary },
      );
      return new GroupEnvelopeSession(
        module,
        host,
        envelopes,
        self,
        policy,
        instance,
        { signer, contact, certificate },
      );
    } catch (error) {
      contact.seed.fill(0);
      throw error;
    }
  }
  private constructor(
    private readonly module: GroupEnvelopeModule,
    private readonly host: EnvelopeHost,
    private readonly envelopes: GroupEnvelopes,
    readonly self: MemberDigest,
    /** Lowercase hex of the certified policy digest. */
    readonly policy: string,
    readonly instance: string,
    private readonly delegate: Delegate,
  ) {
    this.digests.set(host.self, Promise.resolve(self));
    this.identities.set(self.hex, host.self);
  }
  /** When this instance and its delegated key stop being accepted. */
  get expires() {
    return this.delegate.certificate.notAfter;
  }
  /** The delegated key that signs this instance's records. */
  get key() {
    return this.delegate.signer.identity;
  }

  /** The digest that names a member's capsule. */
  digest(identity: string): Promise<MemberDigest> {
    let found = this.digests.get(identity);
    if (!found) {
      found = memberDigest(this.host.anchor, identity).then((d) => {
        this.identities.set(d.hex, identity);
        return d;
      });
      this.digests.set(identity, found);
    }
    return found;
  }
  private peer(id: string): Peer {
    let p = this.peers.get(id);
    if (!p)
      this.peers.set(
        id,
        (p = {
          certKnown: false,
          blindSent: false,
          refreshPending: false,
          lastKeyRequest: 0,
          outstanding: 0,
          lastRequest: 0,
          lastEarlyRequest: 0,
          lastReset: 0,
          lastOpen: 0,
          inbound: Promise.resolve(),
          outbound: Promise.resolve(),
        }),
      );
    return p;
  }
  /** The member's instance as this tab last authenticated it, or "". */
  private addressed(id: string) {
    return this.marks.get(id)?.instance ?? "";
  }
  /** One step at a time per member and lane, in arrival order. */
  private serial<T>(id: string, lane: Lane, task: () => Promise<T>) {
    const p = this.peer(id);
    const before =
      lane === "in"
        ? p.inbound
        : lane === "out"
          ? p.outbound
          : Promise.all([p.inbound, p.outbound]);
    const run = before.then(task, task);
    const settled = run.catch(() => {});
    if (lane !== "out") p.inbound = settled;
    if (lane !== "in") p.outbound = settled;
    return run;
  }
  private live() {
    if (this.closed) throw new Error("The group closed.");
  }

  async available(peer: string) {
    if (this.closed) return 0;
    return this.envelopes.available((await this.digest(peer)).bytes);
  }

  /** Bring a member's stock of this browser's prekeys back to its target when
   * it is at or below half. Returns once the advertisement left this tab. */
  refresh(peer: string): Promise<void> {
    if (this.closed || peer === this.host.self) return Promise.resolve();
    return this.serial(peer, "out", async () => {
      const target = this.host.target(peer);
      if (this.closed || !target || !this.host.member(peer)) return;
      const p = this.peer(peer);
      if (p.target === target && p.outstanding > Math.floor(target / 2)) return;
      if (p.blindSent && !this.marks.has(peer)) {
        p.refreshPending = true;
        this.nudge(peer, p);
        return;
      }
      await this.advertise(peer, p, target);
    }).catch(() => {});
  }
  private async advertise(
    peer: string,
    p: Peer,
    target: EnvelopeTarget,
    reset = false,
  ) {
    const d = await this.digest(peer);
    this.live();
    // Name the member's instance this batch was made for, as of its start.
    const addressed = this.addressed(peer);
    const advert = await this.envelopes.advertise(d.bytes, target);
    if (this.peers.get(peer) !== p) return;
    p.target = target;
    // A null batch means the SDK counts at least `target` unused prekeys there.
    p.outstanding = advert ? target : Math.max(p.outstanding, target);
    if (!advert) return;
    await this.sendControl(
      p,
      {
        kind: "group-advert",
        to: peer,
        peer: addressed,
        ...(reset && { reset: true as const }),
      },
      advert as Uint8Array<ArrayBuffer>,
    );
  }
  /** Sign and send one control record with this instance's delegated key,
   * with its certificate until the member's instance has it. Callers hold the
   * member's outbound lane, so records leave in the order of their numbers. */
  private async sendControl(
    p: Peer,
    record: Omit<EnvelopeControl, "from" | "instance" | "seq" | "key">,
    body?: Uint8Array<ArrayBuffer>,
  ) {
    const control: EnvelopeControl = {
      ...record,
      from: this.host.self,
      instance: this.instance,
      seq: ++this.sent,
      key: this.delegate.signer.identity,
    };
    const signature = await this.delegate.signer.sign(
      await envelopeControlBytes(this.host.anchor, this.policy, control, body),
    );
    this.live();
    const certificate = !p.certKnown ? this.delegate.certificate : undefined;
    await this.host.send(control.to, {
      ...control,
      ...(certificate && { notAfter: certificate.notAfter }),
      bytes: packControl(signature, certificate?.signature, body),
    });
    if (control.peer === "") p.blindSent = true;
  }
  private reset(peer: string, p: Peer, d: MemberDigest) {
    this.envelopes.dropPeer(d.bytes);
    p.outstanding = 0;
    p.target = undefined;
    p.starvedSince = undefined;
    // A reloaded member lost this tab's certificate as well.
    p.certKnown = false;
    for (const [name, release] of this.releases)
      if (release.author === peer) {
        clearTimeout(release.timer);
        this.releases.delete(name);
      }
    this.host.forget(peer);
  }

  /** Read a control record addressed to this member. The transport has
   * already checked the hop: the author itself or the coordinator. Nothing
   * changes before the record's delegated key is certified for the author's
   * instance and has signed every control field. Resolves to whether the
   * record was accepted. */
  async receive(f: DynamicFrame): Promise<boolean> {
    const c = controlFields(f);
    if (
      this.closed ||
      !c ||
      c.from === this.host.self ||
      c.to !== this.host.self ||
      !this.host.member(c.from)
    )
      return false;
    const born = instanceTime(c.instance),
      now = Date.now();
    if (born > now + INSTANCE_SKEW_MS || born + INSTANCE_LIFETIME_MS <= now)
      return false;
    let certified: Certified | undefined;
    if (c.certificate) {
      const { notAfter, signature } = c.certificate;
      if (notAfter <= now || notAfter > born + INSTANCE_LIFETIME_MS)
        return false;
      try {
        await verifyRollingSignature(
          c.from,
          envelopeKeyBytes(
            this.host.anchor,
            this.policy,
            c.from,
            c.instance,
            c.key,
            notAfter,
          ),
          signature,
        );
      } catch {
        return false;
      }
      certified = { instance: c.instance, key: c.key, notAfter };
    } else {
      const known = this.delegates.get(c.from);
      if (
        known?.instance !== c.instance ||
        known.key !== c.key ||
        known.notAfter <= now
      ) {
        void this.askKey(c.from, c.instance).catch(() => {});
        return false;
      }
    }
    const body = c.body;
    try {
      await verifyRollingSignature(
        c.key,
        await envelopeControlBytes(this.host.anchor, this.policy, c, body),
        c.signature,
      );
    } catch {
      return false;
    }
    return this.apply(c, body, certified);
  }
  private async apply(
    c: EnvelopeControl,
    body?: Uint8Array,
    certified?: Certified,
  ): Promise<boolean> {
    const from = c.from;
    const mark = this.marks.get(from);
    // A stock request, a member's new instance and a pair reset change this
    // tab's own pool for the member too, so they hold both lanes.
    const lane: Lane =
      c.kind === "group-advert-request" ||
      (!!mark && c.instance > mark.instance) ||
      !!c.reset
        ? "both"
        : "in";
    let refill = false,
      sendKey = false;
    const accepted = await this.serial(from, lane, async () => {
      const m = this.marks.get(from);
      // A record from an instance the member already replaced is stale, and
      // a record that does not advance this instance's sequence is a replay.
      if (
        m &&
        (c.instance < m.instance ||
          (c.instance === m.instance && c.seq <= m.seq))
      )
        return false;
      // Only a record addressed to this tab's current instance changes
      // anything. The first record of a member's instance may not know it.
      const first = !m || c.instance > m.instance;
      // A key request may also come before its author learned this instance:
      // its only effect is a key record addressed to the author.
      if (
        c.peer !== this.instance &&
        !(c.peer === "" && (first || c.kind === "group-envelope-key-request"))
      )
        return false;
      // A later instance reloaded and lost this browser's prekeys.
      const reset = (!!m && c.instance > m.instance) || !!c.reset;
      // Another record changed the instance meanwhile: read this one again
      // holding both lanes.
      if (reset && lane !== "both") throw new Retry();
      const d = await this.digest(from);
      this.live();
      this.marks.set(from, { instance: c.instance, seq: c.seq });
      // A record that names this instance proves its author verified one of
      // this instance's records, so it holds the certificate.
      if (c.peer === this.instance) this.peer(from).certKnown = true;
      const held = this.peers.get(from);
      if (held?.refreshPending) {
        held.refreshPending = false;
        refill = true;
      }
      if (certified) {
        const known = this.delegates.get(from);
        if (
          !known ||
          certified.instance > known.instance ||
          (certified.instance === known.instance &&
            certified.notAfter >= known.notAfter)
        )
          this.delegates.set(from, certified);
      }
      const p = this.peer(from);
      if (reset) {
        this.reset(from, p, d);
        refill = true;
      }
      switch (c.kind) {
        case "group-advert-request":
          await this.answer(from, p, d, c.held ?? 0);
          return true;
        case "group-reseal":
          this.host.reseal(from, c.envelope!);
          return true;
        case "group-envelope-key-request":
          p.certKnown = false;
          sendKey = true;
          return true;
        case "group-envelope-key":
          return true;
      }
      if (!body) return true;
      try {
        await this.envelopes.acceptAdvert(
          d.bytes,
          body,
          // The record's signature, checked above with the same certified
          // delegated key, covers this whole batch.
          async (_message, signature) =>
            signature.length === 1 && signature[0] === 0,
        );
      } catch {
        return true;
      }
      p.starvedSince = undefined;
      this.host.stocked(from);
      return true;
    }).catch((error): Promise<boolean> => {
      if (!(error instanceof Retry)) throw error;
      return this.apply(c, body, certified);
    });
    // Answers leave on the outbound lane without holding up this read.
    if (refill) void this.refresh(from);
    if (sendKey)
      void this.serial(from, "out", () =>
        this.sendControl(this.peer(from), {
          kind: "group-envelope-key",
          to: from,
          peer: c.instance,
        }),
      ).catch(() => {});
    return accepted;
  }
  /** Ask a member that never named this instance to name it: a key request
   * without an addressee instance only makes the member send its key record
   * back, addressed to this instance. */
  private nudge(peer: string, p: Peer) {
    const now = Date.now();
    if (now - p.lastKeyRequest < KEY_REQUEST_MS) return;
    p.lastKeyRequest = now;
    void this.serial(peer, "out", () =>
      this.sendControl(p, {
        kind: "group-envelope-key-request",
        to: peer,
        peer: "",
      }),
    ).catch(() => {});
  }
  /** A record named a key this tab has no certificate for: ask its author. */
  private async askKey(from: string, instance: string) {
    const mark = this.marks.get(from),
      p = this.peer(from),
      now = Date.now();
    if (
      (mark && instance < mark.instance) ||
      now - p.lastKeyRequest < KEY_REQUEST_MS
    )
      return;
    p.lastKeyRequest = now;
    await this.serial(from, "out", () =>
      this.sendControl(p, {
        kind: "group-envelope-key-request",
        to: from,
        peer: instance,
      }),
    );
  }
  private async answer(from: string, p: Peer, d: MemberDigest, held: number) {
    const target = this.host.target(from);
    if (!target) return;
    const now = Date.now();
    const advert = await this.envelopes.advertise(d.bytes, target);
    if (advert) {
      p.target = target;
      p.outstanding = target;
      await this.sendControl(
        p,
        { kind: "group-advert", to: from, peer: this.addressed(from) },
        advert as Uint8Array<ArrayBuffer>,
      );
      return;
    }
    // A member asking early, at its low-water mark, still holds prekeys:
    // its envelopes are on their way, and opening them sends the refill.
    if (held > 0) return;
    // This browser counts enough stock there, yet the member has none: an
    // advertisement was lost or a sealed message never arrived. Start the
    // pair again from empty pools on both sides.
    if (now - p.lastReset < RESET_MS || now - p.lastOpen < RESET_QUIET_MS)
      return;
    p.lastReset = now;
    this.reset(from, p, d);
    await this.advertise(from, p, target, true);
  }
  /** Ask for prekeys. An empty pool asks once a refill had time to arrive;
   * a pool at its low-water mark asks at once, before it runs out. */
  private request(peer: string, held: number) {
    const p = this.peer(peer),
      now = Date.now();
    if (!held) p.starvedSince ??= now;
    if (p.blindSent && !this.marks.has(peer)) {
      this.nudge(peer, p);
      return Promise.resolve();
    }
    if (
      held
        ? now - p.lastEarlyRequest < REQUEST_MS
        : now - p.starvedSince! < STARVED_MS || now - p.lastRequest < REQUEST_MS
    )
      return Promise.resolve();
    if (held) p.lastEarlyRequest = now;
    else p.lastRequest = now;
    return this.serial(peer, "out", () =>
      this.sendControl(p, {
        kind: "group-advert-request",
        to: peer,
        peer: this.addressed(peer),
        held,
      }),
    );
  }

  /** Wrap one fresh content key for every recipient that has a prekey in
   * stock. The others are returned as starved; this browser asks them for
   * prekeys and the caller retries once they arrive. */
  seal(
    recipients: readonly string[],
    signal?: AbortSignal,
  ): Promise<{ key?: EnvelopeKey; starved: string[] }> {
    const run = this.sealing.then(async () => {
      this.live();
      const unique = [...new Set(recipients)].filter(
        (id) => id !== this.host.self,
      );
      const digests = await Promise.all(unique.map((id) => this.digest(id)));
      this.live();
      const ready: [string, MemberDigest][] = [],
        starved: string[] = [];
      for (const [i, id] of unique.entries()) {
        if (this.envelopes.available(digests[i].bytes) > 0)
          ready.push([id, digests[i]]);
        else starved.push(id);
      }
      for (const id of starved) void this.request(id, 0).catch(() => {});
      if (!ready.length) return { starved };
      for (const [id] of ready) this.peer(id).starvedSince = undefined;
      const messageId = crypto.getRandomValues(new Uint8Array(64));
      const { key, capsules } = await this.envelopes.sealKey(
        messageId,
        ready.map(([, d]) => d.bytes),
        AbortSignal.any([
          ...(signal ? [signal] : []),
          AbortSignal.timeout(15_000),
        ]),
      );
      if (ready.some(([, d]) => !capsules.has(d.hex))) {
        key.wipe();
        throw new Error("The group envelope is missing a recipient capsule.");
      }
      // Low-water mark: half the pool's target.
      for (const [id, d] of ready) {
        const left = this.envelopes.available(d.bytes);
        if (left > 0 && left <= Math.floor((this.host.target(id) ?? 2) / 2))
          void this.request(id, left).catch(() => {});
      }
      return {
        key: {
          envelope: hex(messageId),
          key,
          capsules,
          recipients: new Set(ready.map(([id]) => id)),
        },
        starved,
      };
    });
    this.sealing = run.catch(() => {});
    return run;
  }

  /** Unwrap this member's capsule and open the body. "unknown" means the
   * capsule names a prekey this browser no longer holds; the caller asks the
   * author to re-seal. */
  async open(
    author: string,
    envelope: string,
    capsule: Uint8Array,
    index: number,
    body: Uint8Array,
  ): Promise<Uint8Array | "unknown"> {
    const key = await this.openKey(author, envelope, capsule);
    return key === "unknown" ? key : key.open(index, body);
  }
  /** Unwrap this member's capsule into its own content key, which only it
   * and the author hold. "unknown": the capsule names a prekey this browser
   * no longer holds. */
  async openKey(
    author: string,
    envelope: string,
    capsule: Uint8Array,
  ): Promise<GroupContentKey | "unknown"> {
    this.live();
    if (!isRollingDigest(envelope)) throw new Error("Invalid envelope ID.");
    const d = await this.digest(author),
      id = unhex(envelope);
    let key: GroupContentKey;
    try {
      key = await this.envelopes.openKey(d.bytes, id, capsule);
    } catch (error) {
      if (error instanceof this.module.GroupEnvelopeUnknownKey)
        return "unknown";
      throw error;
    }
    const name = author + "/" + envelope;
    if (!this.opened.has(name)) {
      this.opened.add(name);
      if (this.opened.size > OPENED)
        this.opened.delete(this.opened.values().next().value!);
      const p = this.peer(author);
      p.lastOpen = Date.now();
      p.outstanding = Math.max(0, p.outstanding - 1);
      if (p.outstanding <= Math.floor((p.target ?? 2) / 2))
        void this.refresh(author);
    }
    // Keep the key for retries of this envelope, then let the SDK forget it.
    clearTimeout(this.releases.get(name)?.timer);
    this.releases.set(name, {
      author,
      timer: setTimeout(() => {
        this.releases.delete(name);
        if (!this.closed) this.envelopes.release(d.bytes, id);
      }, RELEASE_MS),
    });
    return key;
  }
  /** A fresh content key for one recipient alone: one reader per
   * ciphertext. Undefined while this browser holds none of its prekeys. */
  async sealFor(
    to: string,
    signal?: AbortSignal,
  ): Promise<
    | {
        key: GroupContentKey;
        envelope: string;
        capsule: Uint8Array;
        digest: string;
      }
    | undefined
  > {
    const { key } = await this.seal([to], signal);
    if (!key) return undefined;
    const digest = (await this.digest(to)).hex;
    const capsule = key.capsules.get(digest);
    if (!capsule) {
      key.key.wipe();
      throw new Error("The group envelope is missing its capsule.");
    }
    return { key: key.key, envelope: key.envelope, capsule, digest };
  }

  /** Ask the author for a fresh envelope, signed so a relay cannot spend the
   * author's prekeys on this member's behalf. */
  async askReseal(author: string, envelope: string) {
    const name = author + "/" + envelope,
      now = Date.now();
    for (const [key, at] of this.resealAsked)
      if (now - at >= RESEAL_MS) this.resealAsked.delete(key);
    // One request per envelope, and a few per author, per window: a member
    // that sends unopenable envelopes cannot make this tab sign without end.
    const recent = [...this.resealAsked.keys()].filter((key) =>
      key.startsWith(author + "/"),
    ).length;
    if (this.resealAsked.has(name) || recent >= RESEAL_PER_AUTHOR) return;
    this.resealAsked.set(name, now);
    const p = this.peer(author);
    await this.serial(author, "out", () =>
      this.sendControl(p, {
        kind: "group-reseal",
        to: author,
        peer: this.addressed(author),
        envelope,
      }),
    );
  }

  /** The member left or was removed: wipe its pools. Its high-water marks
   * and certified key stay, so its older records cannot be replayed. */
  async dropPeer(peer: string) {
    if (this.closed || peer === this.host.self) return;
    const d = await this.digest(peer);
    if (this.closed) return;
    this.envelopes.dropPeer(d.bytes);
    for (const [name, release] of this.releases)
      if (release.author === peer) {
        clearTimeout(release.timer);
        this.releases.delete(name);
      }
    this.peers.delete(peer);
  }
  destroy() {
    if (this.closed) return;
    this.closed = true;
    for (const { timer } of this.releases.values()) clearTimeout(timer);
    this.releases.clear();
    this.envelopes.destroy();
    this.delegate.contact.seed.fill(0);
  }
}

/** Binary layout of a sealed text or file write: the body, then each capsule
 * in the order the header lists them. */
export type SealedParts = {
  body: Uint8Array<ArrayBuffer>;
  capsules: Map<string, Uint8Array<ArrayBuffer>>;
};
const MAX_CAPSULE = 64 * 1024;
export function packSealed(
  header: { kind: string; bytes?: never; [key: string]: unknown },
  body: Uint8Array,
  capsules: readonly (readonly [string, Uint8Array])[],
): DynamicFrame {
  const bytes = new Uint8Array(
    body.length + capsules.reduce((n, [, c]) => n + c.length, 0),
  );
  bytes.set(body);
  let offset = body.length;
  for (const [, capsule] of capsules) {
    bytes.set(capsule, offset);
    offset += capsule.length;
  }
  return {
    ...header,
    body: body.length,
    capsules: capsules.map(([name, c]) => [name, c.length]),
    bytes,
  };
}
export function readSealed(f: DynamicFrame, limit: number): SealedParts {
  const bytes = f.bytes,
    list = f.capsules;
  if (
    !(bytes instanceof Uint8Array) ||
    !Number.isSafeInteger(f.body) ||
    (f.body as number) < 0 ||
    !Array.isArray(list) ||
    list.length > limit
  )
    throw new Error("Invalid sealed group record.");
  let offset = f.body as number;
  const capsules = new Map<string, Uint8Array<ArrayBuffer>>();
  for (const entry of list as unknown[]) {
    if (
      !Array.isArray(entry) ||
      entry.length !== 2 ||
      !isRollingDigest(entry[0]) ||
      capsules.has(entry[0]) ||
      !Number.isSafeInteger(entry[1]) ||
      entry[1] < 1 ||
      entry[1] > MAX_CAPSULE ||
      offset + entry[1] > bytes.length
    )
      throw new Error("Invalid sealed group record.");
    capsules.set(entry[0], bytes.subarray(offset, offset + entry[1]));
    offset += entry[1];
  }
  if (offset !== bytes.length) throw new Error("Invalid sealed group record.");
  return { body: bytes.subarray(0, f.body as number), capsules };
}

export type SealedEnvelope = {
  envelope: string;
  body: Uint8Array<ArrayBuffer>;
  capsules: ReadonlyMap<string, Uint8Array>;
};
export type SealedHeader = {
  kind: "group-text" | "group-file";
  head: unknown;
  epoch: unknown;
  author: string;
  envelope: string;
  index: number;
};
/** One hop of a sealed envelope: the body and the capsules this envelope
 * holds for `recipients`. `targets` names the members a coordinator forwards
 * to; their capsules must be among the recipients'. */
export async function sealedFrame(
  digest: (id: string) => Promise<MemberDigest>,
  header: SealedHeader,
  sealed: SealedEnvelope,
  recipients: readonly string[],
  targets?: readonly string[],
): Promise<DynamicFrame | undefined> {
  const capsules: [string, Uint8Array][] = [];
  for (const id of recipients) {
    const name = (await digest(id)).hex;
    const capsule = sealed.capsules.get(name);
    if (capsule) capsules.push([name, capsule]);
  }
  if (!capsules.length) return;
  return packSealed(
    { ...header, ...(targets?.length ? { targets: [...targets] } : {}) },
    sealed.body,
    capsules,
  );
}
/** What a coordinator sends one target: the body and that target's capsule. */
export function forwardedFrame(
  f: DynamicFrame,
  parts: SealedParts,
  name: string,
): DynamicFrame | undefined {
  const capsule = parts.capsules.get(name);
  if (!capsule) return;
  return packSealed(
    {
      kind: f.kind,
      head: f.head,
      epoch: f.epoch,
      author: f.author,
      envelope: f.envelope,
      index: f.index,
    },
    parts.body,
    [[name, capsule]],
  );
}

const decoder = new TextDecoder("utf-8", { fatal: true });
/** The sealed plaintext of a text: the author's signed record. */
export const packSignedText = (signed: unknown) =>
  encoder.encode(JSON.stringify(signed));
export const readSignedText = (plain: Uint8Array): unknown =>
  JSON.parse(decoder.decode(plain));
/** The sealed plaintext of a file write: the signed record, then SDK cells. */
export function packSignedWrite(signed: unknown, bytes: Uint8Array) {
  const json = encoder.encode(JSON.stringify(signed));
  const out = new Uint8Array(4 + json.length + bytes.length);
  new DataView(out.buffer).setUint32(0, json.length);
  out.set(json, 4);
  out.set(bytes, 4 + json.length);
  return out;
}
export function readSignedWrite(plain: Uint8Array): {
  signed: unknown;
  bytes: Uint8Array<ArrayBuffer>;
} {
  if (plain.length < 4) throw new Error("Invalid sealed file write.");
  const length = new DataView(
    plain.buffer,
    plain.byteOffset,
    plain.byteLength,
  ).getUint32(0);
  if (4 + length > plain.length) throw new Error("Invalid sealed file write.");
  return {
    signed: JSON.parse(decoder.decode(plain.subarray(4, 4 + length))),
    bytes: Uint8Array.from(plain.subarray(4 + length)),
  };
}
