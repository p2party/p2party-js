import { connectionAttempt } from "./connectionTimeline";
import type { P2PartySession } from "../session";
import {
  groupPeerAuthentication,
  type GroupIdentity,
} from "./groupSigningIdentity";
import type { RollingMember } from "./rollingGroupMembership";
import { ROLLING_VERSION } from "./rollingGroupProtocol";
import {
  GROUP_WINDOW,
  GROUP_WIRE_CREDIT,
  GroupAssembler,
  encodeGroupFrame,
  decodeGroupFrame,
  type DynamicFrame,
  groupFrameBudget,
  groupPieces,
  needsPublicCandidate,
} from "./dynamicGroupWire";
import {
  VolunteerLink,
  Inbox,
  HELLO,
  ROOT,
  CHUNK,
  packet,
  readSdkMessage,
  sendSdkMessage,
  until,
  deferred,
  fingerprint,
  unhex,
  type VolunteerDescription,
} from "./volunteerChannels";
import { GROUP_SESSION_POLICY } from "./groupMessagePolicy";
const encoder = new TextEncoder();
export type { DynamicFrame } from "./dynamicGroupWire";
type Runtime = {
  sdk: typeof import("../session");
  identity: GroupIdentity;
  own: RollingMember;
  certificate: RTCCertificate;
  wasmBinary: ArrayBuffer;
  groupId: string;
  anchor: string;
  useStun: boolean | "auto";
  lookupUrls: string[];
};
export class DynamicGroupLink {
  private readonly report = connectionAttempt();
  peer?: RollingMember;
  link: VolunteerLink;
  private readonly inbox = new Inbox(
    2 * GROUP_WINDOW + 8,
    (GROUP_WINDOW + 2) * 65_536,
  );
  private readonly assembling = new GroupAssembler();
  private readonly credits = new Map<
    number,
    ReturnType<typeof deferred<void>>
  >();
  private txSequence = 0;
  private rxSequence = 0;
  private readonly scout?: AbortController;
  private readonly stopped = new AbortController();
  private sampleAuthenticatedPair?: () => Promise<void>;
  private session?: P2PartySession;
  supportsRoomReturn = false;
  private acceptsFiles = false;
  private acceptsTransferableInvites = false;
  private authenticating = false;
  private pending = 0;
  private queuedBytes = 0;
  private writes: Promise<void> = Promise.resolve();
  get supportsRoomFiles() {
    return this.acceptsFiles;
  }
  get supportsTransferableInvites() {
    return this.acceptsTransferableInvites;
  }
  get ready() {
    return !!this.session && !this.stopped.signal.aborted;
  }
  constructor(
    private runtime: Runtime,
    private offerer: boolean,
    private callbacks: {
      frame: (edge: DynamicGroupLink, value: DynamicFrame) => Promise<void>;
      ready: (edge: DynamicGroupLink) => Promise<void>;
      capabilities: (edge: DynamicGroupLink) => void;
      down: (edge: DynamicGroupLink, why: string) => void;
      rosterSize: () => number;
      disconnectGraceMs: (edge: DynamicGroupLink) => number | undefined;
    },
  ) {
    // Automatic answering uses a local-only offer to inspect candidates.
    // No remote description is ever applied to this discovery connection.
    if (!offerer && runtime.useStun === "auto")
      this.scout = new AbortController();
    this.link = this.makeLink(
      runtime.useStun === true,
      offerer || runtime.useStun === "auto",
      this.scout,
    );
  }
  private makeLink(
    useStun: boolean,
    initiator = this.offerer,
    scout?: AbortController,
  ) {
    const link = new VolunteerLink({
      label: "p2party-incremental-group-v" + ROLLING_VERSION,
      useStun,
      lookupUrls: this.runtime.lookupUrls,
      certificate: this.runtime.certificate,
      initiator,
      onRecord: (record) => {
        if (record[0] === GROUP_WIRE_CREDIT) {
          if (!this.ready || record.length !== 5)
            throw Error("Invalid transport credit.");
          const seq = new DataView(
              record.buffer,
              record.byteOffset + 1,
              4,
            ).getUint32(0),
            credit = this.credits.get(seq);
          if (!credit) throw Error("Unexpected transport credit.");
          this.credits.delete(seq);
          credit.resolve();
          return;
        }
        if (![HELLO, ROOT, CHUNK].includes(record[0]))
          throw new Error("Unrecognized private group record.");
        this.inbox.push(record);
      },
      disconnectGraceMs: () => this.callbacks.disconnectGraceMs(this),
      onFailure: (why) => (scout ? scout.abort(Error(why)) : this.close(why)),
    });
    if (!scout && !this.report.signal.aborted) {
      this.sampleAuthenticatedPair = this.runtime.sdk.observeIceConnection(
        link.pc,
        ({ stage, detail }) => this.report.update(stage, detail),
        AbortSignal.any([this.report.signal, this.stopped.signal]),
      );
    }
    return link;
  }
  async description(type: "offer" | "answer") {
    const signal = this.stopped.signal;
    // Applying a remote offer starts ICE connectivity checks. A nominated
    // path and its DTLS handshake must stay on the PC that generated the answer.
    if (type === "answer" || this.runtime.useStun !== "auto")
      return this.link.local(type, signal);
    const local = await this.localCandidates();
    if (local && !needsPublicCandidate(local.sdp)) return local;
    this.link.close();
    this.link = this.makeLink(true);
    return this.link.local(type, signal);
  }
  private async localCandidates() {
    const signal = this.scout
      ? AbortSignal.any([this.stopped.signal, this.scout.signal])
      : this.stopped.signal;
    try {
      return await this.link.local("offer", signal);
    } catch (error) {
      if (this.stopped.signal.aborted) throw error;
      return undefined;
    }
  }
  async accept(
    contact: RollingMember,
    description: VolunteerDescription,
    type: "offer" | "answer",
  ) {
    if (this.peer)
      throw new Error("A description was already applied to this link.");
    if (type === "offer" && !this.offerer && this.runtime.useStun === "auto") {
      if (fingerprint(description, type) !== contact.fingerprint)
        throw new Error(
          "The direct certificate differs from your contact card.",
        );
      const local = await this.localCandidates().finally(() =>
        this.link.close(),
      );
      this.stopped.signal.throwIfAborted();
      this.link = this.makeLink(!local || needsPublicCandidate(local.sdp));
    }
    await this.link.remote(
      description,
      type,
      this.stopped.signal,
      contact.fingerprint,
    );
    this.peer = contact;
  }
  start() {
    if (this.authenticating || !this.peer) return;
    this.authenticating = true;
    void this.authenticate(this.peer).catch(() =>
      this.close("Could not verify or reach the peer."),
    );
  }
  private async authenticate(remote: RollingMember) {
    const r = this.runtime,
      signal = this.stopped.signal;
    // A guest can hand the manual answer back at any point in the invitation
    // window. The offerer can time connectivity once it has applied that answer.
    let timeout = this.offerer
      ? setTimeout(() => this.close("The peer connection timed out."), 20_000)
      : undefined;
    try {
      await until(this.link.opened.promise, signal);
      clearTimeout(timeout);
      timeout = setTimeout(
        () => this.close("The peer handshake timed out."),
        30_000,
      );
      const session = await r.sdk.createSession({
        role: this.offerer ? "initiator" : "responder",
        identity: r.identity,
        ...(await groupPeerAuthentication(r.identity, remote.identity)),
        channel: {
          channelId: encoder.encode(
            `p2party/incremental-group/v${ROLLING_VERSION}/${r.groupId}/${r.anchor}`,
          ),
          localFingerprint: unhex(r.own.fingerprint),
          remoteFingerprint: unhex(remote.fingerprint),
        },
        transport: {
          send: (bytes) => {
            signal.throwIfAborted();
            this.link.send(packet(HELLO, bytes));
          },
          recv: () => this.inbox.read(HELLO, signal),
        },
        // The certified genesis names this hop suite for every member pair.
        mode: GROUP_SESSION_POLICY.authMode,
        pqMode: GROUP_SESSION_POLICY.pqMode,
        crypto: { wasmBinary: r.wasmBinary },
      });
      if (signal.aborted) {
        await session.destroy();
        signal.throwIfAborted();
      }
      this.session = session;
      this.report.record("session-ready");
      void this.sampleAuthenticatedPair?.();
      void this.listen().catch(() =>
        this.close("The peer's group message could not be verified."),
      );
      // Announce optional transfers after authenticating the current room session.
      await this.send({
        kind: "room-file-capability",
        version: 1,
        transferableInvitations: 1,
        roomReturn: 1,
      });
      await this.callbacks.ready(this);
    } finally {
      clearTimeout(timeout);
    }
  }
  private async listen() {
    const signal = this.stopped.signal;
    while (!signal.aborted) {
      const bytes = await readSdkMessage(
        this.session!,
        this.inbox,
        signal,
        this.runtime.sdk.WIRE_CHUNK_FRAME_LEN,
      );
      const assembled = this.assembling.push(
        bytes,
        groupFrameBudget(this.callbacks.rosterSize()),
      );
      const ack = new Uint8Array(5);
      ack[0] = GROUP_WIRE_CREDIT;
      new DataView(ack.buffer).setUint32(1, this.rxSequence);
      this.rxSequence = (this.rxSequence + 1) >>> 0;
      this.link.send(ack);
      if (!assembled) continue;
      const item = decodeGroupFrame(assembled);
      if (item.kind === "room-file-capability") {
        this.acceptsFiles = item.version === 1;
        this.supportsRoomReturn = item.roomReturn === 1;
        this.acceptsTransferableInvites = item.transferableInvitations === 1;
        this.callbacks.capabilities(this);
        continue;
      }
      await this.callbacks.frame(this, item);
    }
  }
  async send(frame: DynamicFrame) {
    if (!this.ready || this.pending >= 64)
      throw new Error("This peer is unavailable or busy.");
    if (frame.kind === "group-file" && !this.acceptsFiles)
      throw Error("A member must update their room before receiving files.");
    const bytes = encodeGroupFrame(frame);
    if (bytes.length > groupFrameBudget(this.callbacks.rosterSize()))
      throw new Error("The group record exceeds the transport limit.");
    if (this.pending && this.queuedBytes + bytes.length > 4 * 1024 * 1024)
      throw new Error("The member connection reached its send buffer.");
    this.pending++;
    this.queuedBytes += bytes.length;
    const write = this.writes.then(async () => {
      for (const piece of groupPieces(bytes)) {
        const signal = this.stopped.signal;
        if (this.credits.size >= GROUP_WINDOW) {
          const first = this.credits.values().next().value!;
          await until(
            first.promise,
            AbortSignal.any([signal, AbortSignal.timeout(15_000)]),
          );
        }
        await this.link.writable(
          this.runtime.sdk.WIRE_CHUNK_FRAME_LEN + 128,
          signal,
        );
        const seq = this.txSequence;
        this.txSequence = (seq + 1) >>> 0;
        this.credits.set(seq, deferred<void>());
        await sendSdkMessage(this.session!, this.link, piece, () =>
          signal.throwIfAborted(),
        );
      }
    });
    this.writes = write.catch(() => {});
    try {
      await write;
    } finally {
      this.pending--;
      this.queuedBytes -= bytes.length;
    }
  }
  close(why = "The peer left.") {
    if (this.stopped.signal.aborted) return;
    this.stopped.abort(new Error(why));
    this.link.close();
    this.inbox.clear();
    this.credits.clear();
    if (this.session) void this.session.destroy().catch(() => {});
    this.callbacks.down(this, why);
  }
}
