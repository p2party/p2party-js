import { RoomIceRestart } from "./roomIceRestart";
import { PeerRoomRecovery, type OpenPeerRecovery } from "./peerRoomRecovery";
import { WIRE_CHUNK_FRAME_LEN } from "@p2party/protocol";
import { createSession } from "@p2party/session";
import { observeIceConnection } from "@p2party/net";
import { connectionAttempt } from "./connectionTimeline";
import type { P2PartySession } from "@p2party/session";
import {
  groupPeerAuthentication,
  type GroupIdentity,
} from "./groupSigningIdentity";
import type { RollingMember } from "./rollingGroupMembership";
import { ROLLING_VERSION } from "./rollingGroupProtocol";
import {
  CELL_GROUP_KINDS,
  GROUP_SMALL_PIECE,
  GROUP_SMALL_WINDOW,
  GROUP_WINDOW,
  GROUP_WIRE_CONTROL,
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
  sendSdkMessage,
  until,
  deferred,
  fingerprint,
  MAX_LINK_CANDIDATES,
  type VolunteerDescription,
} from "./volunteerChannels";
import { GROUP_SESSION_POLICY } from "./groupMessagePolicy";
import { ControlLane } from "./controlLane";
import { selectedIcePair, throughRelay } from "@p2party/net";
const encoder = new TextEncoder();
/** How long a link that looks at its own candidates first waits for them. */
const SCOUT_MS = 1500;
/**
 * How long what a scout saw of this browser's candidates holds for a link
 * made after it. An introduction starts one (DynamicGroup `scout`), so that
 * the invitation link made once the two browsers have met need not wait for
 * one of its own. 30 s covers a private introduction on a phone (11 to 14 s
 * on the owner's iPhone on 5G, docs/one-room.md) with room to spare, and
 * keeps short the time in which the browser may have changed networks
 * since (a phone leaving Wi-Fi): a link made later looks again.
 */
export const SCOUT_FRESH_MS = 30_000;
/** Whether a link needs an address lookup, from what this browser's own
 * candidates showed: none, or no public address among them. */
const needsLookup = (local?: VolunteerDescription) =>
  !local || needsPublicCandidate(local.sdp);
/**
 * Look at this browser's own candidates on a connection made for that alone
 * and closed after, to which no remote description is ever applied: whether
 * a link needs an address lookup.
 */
export async function scoutCandidates(
  certificate: RTCCertificate,
  signal: AbortSignal,
): Promise<boolean> {
  const scout = new VolunteerLink({
    certificate,
    initiator: true,
    onRecord: () => {},
    onFailure: () => {},
  });
  try {
    return needsLookup(
      await scout.local("offer", signal, SCOUT_MS).catch(() => {
        signal.throwIfAborted();
        return undefined;
      }),
    );
  } finally {
    scout.close();
  }
}
export type { DynamicFrame } from "./dynamicGroupWire";

type Runtime = {
  identity: GroupIdentity;
  own: RollingMember;
  certificate: RTCCertificate;
  wasmBinary: ArrayBuffer;
  groupId: string;
  anchor: string;
  adaptiveMedia?: boolean;
  textBoard?: boolean;
  volunteerTexts?: boolean;
  useStun: boolean | "auto";
  /** The room's lookup servers, read each time this link builds a
   * connection: one that turns to a lookup after looking at its own
   * candidates takes the list as it is then. */
  lookupUrls: () => string[];
  /** With `useStun: "auto"`: what a scout begun earlier saw, while it holds
   * (SCOUT_FRESH_MS), or undefined. */
  scouted?: () => boolean | undefined;
};
/** How one link may use an operator's relay: only a link between a
 * member that entered through an operator's door and the coordinator that
 * holds that door (operatorRelay.ts). */
export type LinkPath = {
  /** The TURN server of the grant this browser holds for this link. */
  relay?: RTCIceServer[];
  /** Take the peer's relay candidates. */
  allowRelay?: boolean;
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
  /** With `useStun: "auto"` and no scout's word: this link looks at its
   * own candidates first. */
  private readonly auto: boolean;
  /** An answerer's look at its candidates (scoutCandidates). */
  private readonly scouting?: Promise<boolean>;
  private readonly stopped = new AbortController();
  private sampleAuthenticatedPair?: () => Promise<void>;
  private session?: P2PartySession;
  private control?: ControlLane;
  supportsRoomReturn = false;
  private iceControl?: RoomIceRestart;
  peerRoutes?: PeerRoomRecovery;
  private parkTimer?: ReturnType<typeof setTimeout>;
  supportsCalls = false;
  supportsTextBoard = false;
  volunteersTexts = false;
  supportsAdaptiveMedia = false;
  private acceptsFiles = false;
  private acceptsTransferableInvites = false;
  private authenticating = false;
  private pending = 0;
  private queuedBytes = 0;
  private writes: Promise<void> = Promise.resolve();
  // The peer's candidates that came before its description was applied.
  private readonly early: (string | null)[] = [];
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
      /** The handshake proved the peer's key, before any of its records
       * is read. */
      proven?: (edge: DynamicGroupLink) => void;
      ready: (edge: DynamicGroupLink) => Promise<void>;
      capabilities: (edge: DynamicGroupLink) => void;
      peerRoutes?: (
        edge: DynamicGroupLink,
        open: OpenPeerRecovery,
      ) => Promise<void>;
      down: (edge: DynamicGroupLink, why: string) => void;
      rosterSize: () => number;
      disconnectGraceMs: (edge: DynamicGroupLink) => number | undefined;
    },
    private readonly path: LinkPath = {},
  ) {
    const scouted =
      runtime.useStun === "auto" ? runtime.scouted?.() : undefined;
    this.auto = runtime.useStun === "auto" && scouted === undefined;
    if (!offerer && this.auto) {
      this.scouting = scoutCandidates(runtime.certificate, this.stopped.signal);
      this.scouting.catch(() => {});
    }
    this.link = this.makeLink(runtime.useStun === true || scouted === true);
  }
  private makeLink(useStun: boolean) {
    const link = new VolunteerLink({
      label: "p2party-incremental-group-v" + ROLLING_VERSION,
      useStun,
      lookupUrls: this.runtime.lookupUrls(),
      certificate: this.runtime.certificate,
      allowRelay: this.path.allowRelay,
      relayServers: this.path.relay,
      initiator: this.offerer,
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
        if (![HELLO, ROOT, CHUNK, GROUP_WIRE_CONTROL].includes(record[0]))
          throw new Error("Unrecognized private group record.");
        this.inbox.push(record);
      },
      disconnectGraceMs: () => this.callbacks.disconnectGraceMs(this),
      onFailure: (why) =>
        this.close(
          why,
          undefined,
          why === "A peer closed the connection." &&
            !!this.peerRoutes?.available,
        ),
    });
    if (!this.report.signal.aborted) {
      this.sampleAuthenticatedPair = observeIceConnection(
        link.pc,
        ({ stage, detail }) => this.report.update(stage, detail),
        AbortSignal.any([this.report.signal, this.stopped.signal]),
      );
    }
    return link;
  }
  /**
   * This end's description, at once: its candidates follow through
   * {@link onCandidate}. With `gatherMs`, for a code carried by hand, the
   * description waits for them and holds them.
   */
  async description(type: "offer" | "answer", gatherMs?: number) {
    const signal = this.stopped.signal;
    // Applying a remote offer starts ICE connectivity checks. A nominated
    // path and its DTLS handshake must stay on the PC that generated the answer.
    if (type === "answer" || !this.auto)
      return this.link.local(type, signal, gatherMs);
    const local = await this.localCandidates();
    if (!needsLookup(local)) return local!;
    this.link.close();
    this.link = this.makeLink(true);
    return this.link.local(type, signal, gatherMs);
  }
  /** This end's candidates as they are found, after {@link description};
   * null once there are no more. */
  onCandidate(listener: (candidate: string | null) => void) {
    this.link.onCandidate(listener);
  }
  /** A candidate the peer trickled (null: it has no more). */
  async addCandidate(candidate: string | null) {
    if (this.peer) return this.link.addCandidate(candidate);
    if (this.early.length >= MAX_LINK_CANDIDATES)
      throw new Error("The peer sent too many connection candidates.");
    this.early.push(candidate);
  }
  /** Looking at this browser's own candidates decides whether a link needs
   * an address lookup: an offer made for that waits for them. */
  private async localCandidates() {
    const signal = this.stopped.signal;
    try {
      return await this.link.local("offer", signal, SCOUT_MS);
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
    if (type === "offer" && this.scouting) {
      if (fingerprint(description, type) !== contact.fingerprint)
        throw new Error(
          "The direct certificate differs from your contact card.",
        );
      const lookup = await this.scouting;
      this.stopped.signal.throwIfAborted();
      if (lookup) {
        this.link.close();
        this.link = this.makeLink(true);
      }
    }
    await this.link.remote(
      description,
      type,
      this.stopped.signal,
      contact.fingerprint,
    );
    this.peer = contact;
    for (const candidate of this.early.splice(0))
      await this.link.addCandidate(candidate);
  }
  start() {
    if (this.authenticating || !this.peer) return;
    this.authenticating = true;
    void this.authenticate(this.peer).catch((error: unknown) =>
      this.close("Could not verify or reach the peer.", error),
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
      const session = await createSession({
        role: this.offerer ? "initiator" : "responder",
        identity: r.identity,
        ...(await groupPeerAuthentication(r.identity, remote.identity)),
        channel: {
          channelId: encoder.encode(
            `p2party/incremental-group/v${ROLLING_VERSION}/${r.groupId}/${r.anchor}`,
          ),
          localFingerprint: Uint8Array.fromHex(r.own.fingerprint),
          remoteFingerprint: Uint8Array.fromHex(remote.fingerprint),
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
      // Every record that is not sealed content travels unpadded on the
      // hop's control lane.
      this.control = await ControlLane.create(
        session,
        "p2party/one-room/hop-control/v1/",
        ["offerer", "answerer"],
        this.offerer,
        GROUP_WIRE_CONTROL,
      );
      this.session = session;
      this.callbacks.proven?.(this);
      this.report.record("session-ready");
      void this.sampleAuthenticatedPair?.();
      void this.listen().catch((error: unknown) =>
        this.close("The peer's group message could not be verified.", error),
      );
      // Announce optional transfers after authenticating the current room session.
      await this.send({
        kind: "room-file-capability",
        version: 1,
        transferableInvitations: 1,
        roomReturn: 1,
        liveCalls: 1,
        ...(this.runtime.textBoard && { textBoard: 1 }),
        ...(this.runtime.volunteerTexts && { volunteerTexts: 1 }),
        ...(this.runtime.adaptiveMedia && { encryptedRtp: 1 }),
        iceControl: 1,
        ...(this.callbacks.peerRoutes && { peerIce: 1 }),
      });
      await this.callbacks.ready(this);
    } finally {
      clearTimeout(timeout);
    }
  }
  /** The next record in arrival order: a cell (root, then frame) or an
   * unpadded control record. */
  private async nextRecord(signal: AbortSignal): Promise<Uint8Array> {
    const record = await this.inbox.next(signal);
    if (record[0] === GROUP_WIRE_CONTROL) return this.control!.open(record);
    if (record[0] !== ROOT || record.length !== 65)
      throw new Error("Unexpected group record.");
    const frame = await this.inbox.next(signal);
    if (frame[0] !== CHUNK || frame.length !== 1 + WIRE_CHUNK_FRAME_LEN)
      throw new Error("Invalid encrypted frame.");
    return this.session!.decrypt({
      protocolVersion: 4,
      root: record.subarray(1),
      frames: [frame.subarray(1)],
    });
  }
  private async listen() {
    const signal = this.stopped.signal;
    while (!signal.aborted) {
      const bytes = await this.nextRecord(signal);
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
        this.supportsTextBoard = item.textBoard === 1;
        this.volunteersTexts =
          this.supportsTextBoard && item.volunteerTexts === 1;
        this.supportsCalls = item.liveCalls === 1;
        this.supportsAdaptiveMedia =
          !!this.runtime.adaptiveMedia && item.encryptedRtp === 1;
        this.supportsRoomReturn = item.roomReturn === 1;
        if (item.peerIce === 1 && this.session && !this.peerRoutes)
          await this.callbacks
            .peerRoutes?.(this, (handlers) =>
              PeerRoomRecovery.create(
                this.link.pc,
                this.session!,
                this.offerer,
                this.runtime.anchor,
                handlers,
              ),
            )
            .catch(() => {});
        if (
          item.iceControl === 1 &&
          this.relayAllowed &&
          !this.iceControl &&
          this.peer &&
          this.session
        ) {
          this.iceControl = await RoomIceRestart.open(
            this.link,
            this.session,
            this.offerer,
            this.peer.fingerprint,
            signal,
          ).catch(() => undefined);
        }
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
    if (frame.kind === "group-call" && !this.supportsCalls)
      throw Error("This member has no live call support.");
    if (frame.kind === "group-file" && !this.acceptsFiles)
      throw Error("A member must update their room before receiving files.");
    if (
      (frame.kind === "group-text-key" ||
        frame.kind === "group-text-copy" ||
        frame.kind === "group-text-clear") &&
      !this.supportsTextBoard
    )
      throw Error("This member has no offline text support.");
    const bytes = encodeGroupFrame(frame);
    if (bytes.length > groupFrameBudget(this.callbacks.rosterSize()))
      throw new Error("The group record exceeds the transport limit.");
    if (this.pending && this.queuedBytes + bytes.length > 4 * 1024 * 1024)
      throw new Error("The member connection reached its send buffer.");
    this.pending++;
    this.queuedBytes += bytes.length;
    const cells = CELL_GROUP_KINDS.has(frame.kind);
    const write = this.writes.then(async () => {
      for (const piece of groupPieces(bytes)) {
        const signal = this.stopped.signal;
        const window =
          !cells && piece.length <= GROUP_SMALL_PIECE
            ? GROUP_SMALL_WINDOW
            : GROUP_WINDOW;
        if (this.credits.size >= window) {
          const first = this.credits.values().next().value!;
          await until(
            first.promise,
            AbortSignal.any([signal, AbortSignal.timeout(15_000)]),
          );
        }
        await this.link.writable(WIRE_CHUNK_FRAME_LEN + 128, signal);
        const seq = this.txSequence;
        this.txSequence = (seq + 1) >>> 0;
        this.credits.set(seq, deferred<void>());
        if (cells)
          await sendSdkMessage(this.session!, this.link, piece, () =>
            signal.throwIfAborted(),
          );
        else {
          const record = await this.control!.seal(piece);
          signal.throwIfAborted();
          this.link.send(record);
        }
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
  retryDirect() {
    this.iceControl?.retry();
  }
  /** The link was closed. */
  get ended() {
    return this.stopped.signal.aborted;
  }
  /** Why the link was closed (an Error carrying `close`'s reason). */
  get endReason(): unknown {
    return this.stopped.signal.reason;
  }
  /** Whether this link may run through an operator's relay. */
  get relayAllowed() {
    return this.path.allowRelay === true;
  }
  /**
   * Whether the connection's selected path runs through a relay; undefined
   * while the browser reports none. Without `relayAddresses`, by candidate
   * types only (the link a door's relay is allowed on). With them, the
   * check for a link that may not use a relay (throughRelay): a relayed
   * candidate, or a remote address the browser shows that is a known
   * relay's, whatever type the peer claimed for it.
   */
  async relayed(
    relayAddresses?: ReadonlySet<string>,
  ): Promise<boolean | undefined> {
    const stats = await this.link.pc.getStats();
    const pair = selectedIcePair(stats);
    if (!pair) return;
    if (relayAddresses) return throughRelay(stats, relayAddresses);
    return pair.localType === "relay" || pair.remoteType === "relay";
  }
  /** Close the link; `cause`, when given, is what made it close, kept on
   * the reason (endReason). */
  retirePeerRoutes() {
    clearTimeout(this.parkTimer);
    this.peerRoutes?.close();
    this.peerRoutes = undefined;
    if (this.ended) this.link.close();
  }
  close(why = "The peer left.", cause?: unknown, keepSignal = false) {
    if (this.stopped.signal.aborted) return;
    this.stopped.abort(new Error(why, cause === undefined ? {} : { cause }));
    if (keepSignal)
      this.parkTimer = setTimeout(() => this.link.close(), 18_000);
    else this.link.close();
    this.inbox.clear();
    this.credits.clear();
    if (this.session) void this.session.destroy().catch(() => {});
    this.callbacks.down(this, why);
  }
}
