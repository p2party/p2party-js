import { isRollingDigest } from "./rollingGroupProtocol";
import { connectionAttempt } from "./connectionTimeline";
import type { RoomFileProgress } from "../session";
import { GroupTextQueue } from "./groupTextQueue";
import {
  freshGroupIdentity,
  groupIdentityId,
  wipeGroupIdentity,
  type GroupIdentity,
} from "./groupSigningIdentity";
import { isGroupIdentity } from "./rollingGroupKeys";
import {
  rollingAncestor,
  restoreVoteCheckpoint,
  voteCheckpoint,
  type VoteCheckpoint,
} from "./rollingGroupContext";
import type { GroupEntry, GroupIntroductionContact } from "./groupIntroduction";
import type { RoomLookupPolicy, SignedRoomLookup } from "./roomLookup";
import type { GroupReload } from "./groupReload";
import { PRIVATE_GROUP_RECEIVE_WIDTH } from "./privateGroupDelivery";
import { GroupElection } from "./dynamicGroupElection";
import {
  GroupLossChecks,
  PauseLimiter,
  pauseGrounds,
} from "./dynamicGroupFailure";
import { roomWasmBinary } from "./services";
import { roomCryptoEnabled } from "./cryptoPolicy";
import { certificatePin } from "./volunteerTransport";
import { GROUP_SESSION_POLICY } from "./groupMessagePolicy";
import {
  deadline,
  deferred,
  fingerprint,
  hex,
  until,
  type VolunteerDescription,
} from "./volunteerChannels";
import { HistorySuffix, historyPage } from "./dynamicGroupHistory";
import { GROUP_VOTES_PER_PAGE, groupFrameBudget } from "./dynamicGroupWire";
import {
  checkDirect,
  offerDirect,
  type DirectConsent,
} from "./dynamicGroupPaths";
import {
  RollingTextWindow,
  signRollingText,
  verifyRollingText,
  resignRollingText,
  verifiedFileDigest,
  signRollingReceipt,
  inspectRollingReceipt,
  verifyRollingReceipt,
  type RollingText,
  type RollingReceipt,
} from "./rollingGroupDelivery";
import { DynamicGroupLink, type DynamicFrame } from "./dynamicGroupLink";
import { ControlQueue, EarlyRecords } from "./groupControlQueue";
import {
  DoorKeeper,
  type DoorHeld,
  type DoorNotice,
  type DoorSecrets,
} from "./doorKeeper";
import {
  admitThroughCarrier,
  forwardAdmission,
  LinkCarrier,
  type DoorInstance,
  type DoorRequest,
  type IntroductionCarrier,
} from "./doorAdmission";
import {
  exportDoorKey,
  importDoorKey,
  newDoorSigningKey,
  signDoor,
  toBase64Url,
  verifyDoor,
  type DoorSignaling,
  type DoorSigningKey,
} from "./doorSignaling";
import { rollingBytes, verifyRollingSignature } from "./rollingGroupKeys";
import {
  DoorDirectory,
  DoorOperators,
  readDoorHeld,
  readDoorPass,
  signDoorHeld,
  signDoorPass,
} from "./doorAnnouncements";
import { TextOrder } from "./groupTextOrder";
import {
  GROUP_ENVELOPE_ADVERT_ENTRY_BYTES,
  GROUP_ENVELOPE_MAX_STOCK,
  sdkGroupEnvelopes,
  type GroupEnvelopeModule,
} from "./groupEnvelopeApi";
// Texts in flight per recipient, and how long one waits before a resend.
const TEXT_WINDOW = 8;
const RESEND_MS = 2500;
// An advertisement holds at most seven prekeys and its signatures.
const MAX_CONTROL_BODY =
  GROUP_ENVELOPE_MAX_STOCK * GROUP_ENVELOPE_ADVERT_ENTRY_BYTES + 32 * 1024;
import {
  ENVELOPE_CONTROL_KINDS,
  GroupEnvelopeSession,
  forwardedFrame,
  packSealed,
  sealedFrame,
  packSignedText,
  packSignedWrite,
  readSealed,
  readSignedText,
  readSignedWrite,
  type EnvelopeKey,
  type SealedEnvelope,
} from "./groupEnvelopeSession";
import {
  applyRollingCertificate,
  authorizeRollingJoin,
  certifyRollingChange,
  createRollingGenesis,
  createRollingSigner,
  createRollingVoter,
  proveRollingJoin,
  signRollingLeave,
  verifyRollingLeave,
  signRollingDisconnect,
  verifyRollingDisconnect,
  type RollingDisconnect,
  type RollingLeave,
  observeRollingView,
  rollingHandoff,
  rollingInvitation,
  ROLLING_PROBE_TTL_MS,
  rollingDeparture,
  rollingMajority,
  rollingMember,
  rollingProposalId,
  validRollingRoomId,
  verifyRollingChain,
  verifyRollingProposal,
  verifyRollingVote,
  ROLLING_PROBE_GRACE_MS,
  ROLLING_TEXT_BYTES,
  ROLLING_VERSION,
  verifyRollingGenesis,
  signRollingStandby,
  verifyRollingStandby,
  doorHolders,
  foundingDoor,
  nextDoor,
  rollingDoor,
  signDoorConsent,
  DoorSuiteUnknown,
  type RollingDelegation,
  type RollingChain,
  type RollingGenesis,
  type RollingCertificate,
  type RollingGrant,
  type RollingMember,
  type RollingProposal,
  type RollingView,
  type RollingVote,
} from "./rollingGroupMembership";

export type DynamicGroupContact = RollingMember;
export type DynamicGroupInvite = {
  lookup?: SignedRoomLookup;
  version: typeof ROLLING_VERSION;
  groupId: string;
  id: string;
  expiresAt: number;
  anchor: string;
  head: string;
  coordinator: RollingMember;
  description: VolunteerDescription;
};
export type DynamicGroupAnswer = {
  version: typeof ROLLING_VERSION;
  groupId: string;
  id: string;
  member: RollingMember;
  description: VolunteerDescription;
};
export type DynamicGroupState = {
  phase:
    "waiting" | "joining" | "ready" | "electing" | "unavailable" | "closed";
  members: RollingMember[];
  coordinator: string | null;
  standby: string | null;
  standbyReady: boolean;
  invitation?: string;
  invitationReady?: boolean;
  reusableInvitation?: true;
  admissionQuorum?: true;
  checkingReturnHead?: true;
  epoch: number;
  connected: string[];
  reachable: string[];
  relayed: string[];
  canSend: boolean;
  pendingTexts: { id: string; waiting: string[] }[];
  fileWaiting: string[];
  canInvite: boolean;
  /** The words-and-PIN door, once the room ever had one. */
  door?: {
    state: "on" | "off";
    epoch: number;
    /** The door's words, for the invite panel, while it is on. */
    name?: string;
    words?: string;
    /** This browser holds the door at a signaling server now. */
    holding: boolean;
    /** The member that announced it holds the door. */
    holder?: string;
    /** A door change this browser asked for is waiting for votes. */
    pending?: true;
  };
};
/** The words-and-PIN door of a room (spec sections 2 to 6). */
export type DynamicGroupDoorOptions = {
  /** Signal-role entries of the signed directory. Read only by a member
   * that holds the door: a private member never contacts its operator. */
  instances(): Promise<readonly DoorInstance[]>;
  /** Turn the door on at Create, with fresh words. */
  open?: { name?: string };
  /** This browser came in through the door with these words. `holdDoor`:
   * it agreed to hold the door when no other holder is online, after the
   * one-line disclosure. */
  entered?: {
    origin: string;
    name: string;
    words: string;
    keys?: import("../session").OneRoomDoorKeys;
    holdDoor: boolean;
  };
  onNotice?(notice: DoorNotice): void;
  /** For tests: open door sockets another way. */
  connect?(url: string, origin: string): Promise<DoorSignaling>;
};
type VerifyIntroducers = (
  operators: import("./introductionOperators").OperatorPair,
  signal: AbortSignal,
) => Promise<void>;
export type DynamicGroupOptions = {
  verifyIntroducers?: VerifyIntroducers;
  lookupPolicy?: RoomLookupPolicy;
  carriedLookupPolicy?: RoomLookupPolicy;
  confirmLookup?: () => Promise<string[]>;
  confirmIntroducedLookup?: (
    stores: readonly string[],
    signal: AbortSignal,
  ) => Promise<string[]>;
  groupId: string;
  founder?: boolean;
  allowDirect?: boolean;
  name?: string;
  useStun?: boolean | "auto";
  recovery?: boolean;
  recoveryOperators?: import("./introductionOperators").OperatorPair;
  restored?: {
    state: GroupCheckpoint;
    certificate: RTCCertificate;
    identity: GroupIdentity;
  };
  storage?: (
    identity: GroupIdentity,
    certificate: RTCCertificate,
  ) => Promise<GroupReload | undefined>;
  onState?: (state: DynamicGroupState) => void;
  onMessage?: (m: {
    from: string;
    text: string;
    id: string;
  }) => void | Promise<void>;
  onFile?: (
    from: string,
    progress: RoomFileProgress | null,
    transferId?: string,
  ) => void | Promise<void>;
  onError?: (text: string) => void;
  /** The per-recipient envelope implementation. Defaults to the SDK's. */
  envelopes?: GroupEnvelopeModule | (() => Promise<GroupEnvelopeModule>);
  /** The room's words-and-PIN door. */
  door?: DynamicGroupDoorOptions;
};
export type GroupCheckpoint = {
  version: typeof ROLLING_VERSION;
  groupId: string;
  contact: RollingMember;
  chain: RollingChain;
  vote?: VoteCheckpoint;
  sequence: string;
  firstChatPending?: boolean;
  received: [string, string][];
  recoveryLinks: [string, GroupEntry][];
  introduction?: GroupIntroductionContact;
  roomRecovery?: RecoveryContact;
  /** The door's words, and its key's seed for an eligible holder. */
  door?: { epoch: number; name: string; words: string; seed?: string };
  /** R1: operators that served this room's door, and those this member
   * contacted for it. */
  doorOperators?: { served: string[]; contacted: string[] };
};
type RecoveryContact = { coordinator: string; anchor: string } & (
  { route: "invitation" } | { route: "members"; key: string; secret: string }
);
function readRecoveryContact(
  value: unknown,
  coordinator: string,
  anchor: string,
): RecoveryContact | undefined {
  if (
    !value ||
    typeof value !== "object" ||
    !("coordinator" in value) ||
    value.coordinator !== coordinator ||
    !("anchor" in value) ||
    value.anchor !== anchor ||
    !("route" in value)
  )
    return;
  if (value.route === "invitation")
    return { coordinator, anchor, route: "invitation" };
  if (
    value.route !== "members" ||
    !("key" in value) ||
    typeof value.key !== "string" ||
    !("secret" in value) ||
    typeof value.secret !== "string" ||
    !/^[-_A-Za-z0-9]{43}$/u.test(value.key) ||
    !/^[-_A-Za-z0-9]{43}$/u.test(value.secret) ||
    value.key === value.secret
  )
    return;
  return {
    coordinator,
    anchor,
    route: "members",
    key: value.key,
    secret: value.secret,
  };
}
export type DynamicGroup = {
  verifyIntroducers?: VerifyIntroducers;
  contact: RollingMember;
  lookupAfterIntroduction(
    stores: readonly string[],
    signal: AbortSignal,
  ): Promise<string[]>;
  groupId: string;
  invitationOrigin(): { anchor: string; head: string } | undefined;
  signInvitationLookup(entry: GroupEntry): Promise<void>;
  setIntroduction(contact: GroupIntroductionContact | null): Promise<void>;
  activeIntroduction():
    { entry: GroupEntry; contact: GroupIntroductionContact } | undefined;
  createInvite(
    returningMember?: string,
    ticket?: string,
    handCarried?: boolean,
    roomReturn?: "member-link" | "members-only",
    via?: { door: number },
  ): Promise<DynamicGroupInvite>;
  waitForAdmission(
    invite: DynamicGroupInvite,
    signal: AbortSignal,
  ): Promise<void>;
  prepareHandoff(signal: AbortSignal): Promise<void>;
  checkpoint(): GroupCheckpoint | undefined;
  reconnect(): void;
  resumeFile(
    signal: AbortSignal,
    confirmed: (bytes: number) => void,
  ): Promise<File | undefined>;
  answerInvite(
    invite: DynamicGroupInvite,
    trustedCoordinator: RollingMember,
    ticket?: { ticket: string; parent: string },
    returning?: boolean,
  ): Promise<DynamicGroupAnswer>;
  acceptAnswer(
    reply: DynamicGroupAnswer,
    trustedGuest: RollingMember,
    returning?: boolean,
  ): Promise<void>;
  cancelInvite(id?: string): void;
  retryLinks(): void;
  send(text: string, queued?: (id: string) => void): Promise<void>;
  sendFile(
    file: File,
    signal: AbortSignal,
    confirmed: (bytes: number) => void,
  ): Promise<void>;
  leave(): Promise<void>;
  close(): void;
  /**
   * Turn the words-and-PIN door on, with fresh words, or off. Resolves once
   * the room certified the change: the words to show while it is on.
   */
  setDoor(on: boolean): Promise<{ name: string; words: string } | null>;
};
export const newDynamicGroupId = () =>
  hex(crypto.getRandomValues(new Uint8Array(16)));
const same = (a: RollingMember, b: RollingMember) =>
  a.identity === b.identity &&
  a.fingerprint === b.fingerprint &&
  (a.name ?? "") === (b.name ?? "");
const encoder = new TextEncoder();
const retryDelay = (initial: number, attempts: number) =>
  Math.min(30_000, initial * 2 ** Math.min(attempts, 7));
type Sponsor = {
  target?: string;
  acceptsReturn?: boolean;
  returnOnly?: boolean;
  id: string;
  expiresAt: number;
  edge: DynamicGroupLink;
  head: string;
  done: ReturnType<typeof deferred<boolean>>;
  voted: boolean;
  accepting: boolean;
  /** An admission through the door of this epoch. */
  door?: number;
};
type Poll = {
  proposal: RollingProposal;
  id: string;
  votes: Map<string, RollingVote>;
  // The coordinator's own signed disconnect, sent with a pause proposal.
  observation?: RollingDisconnect;
};
type Attempt = {
  id: string;
  via: string;
  head: string;
  timer: ReturnType<typeof setTimeout>;
};

export async function createDynamicGroup(
  options: DynamicGroupOptions,
): Promise<DynamicGroup> {
  const { groupId } = options;
  const report = connectionAttempt();
  const allowDirect = options.allowDirect ?? true;
  if (!validRollingRoomId(groupId) || typeof allowDirect !== "boolean")
    throw new Error(
      "Choose whether to allow extra connections to admitted members.",
    );
  if (!roomCryptoEnabled(GROUP_SESSION_POLICY))
    throw new Error("This room's cryptographic suite was retired.");
  if (options.restored && options.restored.state.version !== ROLLING_VERSION)
    throw new Error("This saved group uses a retired room format.");
  const algorithm: EcKeyGenParams = { name: "ECDSA", namedCurve: "P-256" };
  const [sdk, wasmBinary, certificate, envelopeModule] = await Promise.all([
    import("../session"),
    roomWasmBinary(),
    options.restored?.certificate ??
      RTCPeerConnection.generateCertificate(algorithm),
    typeof options.envelopes === "function"
      ? options.envelopes()
      : (options.envelopes ?? sdkGroupEnvelopes()),
  ]);
  const [pin, identity] = await Promise.all([
    certificatePin(certificate),
    options.restored?.identity ?? freshGroupIdentity(wasmBinary),
  ]);
  const contact = rollingMember({
    identity: groupIdentityId(identity),
    fingerprint: pin,
    name: options.restored?.state.contact.name ?? options.name,
  });
  const self = contact.identity,
    signer = await createRollingSigner(identity),
    voter = createRollingVoter(signer);
  const saved = options.restored?.state;
  // The door's words, and the door key's seed while this member may hold it.
  let doorWords:
    | {
        name: string;
        words: string;
        keys: import("../session").OneRoomDoorKeys;
      }
    | undefined;
  let doorKey: { epoch: number; key: DoorSigningKey; seed: string } | undefined;
  let founding: import("./rollingGroupMembership").DoorRecord | undefined;
  if (options.founder && !saved && options.door?.open) {
    const fresh = await sdk.createOneRoomDoor(options.door.open.name ?? "");
    const key = await newDoorSigningKey();
    doorWords = { name: fresh.name, words: fresh.words, keys: fresh };
    doorKey = { epoch: 1, key, seed: await exportDoorKey(key) };
    founding = foundingDoor(
      self,
      fresh.locatorCommitment,
      toBase64Url(key.publicKey),
    );
  }
  let chain: RollingChain | undefined =
    saved?.chain ??
    (options.founder
      ? await createRollingGenesis(groupId, contact, signer, true, founding)
      : undefined);
  let view: RollingView | undefined = chain
    ? await verifyRollingChain(chain)
    : undefined;
  if (view) {
    if (
      saved &&
      (view.roomId !== groupId ||
        !same(saved.contact, contact) ||
        ![...view.members, ...(view.paused ?? [])].some((m) =>
          same(m, contact),
        ))
    )
      throw Error("The saved identity is outside the certified group.");
    restoreVoteCheckpoint(signer, view, saved?.vote);
  }
  const entered = options.door?.entered;
  if (entered)
    doorWords = {
      name: entered.name,
      words: entered.words,
      keys:
        entered.keys ??
        (await sdk.deriveOneRoomDoor(entered.name, entered.words)),
    };
  if (saved?.door && view?.door?.state === "on") {
    const keys = await sdk.deriveOneRoomDoor(saved.door.name, saved.door.words);
    if (keys.locatorCommitment === view.door.locatorCommitment) {
      doorWords = { name: keys.name, words: saved.door.words, keys };
      if (saved.door.seed && saved.door.epoch === view.door.epoch)
        doorKey = {
          epoch: saved.door.epoch,
          key: await importDoorKey(view.door.doorKey!, saved.door.seed),
          seed: saved.door.seed,
        };
    }
  }
  // R1: the operators that served this room's door in any epoch seen, and
  // those this browser contacted for it; kept for the life of the room.
  const doorOperators = new DoorOperators(saved?.doorOperators);
  if (entered) doorOperators.contactedAt(entered.origin);
  // A restored identity and room chain have been verified locally. Confirm
  // the named lookup origin before any edge or recovery listener can start.
  const lookupUrls = (await options.confirmLookup?.()) ?? [];
  const storage = await options.storage?.(identity, certificate);
  let sponsor: Sponsor | undefined,
    guestInvite: DynamicGroupInvite | undefined,
    admittedInviteId: string | undefined,
    guestTicket: { ticket: string; parent: string } | undefined,
    poll: Poll | undefined;
  let admissionTimer: ReturnType<typeof setTimeout> | undefined,
    electionTimer: ReturnType<typeof setTimeout> | undefined;
  const verifiedLinks = new WeakSet<DynamicGroupLink>(),
    lost = new Map<string, number>();
  const removalGrace = ROLLING_PROBE_GRACE_MS;
  let removalTimer: ReturnType<typeof setTimeout> | undefined,
    removalTries = 0;
  const signedLeaves = new Map<string, RollingLeave>();
  const redundant = new WeakSet<DynamicGroupLink>();
  let trimTimer: ReturnType<typeof setTimeout> | undefined;
  let leaving: Promise<void> | undefined,
    leaveToken = "";
  let closed = false,
    joinFailed = false,
    firstChat = saved?.firstChatPending ?? (!saved || saved.sequence === "0"),
    sendingFile = false,
    fileWaiting: string[] = [],
    sequence = BigInt(saved?.sequence ?? "0"),
    electionTries = 0,
    unavailableElection = false;
  const edges = new Map<string, DynamicGroupLink>(),
    attempts = new Map<string, Attempt>(),
    retryCounts = new Map<string, number>();
  const retryTimers = new Map<string, ReturnType<typeof setTimeout>>();
  const received = new Map<string, RollingTextWindow>(
      saved?.received.map(([id, n]) => [id, new RollingTextWindow(BigInt(n))]),
    ),
    consents = new Map<string, DirectConsent>();
  const viaCoordinator = new Set<string>();
  const recoveryLinks = new Map<string, GroupEntry>(saved?.recoveryLinks);
  let recoveryContact = view
    ? readRecoveryContact(saved?.roomRecovery, view.host, view.anchor)
    : undefined;
  let returningFromCheckpoint = !!saved;
  let checkingReturnHead =
    !!saved && !!view && view.members.length + (view.paused?.length ?? 0) > 1;
  let recoveryListener:
    { key: string; controller: AbortController } | undefined;
  const sentRecoveryContact = new WeakMap<DynamicGroupLink, RecoveryContact>();
  const requestedRecoveryContact = new WeakMap<DynamicGroupLink, string>();
  const contacts = new Map<
    string,
    { contact: GroupIntroductionContact; entry: GroupEntry }
  >();
  async function rememberIntroduction(
    raw: unknown,
    ticket: string,
    v: RollingView,
    issuing = false,
  ) {
    const { readIntroductionContact } = await import("./groupIntroduction");
    const parent = issuing ? v.head : v.invitationParent;
    if (!parent) return false;
    const backup = await readIntroductionContact(
      raw,
      groupId,
      v.anchor,
      ticket,
      parent,
    );
    if (issuing && backup.entry.coordinator !== v.host) return false;
    if (!issuing && (backup.entry.expires === 0) !== !!v.reusableInvitation)
      return false;
    if (view !== v) return false;
    if (
      issuing &&
      [...contacts.keys()].some((key) => key !== v.invitation && key !== ticket)
    )
      return false;
    contacts.set(ticket, backup);
    return true;
  }
  if (view?.invitation && saved?.introduction) {
    try {
      await rememberIntroduction(saved.introduction, view.invitation, view);
    } catch {
      /* Expired offers stay unusable. */
    }
  }
  // These are members selected by the original certified roster. An offline
  // recipient keeps the same signed text, regardless of later admissions.
  type QueuedText = {
    signed: RollingText;
    waiting: Set<string>;
    audience: Set<string>;
    confirmations?: Map<string, ReturnType<typeof deferred<boolean>>>;
    // Envelopes already sealed for some recipients. A retry resends the same
    // envelope; a re-seal request or a recipient reload drops its entry.
    sealed?: Map<string, SealedText>;
    // When this text last left for each recipient; a resend waits this long.
    sentAt?: Map<string, number>;
  };
  type SealedText = SealedEnvelope;
  async function reserveSequence() {
    const n = String(++sequence);
    // Persist the reservation before a signed text or file write can leave this
    // tab. File and chat callers start their IndexedDB transactions in order.
    await storage?.put(["sender-sequence"], n);
    return n;
  }
  const outbox = new Map<string, QueuedText>();
  const senderQueue = new GroupTextQueue();
  const sendingTexts = new Set<string>();
  // A flush skipped a text that was still being sent.
  let flushAgain = false;
  const receivingTexts = new Map<string, Promise<string>>();
  const textOrder = new TextOrder();
  // This tab's latest queued text, which its next one may follow.
  let lastQueued: string | undefined;
  const volatileTexts = new Map<string, string>();
  let outboxTimer: ReturnType<typeof setTimeout> | undefined;
  const oldViews = new Map<string, Promise<RollingView>>();
  function messageView(
    n: unknown,
    head: unknown,
  ): RollingView | Promise<RollingView> | undefined {
    if (
      !chain ||
      !view ||
      typeof n !== "number" ||
      !Number.isSafeInteger(n) ||
      !isRollingDigest(head)
    )
      return;
    if (view.head === head && view.epoch === n) return view;
    const link = rollingAncestor(view, n, head);
    if (!link) return;
    const known = link.view.deref() ?? oldViews.get(head);
    if (known) return known;
    if (oldViews.size >= 2) return;
    const copy = verifyRollingChain(
      { genesis: chain.genesis, certificates: chain.certificates.slice(0, n) },
      view.anchor,
      head,
      lifetime.signal,
    ).finally(() => oldViews.delete(head));
    oldViews.set(head, copy);
    return copy;
  }
  const preparedRecovery = new WeakMap<DynamicGroupLink, GroupEntry | true>();
  let roomRecovery: AbortController | undefined;
  const recoveryEdges = new WeakSet<DynamicGroupLink>();
  const returnOffers = new WeakMap<DynamicGroupLink, DynamicGroupInvite>();
  const waitUntil = new Map<string, number>();
  const recoveryGrace = 75_000;
  const hostRecoveryGrace = 4000;
  const filePeers = new Set<string>();
  const cancelledFiles = new Map<string, string>();
  const signingReceipts = new Map<string, Set<string>>();
  const sentReceipts = new Map<string, RollingReceipt>();
  let directoryTimer: ReturnType<typeof setTimeout> | undefined;
  let tipTimer: ReturnType<typeof setTimeout> | undefined;
  type ReceiptWait = ReturnType<typeof deferred<boolean>>;
  const pending = new Map<
    string,
    {
      text: RollingText;
      members: Map<string, ReceiptWait>;
      confirmed?: (id: string) => void;
    }
  >();
  type Codec = Awaited<ReturnType<typeof sdk.createRoomFileCodec>>;
  let codec: Promise<Codec> | undefined;
  const files = () =>
    (codec ??= sdk.createRoomFileCodec({ wasmBinary }).catch((cause) => {
      codec = undefined;
      throw cause;
    }));
  let epoch = new AbortController();
  const lifetime = new AbortController();
  let connectivity = deferred<void>();
  // Resolved whenever another member's prekeys arrive.
  let stock = deferred<void>();
  let envelopeSession: Promise<GroupEnvelopeSession> | undefined;
  let advertTimer: ReturnType<typeof setTimeout> | undefined;
  let fileKeys: Map<string, EnvelopeKey> | undefined;
  let rotateTimer: ReturnType<typeof setTimeout> | undefined;
  // Control records from a peer whose admission this tab is certifying,
  // held per peer until the roster names it.
  const earlyRecords = new EarlyRecords<
    string,
    { edge: DynamicGroupLink; frame: DynamicFrame }
  >();
  // Candidates of add proposals this tab verified, with the head they extend.
  const pendingAdds = new Map<string, string>();
  function admissionPending(id: string) {
    return (
      sponsor?.edge.peer?.identity === id ||
      (poll?.proposal.type === "add" &&
        poll.proposal.grant.member.identity === id) ||
      (!!view && pendingAdds.get(id) === view.head)
    );
  }
  /** The member's envelope pools, created once this tab holds the anchor. */
  function envelopes(): Promise<GroupEnvelopeSession> | undefined {
    if (closed || !view) return;
    if (envelopeSession) return envelopeSession;
    const created: Promise<GroupEnvelopeSession> = GroupEnvelopeSession.create(
      envelopeModule,
      {
        self,
        anchor: view.anchor,
        signer,
        send: (to, frame) => {
          const path = sendPath(to);
          if (!path) return Promise.reject(Error("The member is unreachable."));
          return route(path, frame);
        },
        // Group links carry no TURN credentials, so a live edge is direct.
        target: (peer) => (online(peer) ? 7 : pathTo(peer) ? 2 : undefined),
        member: retainsSeat,
        forget: forgetSealed,
        stocked: () => {
          stock.resolve();
          stock = deferred<void>();
          if (outbox.size) scheduleTexts();
        },
        reseal,
      },
      wasmBinary,
    )
      .then((session) => {
        // An instance and its delegated key expire. Start a new instance
        // before then, as a reload would: the others reset their pools.
        clearTimeout(rotateTimer);
        rotateTimer = setTimeout(
          () => {
            if (closed || envelopeSession !== created) return;
            envelopeSession = undefined;
            void session.destroy();
            for (const job of outbox.values()) {
              job.sealed?.clear();
              job.sentAt?.clear();
            }
            fileKeys?.clear();
            scheduleAdverts();
            if (outbox.size) scheduleTexts();
          },
          Math.max(0, session.expires - Date.now() - 10 * 60_000),
        );
        return session;
      })
      .catch((cause) => {
        if (envelopeSession === created) envelopeSession = undefined;
        throw cause;
      });
    envelopeSession = created;
    return created;
  }
  /** Keep every reachable member stocked with this tab's prekeys. */
  function scheduleAdverts() {
    if (closed || advertTimer !== undefined || !view || !localMember()) return;
    advertTimer = setTimeout(() => {
      advertTimer = undefined;
      const current = view;
      if (closed || !current || !localMember()) return;
      void envelopes()
        ?.then((session) => {
          for (const m of current.members)
            if (m.identity !== self && pathTo(m.identity))
              void session.refresh(m.identity);
        })
        .catch(() => {});
    }, 30);
  }
  function forgetSealed(peer: string) {
    for (const job of outbox.values()) {
      job.sealed?.delete(peer);
      job.sentAt?.delete(peer);
    }
    fileKeys?.delete(peer);
  }
  /** A recipient lost the prekey behind this envelope: seal again for it. */
  function reseal(from: string, envelope: string) {
    for (const job of outbox.values())
      if (job.sealed?.get(from)?.envelope === envelope) {
        job.sealed.delete(from);
        job.sentAt?.delete(from);
        scheduleTexts();
        return;
      }
    if (fileKeys?.get(from)?.envelope === envelope) {
      fileKeys.delete(from);
      for (const record of pending.values())
        record.members.get(from)?.resolve(false);
    }
  }
  type Incoming = {
    id: string;
    count: number;
    digest: string;
    complete: boolean;
  };
  type Reader = Incoming & {
    write: ReturnType<Codec["receiver"]>;
    digests: Set<string>;
  };
  const readers = new Map<string, Reader>();
  const fileWrites = new Map<string, Promise<void>>();
  function forgetFile(from: string) {
    if (readers.delete(from)) options.onFile?.(from, null);
  }
  function stopDeliveries() {
    epoch.abort(
      new Error(
        "Group membership changed or the group closed. Send again to the current members.",
      ),
    );
    epoch = new AbortController();
    for (const from of readers.keys())
      if (closed || !retainsSeat(self) || !retainsSeat(from)) forgetFile(from);
    for (const from of cancelledFiles.keys())
      if (closed || !retainsSeat(self) || !retainsSeat(from))
        cancelledFiles.delete(from);
    for (const { members } of pending.values())
      for (const wait of members.values()) wait.resolve(false);
  }
  let serialized: Promise<void> = Promise.resolve(),
    previousStatus = "";
  const error = (message: string) => options.onError?.(message);
  function live() {
    if (closed) throw new Error("The group is closed.");
  }
  let indexView: RollingView | undefined;
  let memberIndex = new Map<string, RollingMember>();
  function member(id: string) {
    if (indexView !== view) {
      memberIndex = new Map(view?.members.map((m) => [m.identity, m]));
      indexView = view;
    }
    return memberIndex.get(id);
  }
  function retainsSeat(id: string) {
    return !!member(id) || !!view?.paused?.some((m) => m.identity === id);
  }
  function localMember() {
    return !!member(self);
  }
  function online(id: string) {
    return id === self || edges.get(id)?.ready === true;
  }
  let backups: string[] = [];
  const protectedBackups = new Set<string>();
  let lastBackupReport = "";
  const roomQuorumReady = () =>
    !!view &&
    view.members.filter((m) => m.identity !== view!.host && online(m.identity))
      .length >= rollingMajority(view.members.length);
  let delegation: RollingDelegation | undefined,
    standbyAcknowledged = false,
    issuingDelegation = "";
  const outgoingRetirement = new Set<string>();
  const leaveConfirmed = deferred<void>();
  function backupOrder() {
    return (
      view?.members
        .filter((m) => m.identity !== view!.host && consents.has(m.identity))
        .map((m) => m.identity)
        .slice(0, 2) ?? []
    );
  }
  function preparedBackup() {
    return backups.find(
      (id) =>
        online(id) &&
        (id === self ? roomQuorumReady() : protectedBackups.has(id)),
    );
  }
  const lossChecks = new GroupLossChecks({
    signer,
    current: () => view,
    online,
    observedLoss,
    lossTime: (id) => lost.get(id),
    // On a partial mesh the actual bridge can be an ordinary member. Ask
    // the already authenticated neighbors as well as the preferred hubs.
    witnesses: () =>
      [...(view ? [view.host] : []), ...backups, ...edges.keys()].filter(
        (id) => !!member(id) && online(id),
      ),
    send: route,
  });
  // Pause votes in progress or cast at the current head.
  const pausing = new Set<string>(),
    pauseVotes = new Map<string, RollingVote>(),
    pauseLimiter = new PauseLimiter();
  const election = new GroupElection({
    signer,
    current: () => view,
    online,
    neighbors: () =>
      [...edges].filter(([id, e]) => e.ready && !!member(id)).map(([id]) => id),
    send: route,
    changed: () => scheduleElection(40),
  });
  function availableSuccessor() {
    return [
      ...new Set([
        ...(preparedBackup() ? [preparedBackup()!] : []),
        ...backups,
        ...(view?.members.map((m) => m.identity) ?? []),
      ]),
    ].find((id) => id !== view?.host && online(id));
  }
  // ------------------------------------------------ the words-and-PIN door
  const utf8 = new TextEncoder();
  /** A door change this browser proposed, kept until it is certified. */
  let pendingDoor:
    | {
        words: NonNullable<typeof doorWords>;
        key: NonNullable<typeof doorKey>;
      }
    | undefined;
  let doorChanging = false;
  /** What this member knows of the current door, if it is on. */
  function doorSecrets(): DoorSecrets | undefined {
    const door = view?.door;
    if (
      door?.state !== "on" ||
      !doorWords ||
      doorWords.keys.locatorCommitment !== door.locatorCommitment
    )
      return;
    const key =
      doorKey?.epoch === door.epoch &&
      toBase64Url(doorKey.key.publicKey) === door.doorKey
        ? doorKey
        : undefined;
    return {
      epoch: door.epoch,
      name: doorWords.name,
      words: doorWords.words,
      keys: doorWords.keys,
      ...(key && { doorKey: key.key, seed: key.seed }),
    };
  }
  /** Only one admission runs at a time: the room has one sponsor. */
  let admissions: Promise<unknown> = Promise.resolve();
  function queueAdmission(task: () => Promise<void>) {
    const run = admissions.then(task, task);
    admissions = run.catch(() => {});
    return run;
  }
  // Door sessions this browser forwards (holder) or answers (coordinator).
  const doorLinks = new Map<string, LinkCarrier>();
  /** Run a door arrival's exchange: here when this browser coordinates,
   * otherwise in-band through its link to the coordinator, unread. */
  async function doorAdmit(
    request: DoorRequest,
    carrier: IntroductionCarrier,
    knockId: string,
    signal: AbortSignal,
  ) {
    const v = view;
    if (!v || v.door?.state !== "on" || !localMember())
      throw Error("The door is closed.");
    if (v.host === self) {
      const door = v.door.epoch;
      await queueAdmission(() =>
        admitThroughCarrier(carrier, request, {
          group: api,
          module: envelopeModule,
          anchor: v.anchor,
          coordinator: self,
          signer,
          knockId,
          door,
          wasmBinary,
          signal,
        }),
      );
      return;
    }
    const host = v.host;
    const link = new LinkCarrier(knockId, "door-admit", (frame) =>
      route(host, frame as DynamicFrame),
    );
    doorLinks.set(knockId, link);
    try {
      await forwardAdmission(carrier, link, request, signal);
    } finally {
      doorLinks.delete(knockId);
      link.close();
    }
  }
  /** door-admit, door-reply and door-cancel records on a member link. */
  async function onDoorRecord(from: string, f: DynamicFrame) {
    const knock = f.knock;
    if (typeof knock !== "string" || !/^[A-Za-z0-9_-]{22}$/u.test(knock))
      return;
    if (f.kind === "door-cancel") {
      doorLinks.get(knock)?.cancel();
      return;
    }
    if (
      typeof f.seq !== "number" ||
      !Number.isSafeInteger(f.seq) ||
      !(f.bytes instanceof Uint8Array)
    )
      return;
    if (f.kind === "door-reply") {
      if (from === view?.host) doorLinks.get(knock)?.push(f.seq, f.bytes);
      return;
    }
    const v = view;
    // Only an eligible holder forwards arrivals, and only to the coordinator.
    if (
      !v ||
      v.host !== self ||
      v.door?.state !== "on" ||
      !doorHolders(v).includes(from)
    )
      return;
    const known = doorLinks.get(knock);
    if (known) {
      known.push(f.seq, f.bytes);
      return;
    }
    if (f.seq !== 0 || doorLinks.size >= 4) return;
    let request: DoorRequest;
    try {
      const raw = JSON.parse(new TextDecoder().decode(f.bytes)) as DoorRequest;
      if (
        raw?.t !== "request" ||
        (raw.kind !== "join" &&
          (raw.kind !== "return" || !isGroupIdentity(raw.seat)))
      )
        return;
      request = raw;
    } catch {
      return;
    }
    const link = new LinkCarrier(
      knock,
      "door-reply",
      (frame) => route(from, frame as DynamicFrame),
      0,
      1,
    );
    doorLinks.set(knock, link);
    const door = v.door.epoch;
    const signal = AbortSignal.any([
      lifetime.signal,
      AbortSignal.timeout(58_000),
    ]);
    void queueAdmission(() =>
      admitThroughCarrier(link, request, {
        group: api,
        module: envelopeModule,
        anchor: v.anchor,
        coordinator: self,
        signer,
        knockId: knock,
        door,
        wasmBinary,
        signal,
      }),
    )
      .catch(() => {})
      .finally(() => {
        if (doorLinks.get(knock) === link) doorLinks.delete(knock);
      });
  }
  let lastHeld: DynamicFrame | undefined;
  /** Tell the room this browser holds the door, or stopped holding it. */
  function announceDoor(held: { epoch: number; origin: string } | null) {
    const v = view;
    if (!v || !localMember()) return;
    void signDoorHeld(v, signer, held?.origin ?? "")
      .then((frame) => {
        if (view !== v || closed) return;
        lastHeld = frame;
        for (const [id, edge] of edges)
          if (edge.ready && member(id)) void edge.send(frame).catch(() => {});
        void shareDoorSecrets();
      })
      .catch(() => {});
  }
  // The signed directory's entries, loaded as soon as the door is on: the
  // hosts kept out of ICE come from them, never from members (R1).
  const doorDirectory = options.door
    ? new DoorDirectory(
        () => options.door!.instances(),
        () => changed(),
      )
    : undefined;
  async function onDoorHeld(
    edge: DynamicGroupLink,
    from: string,
    f: DynamicFrame,
  ) {
    const v = view;
    if (!v || (from !== f.holder && from !== v.host)) return;
    const held = await readDoorHeld(v, f);
    if (!held || view !== v) return;
    keeper?.heardHolder(held as DoorHeld);
    if (doorOperators.servedAt(held.origin)) doorDirectory?.ensure();
    // The coordinator passes a holder's announcement on to the others.
    if (self === v.host && from === held.holder)
      for (const [id, other] of edges)
        if (other !== edge && other.ready && member(id))
          void other.send(f).catch(() => {});
    changed();
  }
  /** door-pass: the holder asks the first-ranked member to take over. */
  function passDoor(to: string) {
    const v = view;
    const path = sendPath(to);
    if (!v || !path) return;
    void signDoorPass(v, signer, to)
      .then((frame) => route(path, frame))
      .catch(() => {});
  }
  const seenPasses = new Set<string>();
  async function onDoorPass(from: string, f: DynamicFrame) {
    const v = view;
    if (!v) return;
    if (f.to === self) {
      const pass = await readDoorPass(v, f, seenPasses);
      if (pass) keeper?.takeOver(pass.epoch);
      return;
    }
    // Relayed only for an eligible holder, checked like the recipient does.
    if (
      self === v.host &&
      from === f.holder &&
      typeof f.to === "string" &&
      member(f.to) &&
      online(f.to) &&
      (await readDoorPass(v, f, new Set()))
    )
      await route(f.to, f).catch(() => {});
  }
  // Members this browser gave the door's words ("w") or key ("k") to.
  const doorShared = new Map<string, string>();
  /** The opener, or whoever holds the door, gives every member the words
   * and every eligible holder the door key, sealed to each alone. */
  async function shareDoorSecrets() {
    const secrets = doorSecrets(),
      v = view;
    if (!secrets?.doorKey || !v || closed || !localMember()) return;
    if (!keeper?.held && v.door?.by !== self) return;
    const eligible = new Set(doorHolders(v));
    for (const m of v.members) {
      const id = m.identity;
      if (id === self || !pathTo(id)) continue;
      const level = `${String(secrets.epoch)}:${eligible.has(id) ? "k" : "w"}`;
      if (doorShared.get(id) === level) continue;
      doorShared.set(id, level);
      void sendDoorSecret(id, secrets, eligible.has(id)).catch(() => {
        if (doorShared.get(id) === level) doorShared.delete(id);
      });
    }
  }
  async function sendDoorSecret(
    to: string,
    secrets: DoorSecrets,
    withKey: boolean,
  ) {
    const session = await envelopes();
    const v = view;
    if (!session || !v) throw Error("The room is not ready.");
    const seed = withKey ? (secrets.seed ?? "") : "";
    const signature = await signer.sign(
      rollingBytes("door-secret", [
        v.anchor,
        self,
        to,
        secrets.epoch,
        secrets.name,
        secrets.words,
        seed,
      ]),
    );
    const { key } = await session.seal([to], lifetime.signal);
    if (!key) throw Error("No prekey of this member yet.");
    let body: Uint8Array<ArrayBuffer>;
    try {
      body = (await key.key.seal(
        0,
        utf8.encode(
          JSON.stringify({
            epoch: secrets.epoch,
            name: secrets.name,
            words: secrets.words,
            seed,
            signature,
          }),
        ),
      )) as Uint8Array<ArrayBuffer>;
    } finally {
      key.key.wipe();
    }
    const digest = (await session.digest(to)).hex;
    const capsule = key.capsules.get(digest);
    const path = sendPath(to);
    if (!capsule || !path || view !== v) throw Error("The member moved.");
    await route(
      path,
      packSealed(
        {
          kind: "group-door",
          head: v.head,
          epoch: v.epoch,
          author: self,
          envelope: key.envelope,
          index: 0,
          ...(path !== to && { targets: [to] }),
        },
        body,
        [[digest, capsule]],
      ),
    );
  }
  async function onDoorSecret(source: string, f: DynamicFrame) {
    const current = view;
    if (!current || !localMember()) return;
    const author = f.author;
    if (
      typeof author !== "string" ||
      author === self ||
      !member(author) ||
      (source !== author && source !== current.host) ||
      !isRollingDigest(f.envelope) ||
      f.index !== 0
    )
      return;
    const session = await envelopes();
    if (!session || view !== current) return;
    const parts = readSealed(f, 1);
    if (
      self === current.host &&
      source === author &&
      Array.isArray(f.targets) &&
      f.targets.length === 1
    ) {
      const to = f.targets[0];
      if (typeof to === "string" && to !== self && member(to) && online(to)) {
        const frame = forwardedFrame(f, parts, (await session.digest(to)).hex);
        if (frame) await route(to, frame).catch(() => {});
      }
      return;
    }
    const capsule = parts.capsules.get(session.self.hex);
    if (!capsule) return;
    const plain = await session
      .open(author, f.envelope, capsule, 0, parts.body)
      .catch(() => "unknown" as const);
    if (plain === "unknown" || view !== current) return;
    const secret = JSON.parse(new TextDecoder().decode(plain)) as Record<
      string,
      unknown
    >;
    const door = current.door;
    if (
      door?.state !== "on" ||
      secret.epoch !== door.epoch ||
      typeof secret.name !== "string" ||
      typeof secret.words !== "string" ||
      typeof secret.seed !== "string" ||
      typeof secret.signature !== "string"
    )
      return;
    await verifyRollingSignature(
      author,
      rollingBytes("door-secret", [
        current.anchor,
        author,
        self,
        secret.epoch,
        secret.name,
        secret.words,
        secret.seed,
      ]),
      secret.signature,
    );
    const keys = await sdk.deriveOneRoomDoor(secret.name, secret.words);
    if (keys.locatorCommitment !== door.locatorCommitment || view !== current)
      return;
    doorWords = { name: keys.name, words: secret.words, keys };
    if (secret.seed && doorHolders(current).includes(self)) {
      const key = await importDoorKey(door.doorKey!, secret.seed);
      const probe = utf8.encode("p2party/door-key-check/v1");
      if (await verifyDoor(door.doorKey!, probe, await signDoor(key, probe)))
        doorKey = { epoch: door.epoch, key, seed: secret.seed };
    }
    changed();
  }
  function doorNotice(notice: DoorNotice) {
    options.door?.onNotice?.(notice);
    // A door held under another key belongs to someone outside the room:
    // turn it on again with new words (owner decision, 5 December).
    if (notice === "squatted" && !doorChanging)
      void api
        .setDoor(true)
        .then(() => options.door?.onNotice?.("rotated"))
        .catch(() => {});
  }
  /** Ask for a door change and wait until the room certifies it. */
  async function proposeDoor(
    v: RollingView,
    fields: Parameters<typeof rollingDoor>[1],
    consent?: string,
  ) {
    const target = (v.door?.epoch ?? 0) + 1;
    if (v.host === self) {
      const task = serialized.then(async () => {
        if (view === v) await begin(await rollingDoor(v, fields, consent));
      });
      serialized = task.catch(() => {});
      await task;
    } else
      await route(v.host, {
        kind: "door-request",
        head: v.head,
        door: fields,
        ...(consent && { consent }),
      });
    const waiting = AbortSignal.any([
      lifetime.signal,
      AbortSignal.timeout(45_000),
    ]);
    while (!closed && (view?.door?.epoch ?? 0) < target)
      await until(connectivity.promise, waiting);
    if (view?.door?.epoch !== target || view.door.state !== fields.state)
      throw Error("The room did not confirm the door change.");
  }
  async function onDoorRequest(from: string, f: DynamicFrame) {
    const v = view;
    if (!v || v.host !== self || f.head !== v.head) return;
    const fields = f.door as Parameters<typeof rollingDoor>[1];
    if (!fields || typeof fields !== "object") return;
    // Anyone may close the door; an open door names its own requester.
    if (fields.state === "on" && fields.by !== from) return;
    await begin(
      await rollingDoor(
        v,
        fields,
        typeof f.consent === "string" ? f.consent : undefined,
      ),
    );
  }
  /** R1: ICE servers without the door operator's hosts unless this browser
   * contacted that operator for this room. */
  function iceUrls() {
    return doorOperators.lookup(lookupUrls, doorDirectory?.value);
  }
  const keeper = options.door
    ? new DoorKeeper({
        self,
        sdk,
        module: envelopeModule,
        wasmBinary,
        view: () => view,
        reachable: (id) =>
          online(id) || (!!view && online(view.host) && viaCoordinator.has(id)),
        secrets: doorSecrets,
        instances: () => options.door!.instances(),
        connect: options.door.connect,
        admit: doorAdmit,
        announce: announceDoor,
        pass: (to) => passDoor(to),
        contacted: (origin) => {
          doorOperators.contactedAt(origin);
          doorOperators.servedAt(origin);
        },
        notice: doorNotice,
        changed: () => changed(),
      })
    : undefined;
  function snapshot(): DynamicGroupState {
    const voters = view?.members ?? [];
    const members = [...voters, ...(view?.paused ?? [])],
      connected = voters
        .map((m) => m.identity)
        .filter((id) => id !== self && online(id));
    const hubReady = !!view && view.host !== self && online(view.host);
    const reachable = voters
      .map((m) => m.identity)
      .filter(
        (id) =>
          id !== self && (online(id) || (hubReady && viaCoordinator.has(id))),
      );
    const relayed = reachable.filter((id) => !online(id));
    const admissionQuorum =
      !!view &&
      !checkingReturnHead &&
      localMember() &&
      connected.length + 1 >= rollingMajority(voters.length);
    let phase: DynamicGroupState["phase"];
    if (closed) phase = "closed";
    else if (!localMember())
      phase = joinFailed ? "unavailable" : guestInvite ? "joining" : "waiting";
    else if (view && !online(view.host))
      phase =
        unavailableElection || !admissionQuorum ? "unavailable" : "electing";
    else
      phase = reachable.length || voters.length === 1 ? "ready" : "unavailable";
    return {
      phase,
      ...(admissionQuorum && { admissionQuorum: true as const }),
      ...(checkingReturnHead && { checkingReturnHead: true as const }),
      members,
      connected,
      reachable,
      relayed,
      canSend:
        !checkingReturnHead &&
        !closed &&
        !leaveToken &&
        localMember() &&
        reachable.length > 0,
      fileWaiting,
      pendingTexts: [...outbox.values()].map(({ signed, waiting }) => ({
        id: signed.id,
        waiting: [...waiting],
      })),
      coordinator: view?.host ?? null,
      ...(view?.invitation && {
        invitation: view.invitation,
        ...(view.reusableInvitation && { reusableInvitation: true as const }),
        invitationReady: contacts.has(view.invitation),
      }),
      standby:
        voters.length === 2
          ? (voters.find((m) => m.identity !== view?.host)?.identity ?? null)
          : (preparedBackup() ?? backups[0] ?? null),
      standbyReady:
        !!view &&
        !closed &&
        (voters.length === 2
          ? self === view.host
            ? standbyAcknowledged && connected.length === 1
            : !!delegation
          : !!preparedBackup()),
      epoch: view?.epoch ?? 0,
      ...(view?.door && {
        door: {
          state: view.door.state,
          epoch: view.door.epoch,
          ...(doorSecrets() && {
            name: doorSecrets()!.name,
            words: doorSecrets()!.words,
          }),
          holding: !!keeper?.held,
          ...(keeper?.holder()?.origin && {
            holder: keeper.holder()!.holder,
          }),
          ...((pendingDoor || doorChanging) && { pending: true as const }),
        },
      }),
      canInvite:
        !leaveToken &&
        !closed &&
        admissionQuorum &&
        view?.host === self &&
        !sponsor &&
        !poll,
    };
  }
  function changed() {
    const state = snapshot(),
      encoded = JSON.stringify(state);
    if (encoded !== previousStatus) {
      previousStatus = encoded;
      connectivity.resolve();
      connectivity = deferred<void>();
      options.onState?.(state);
      if (outbox.size) scheduleTexts();
      scheduleAdverts();
      keeper?.schedule();
      if (view?.door?.state === "on" || doorOperators.excluded().size)
        doorDirectory?.ensure();
    }
  }
  function clearAttempt(id: string) {
    const a = attempts.get(id);
    if (a) clearTimeout(a.timer);
    attempts.delete(id);
  }
  function finishInvite(ok: boolean) {
    if (!sponsor) return;
    const candidate = sponsor.edge.peer?.identity;
    if (!ok && candidate && !member(candidate)) earlyRecords.drop(candidate);
    clearTimeout(admissionTimer);
    sponsor.done.resolve(ok);
    sponsor = undefined;
    changed();
  }
  function prune(edge: DynamicGroupLink, why: string) {
    const id =
      edge.peer?.identity ??
      [...edges].find(([, existing]) => existing === edge)?.[0];
    if (id && edges.get(id) === edge) {
      if (
        !closed &&
        !leaveToken &&
        !redundant.has(edge) &&
        verifiedLinks.has(edge) &&
        (recoveryLinks.has(id) || options.recovery) &&
        member(id) &&
        !signedLeaves.has(id)
      ) {
        // Preserve the certified election and removal grace. A surviving edge
        // handles repair in-band; only an isolated non-coordinator can book.
        waitUntil.set(
          id,
          id === view?.host
            ? (edge.link.disconnectedSince ?? Date.now()) + hostRecoveryGrace
            : Date.now() + recoveryGrace,
        );
        queueMicrotask(() => api.reconnect());
      }
      if (
        verifiedLinks.has(edge) &&
        !redundant.has(edge) &&
        member(id) &&
        id !== view?.host &&
        !lost.has(id)
      )
        lost.set(id, Date.now());
      edges.delete(id);
      clearAttempt(id);
      clearSync(edge);
      if (!view || view.host === self || id === view.host || !online(view.host))
        for (const record of pending.values())
          record.members.get(id)?.resolve(false);
    }
    if (sponsor?.edge === edge && !sponsor.voted) finishInvite(false);
    if (closed) return;
    if (
      guestInvite &&
      id === guestInvite.coordinator.identity &&
      !localMember()
    ) {
      joinFailed = true;
      clearTimeout(admissionTimer);
      error(why);
    }
    changed();
    void announceOptions();
    scheduleDirectory();
    scheduleElection();
    scheduleRemoval();
    if (
      id &&
      view &&
      member(id) &&
      id !== view.host &&
      localMember() &&
      !redundant.has(edge)
    )
      scheduleRepair(id);
  }
  function make(
    offerer: boolean,
    anchor: string,
    ice: boolean | "auto" = options.useStun ?? false,
  ) {
    return new DynamicGroupLink(
      {
        sdk,
        identity,
        own: contact,
        wasmBinary,
        certificate,
        groupId,
        anchor,
        useStun: ice,
        lookupUrls: iceUrls(),
      },
      offerer,
      {
        rosterSize: () =>
          (view?.members.length ?? 1) + (view?.paused?.length ?? 0),
        disconnectGraceMs: (edge) =>
          edge.peer?.identity && edge.peer.identity === view?.host
            ? ROLLING_PROBE_GRACE_MS
            : undefined,
        capabilities: (edge) => {
          void prepareRecovery(edge);
        },
        ready: async (edge) => {
          const remote = edge.peer!;
          verifiedLinks.add(edge);
          if (
            roomRecovery &&
            member(remote.identity) &&
            !recoveryEdges.has(edge)
          ) {
            roomRecovery.abort();
          }
          electionTries = 0;
          removalTries = 0;
          unavailableElection = false;
          lost.delete(remote.identity);
          waitUntil.delete(remote.identity);
          clearAttempt(remote.identity);
          retryCounts.delete(remote.identity);
          if (
            sponsor?.edge === edge &&
            sponsor.target === remote.identity &&
            member(remote.identity)
          )
            finishInvite(true);
          if (sponsor?.edge === edge && !sponsor.target && view && chain) {
            const grant = await authorizeRollingJoin(
              view,
              remote,
              signer,
              sponsor.door,
            );
            await edge.send({
              kind: "welcome",
              genesis: chain.genesis,
              epoch: view.epoch,
              head: view.head,
              grant,
            });
          } else if (view && localMember() && member(remote.identity)) {
            await edge.send({
              kind: "tip",
              epoch: view.epoch,
              head: view.head,
            });
          }
          // A member that joins learns who holds the door.
          if (lastHeld && keeper?.held && member(remote.identity))
            void edge.send(lastHeld).catch(() => {});
          if (view && localMember()) {
            void announceOptions();
            if (
              view.invitation &&
              member(remote.identity) &&
              !contacts.has(view.invitation)
            )
              void edge
                .send({ kind: "invitation-request", ticket: view.invitation })
                .catch(() => {});
          }
          void prepareRecovery(edge);
          void prepareStandby();
          changed();
          scheduleDirectory();
          scheduleElection();
          scheduleRemoval();
        },
        frame: (edge, data) => {
          // Independent links may gather candidates concurrently. Membership
          // changes remain serialized and signal() rechecks the certified head.
          if (data.kind === "signal") {
            void receive(edge, data).catch(() =>
              edge.close("Invalid certified introduction."),
            );
            return Promise.resolve();
          }
          if (
            data.kind === "election-report" ||
            data.kind === "election-prepare"
          ) {
            if (
              edge.peer &&
              edges.get(edge.peer.identity) === edge &&
              member(edge.peer.identity) &&
              localMember() &&
              !closed
            )
              return election.receive(edge.peer.identity, data).catch(() => {});
            return Promise.resolve();
          }
          if (data.kind.startsWith("probe-")) {
            if (
              edge.peer &&
              member(edge.peer.identity) &&
              localMember() &&
              !closed
            )
              return lossChecks
                .receive(edge.peer.identity, data)
                .catch(() => {});
            return Promise.resolve();
          }
          if (ENVELOPE_CONTROL_KINDS.has(data.kind)) {
            // Reading a record can send one back. Keep the link's read loop,
            // and so its flow-control credits, free of those sends: two
            // members answering each other would otherwise wait on each other.
            // The queue is bounded; a full one holds this reader instead.
            if (data.bytes && data.bytes.length > MAX_CONTROL_BODY) {
              edge.close("An oversized group record was refused.");
              return Promise.resolve();
            }
            return queueControl(edge, data);
          }
          if (
            data.kind === "group-text" ||
            data.kind === "group-file" ||
            data.kind === "group-receipt" ||
            data.kind === "group-door" ||
            data.kind === "door-admit" ||
            data.kind === "door-reply" ||
            data.kind === "door-cancel" ||
            data.kind === "door-held" ||
            data.kind === "door-pass"
          )
            return receive(edge, data);
          const task = serialized.then(() => receive(edge, data));
          serialized = task.catch(() => {});
          return task;
        },
        down: prune,
      },
    );
  }
  // Control records from one link are read in arrival order.
  const controlQueue = new ControlQueue<DynamicGroupLink>();
  async function queueControl(edge: DynamicGroupLink, frame: DynamicFrame) {
    if (!(await controlQueue.push(edge, () => receive(edge, frame))))
      edge.close("The member sent more group records than it waited for.");
  }
  async function route(id: string, frame: DynamicFrame) {
    const edge = edges.get(id);
    if (!edge?.ready) throw new Error("The requested member is offline.");
    return edge.send(frame);
  }
  async function prepareRecovery(edge: DynamicGroupLink, requested = false) {
    if (checkingReturnHead) return;
    const id = edge.peer?.identity;
    if (
      options.recovery &&
      view &&
      localMember() &&
      id &&
      member(id) &&
      edge.ready &&
      edge.supportsRoomReturn
    ) {
      if (view.host === self) {
        const issuingView = view;
        const route = view.reusableInvitation ? "invitation" : "members";
        if (
          recoveryContact?.coordinator !== self ||
          recoveryContact.route !== route
        ) {
          const { checkoutKey } = await import("./hostedBlindChat");
          if (view !== issuingView || !member(id) || closed) return;
          if (
            recoveryContact?.coordinator !== self ||
            recoveryContact.route !== route
          )
            recoveryContact =
              route === "invitation"
                ? { route, coordinator: self, anchor: view.anchor }
                : {
                    route,
                    coordinator: self,
                    anchor: view.anchor,
                    key: checkoutKey(),
                    secret: checkoutKey(),
                  };
        }
        if (requested || sentRecoveryContact.get(edge) !== recoveryContact) {
          sentRecoveryContact.set(edge, recoveryContact);
          await edge
            .send({ kind: "member-return-v1", ...recoveryContact })
            .catch(() => sentRecoveryContact.delete(edge));
        }
        syncRecoveryListener();
      } else if (
        view.host === id &&
        (!recoveryContact || recoveryContact.coordinator !== id) &&
        requestedRecoveryContact.get(edge) !== view.head
      ) {
        requestedRecoveryContact.set(edge, view.head);
        await edge
          .send({ kind: "member-return-request-v1" })
          .catch(() => requestedRecoveryContact.delete(edge));
      }
      return;
    }
    if (
      !options.recovery ||
      !id ||
      !member(id) ||
      !localMember() ||
      !edge.ready ||
      (!requested && preparedRecovery.has(edge))
    )
      return;
    if (!requested || self > id) {
      preparedRecovery.set(edge, true);
      // Either side may install the membership first. The offer prompts an
      // already admitted peer to repeat its consent after both have the roster.
      const kind = self > id ? "recovery-request" : "recovery-offer";
      await edge.send({ kind }).catch(() => preparedRecovery.delete(edge));
      return;
    }
    try {
      const { newGroupEntry } = await import("./groupIntroduction");
      const current = preparedRecovery.get(edge);
      const entry =
        current && current !== true
          ? current
          : newGroupEntry(groupId, self, true);
      if (options.recoveryOperators)
        entry.service = {
          kind: "operators",
          operators: options.recoveryOperators,
        };
      preparedRecovery.set(edge, entry);
      if (closed || edges.get(id) !== edge || !member(id)) return;
      await edge.send({
        kind: "recovery-contact",
        key: entry.key,
        secret: entry.secret,
      });
      recoveryLinks.set(id, entry);
    } catch {
      preparedRecovery.delete(edge);
    }
  }
  async function recoverCoordinator(id: string, signal: AbortSignal) {
    const seed = recoveryLinks.get(id);
    if (
      !seed ||
      !options.recovery ||
      closed ||
      leaveToken ||
      online(id) ||
      !member(id) ||
      !localMember() ||
      snapshot().connected.length
    )
      return;
    // The local room's consent also governs older checkpoints and peer-supplied contacts.
    const entry: GroupEntry = {
      ...seed,
      expires: Date.now() + recoveryGrace,
      service: options.recoveryOperators
        ? { kind: "operators", operators: options.recoveryOperators }
        : undefined,
    };
    return import("./groupIntroduction")
      .then(({ meetGroup }) =>
        meetGroup({
          group: api,
          entry,
          host: self === entry.coordinator,
          lookup: Boolean(options.useStun),
          lookupUrls,
          signal,
          reserve: true,
          reconnect: id,
        }),
      )
      .then(() => online(id))
      .catch(() => false)
      .finally(() => {
        if (!online(id)) {
          scheduleElection();
          scheduleRemoval();
        }
      });
  }
  function privateRecoveryEntry(
    contact: Extract<RecoveryContact, { route: "members" }>,
  ): GroupEntry {
    return {
      ...contact,
      groupId,
      expires: 0,
      recovery: true,
      ...(options.recoveryOperators && {
        service: { kind: "operators", operators: options.recoveryOperators },
      }),
    };
  }
  function syncRecoveryListener() {
    const slot =
      options.recovery &&
      view?.host === self &&
      !checkingReturnHead &&
      localMember() &&
      view.members.length > 1 &&
      !view.reusableInvitation &&
      recoveryContact?.coordinator === self &&
      recoveryContact.route === "members" &&
      !closed &&
      !leaveToken
        ? recoveryContact
        : undefined;
    if (recoveryListener?.key === slot?.key) return;
    recoveryListener?.controller.abort();
    recoveryListener = undefined;
    if (!slot) return;
    const controller = new AbortController();
    recoveryListener = { key: slot.key, controller };
    void import("./groupIntroduction")
      .then(({ listenForGuest }) =>
        listenForGuest({
          entry: privateRecoveryEntry(slot),
          group: api,
          host: true,
          membersOnly: true,
          lookup: Boolean(options.useStun),
          lookupUrls,
          signal: AbortSignal.any([lifetime.signal, controller.signal]),
        }),
      )
      .catch(() => {});
  }
  function permitted(a: string, b: string) {
    return (
      consents.has(a) &&
      consents.has(b) &&
      (a === view?.host ||
        b === view?.host ||
        backups.includes(a) ||
        backups.includes(b))
    );
  }
  function scheduleDirectory() {
    if (closed || !view || view.host !== self || directoryTimer !== undefined)
      return;
    directoryTimer = setTimeout(() => {
      directoryTimer = undefined;
      if (closed || !view || view.host !== self) return;
      backups = backupOrder();
      changed();
      const directory = {
        kind: "paths",
        head: view.head,
        online: view.members
          .filter((m) => online(m.identity))
          .map((m) => m.identity),
        filePeers: [...edges]
          .filter(([id, edge]) => member(id) && edge.supportsRoomFiles)
          .map(([id]) => id),
        consents: [...consents.values()],
        protected: [...protectedBackups],
      };
      void Promise.allSettled(
        [...edges]
          .filter(([id, e]) => member(id) && e.ready)
          .map(([, e]) => e.send(directory)),
      );
      reconcile();
    }, 25);
  }
  async function announceOptions() {
    if (closed || !view || !localMember()) return;
    const v = view;
    try {
      const grant = allowDirect
        ? (consents.get(self) ?? (await offerDirect(v, signer)))
        : undefined;
      if (closed || view !== v) return;
      if (grant) consents.set(self, grant);
      if (v.host === self) scheduleDirectory();
      else if (online(v.host)) {
        const prepared = roomQuorumReady(),
          report = v.head + ":" + prepared + ":" + !!grant;
        if (lastBackupReport === report) return;
        lastBackupReport = report;
        await route(v.host, {
          kind: "path-request",
          head: v.head,
          prepared,
          ...(grant ? { grant } : {}),
        });
      }
    } catch {
      lastBackupReport = "";
      if (!closed) changed();
    }
  }
  async function paths(from: string, f: DynamicFrame) {
    const v = view;
    if (!v || !localMember() || f.head !== v.head) return;
    if (f.kind === "path-request" && v.host === self) {
      if (f.prepared === true) protectedBackups.add(from);
      else protectedBackups.delete(from);
      if (v.members.length === 2 && !standbyAcknowledged) {
        issuingDelegation = "";
        void prepareStandby();
      }
      if (f.grant) {
        const grant = await checkDirect(v, f.grant);
        if (grant.from !== from || v !== view) return;
        consents.set(from, grant);
      }
      scheduleDirectory();
      return;
    }
    if (
      f.kind !== "paths" ||
      from !== v.host ||
      !Array.isArray(f.online) ||
      f.online.length > v.members.length ||
      !Array.isArray(f.consents) ||
      f.consents.length > v.members.length
    )
      return;
    const ready = f.online.filter(
      (id: unknown) => typeof id === "string" && !!member(id),
    );
    const checked: DirectConsent[] = [];
    for (let i = 0; i < f.consents.length; i += 16) {
      if (closed || view !== v) return;
      const verified = await Promise.all(
        f.consents.slice(i, i + 16).map((c) => {
          const existing = consents.get(c?.from);
          return existing && existing.signature === c?.signature
            ? existing
            : checkDirect(v, c);
        }),
      );
      checked.push(...verified);
    }
    if (closed || v !== view) return;
    viaCoordinator.clear();
    for (const id of ready) viaCoordinator.add(id);
    filePeers.clear();
    if (Array.isArray(f.filePeers) && f.filePeers.length <= v.members.length)
      for (const id of f.filePeers)
        if (viaCoordinator.has(id)) filePeers.add(id);
    for (const grant of checked) consents.set(grant.from, grant);
    protectedBackups.clear();
    if (Array.isArray(f.protected) && f.protected.length <= v.members.length)
      for (const id of f.protected)
        if (typeof id === "string" && member(id)) protectedBackups.add(id);
    backups = backupOrder();
    changed();
    reconcile();
  }
  function scheduleRepair(id: string) {
    if (
      closed ||
      !allowDirect ||
      !permitted(self, id) ||
      edges.has(id) ||
      retryTimers.has(id) ||
      self >= id ||
      !bridge(id)
    )
      return;
    const n = retryCounts.get(id) ?? 0;
    retryTimers.set(
      id,
      setTimeout(
        () => {
          retryTimers.delete(id);
          void repair(id);
        },
        retryDelay(300, n),
      ),
    );
  }
  function bridge(id: string) {
    if (
      view?.host &&
      view.host !== self &&
      view.host !== id &&
      edges.get(view.host)?.ready
    )
      return view.host;
    return view?.members.find(
      (m) =>
        m.identity !== id &&
        m.identity !== self &&
        edges.get(m.identity)?.ready,
    )?.identity;
  }
  function bindAttempt(
    id: string,
    via: string,
    token: string,
    edge: DynamicGroupLink,
    fast = false,
  ) {
    edges.set(id, edge);
    attempts.set(id, {
      id: token,
      via,
      head: view!.head,
      timer: setTimeout(
        () => {
          if (edges.get(id) === edge)
            edge.close("Direct member connection timed out.");
        },
        fast ? 3500 : 26_000,
      ),
    });
  }
  async function repair(id: string) {
    if (
      closed ||
      !view ||
      !allowDirect ||
      !permitted(self, id) ||
      !localMember() ||
      !member(id) ||
      self >= id ||
      edges.has(id)
    )
      return;
    const via = bridge(id);
    if (!via) return;
    retryCounts.set(id, (retryCounts.get(id) ?? 0) + 1);
    const attempt = retryCounts.get(id)!;
    const help =
      options.useStun === true || (options.useStun === "auto" && attempt > 1);
    const edge = make(true, view.anchor, help),
      token = newDynamicGroupId(),
      head = view.head;
    bindAttempt(id, via, token, edge, attempt === 1);
    try {
      const description = await edge.description("offer");
      live();
      if (view.head !== head || !member(id)) throw new Error("Changed roster");
      await route(via, {
        kind: "signal",
        retry: attempt > 1,
        from: self,
        to: id,
        via,
        token,
        head,
        description,
      });
    } catch {
      edge.close("Could not establish a direct member connection.");
    }
  }
  function reconcile() {
    if (!view || !localMember() || closed) return;
    for (const m of view.members)
      if (m.identity !== self && !edges.has(m.identity))
        scheduleRepair(m.identity);
    // Initial consent announcements can arrive in a different order. Close
    // obsolete extra links once the newly ranked backups had time to prepare.
    clearTimeout(trimTimer);
    const v = view;
    trimTimer = setTimeout(() => {
      if (closed || view !== v || !backups.length || !online(v.host)) return;
      for (const [id, e] of edges)
        if (
          e.ready &&
          member(id) &&
          id !== v.host &&
          self !== v.host &&
          consents.has(self) &&
          consents.has(id) &&
          !permitted(self, id)
        ) {
          redundant.add(e);
          e.close("A prepared room path replaced this connection.");
        }
    }, 2500);
  }
  async function signal(source: string, f: DynamicFrame) {
    if (
      !view ||
      f.head !== view.head ||
      !localMember() ||
      !isGroupIdentity(f.from) ||
      !isGroupIdentity(f.to) ||
      !isGroupIdentity(f.via) ||
      !validRollingRoomId(f.token) ||
      !member(f.from) ||
      !member(f.to) ||
      !member(f.via) ||
      new Set([f.from, f.to, f.via]).size !== 3 ||
      !permitted(f.from, f.to)
    )
      return;
    const description = f.description as VolunteerDescription;
    if (
      !description ||
      (description.type !== "offer" && description.type !== "answer") ||
      fingerprint(description, description.type) !== member(f.from)!.fingerprint
    )
      throw new Error("Invalid certified member description.");
    if (f.via === self) {
      if (source !== f.from || !edges.get(f.to)?.ready) return;
      await route(f.to, f).catch(() => {});
      return;
    }
    if (!allowDirect || f.to !== self || source !== f.via) return;
    const id = f.from,
      contactPin = member(id)!;
    if (description.type === "offer") {
      if (id >= self || edges.has(id)) return;
      const edge = make(
        false,
        view.anchor,
        options.useStun === true ||
          (options.useStun === "auto" && f.retry === true),
      );
      bindAttempt(id, source, f.token, edge, f.retry !== true);
      try {
        await edge.accept(contactPin, description, "offer");
        const answer = await edge.description("answer");
        if (view.head !== f.head || !member(id))
          throw new Error("Changed roster");
        await route(source, { ...f, from: self, to: id, description: answer });
        edge.start();
      } catch {
        edge.close("Could not answer a certified member.");
      }
    } else {
      const a = attempts.get(id),
        edge = edges.get(id);
      if (
        !a ||
        !edge ||
        a.id !== f.token ||
        a.via !== source ||
        a.head !== f.head ||
        edge.peer
      )
        return;
      try {
        await edge.accept(contactPin, description, "answer");
        edge.start();
      } catch {
        edge.close("Could not apply a certified member answer.");
      }
    }
  }
  function install(
    verified: RollingView,
    appended: readonly RollingCertificate[],
    admission?: string,
  ) {
    const previous = view!;
    observeRollingView(signer, verified);
    // The verified predecessor is still current. Extend its private journal
    // once instead of copying every old certificate on each new admission.
    for (const certificate of appended) chain!.certificates.push(certificate);
    view = verified;
    if (localMember()) checkingReturnHead = false;
    if (
      !retainsSeat(self) ||
      (verified.host !== previous.host && !checkingReturnHead)
    )
      roomRecovery?.abort();
    if (
      verified.host !== previous.host ||
      previous.members.some((m) => !member(m.identity))
    )
      recoveryContact = undefined;
    syncRecoveryListener();
    if (
      admission ||
      (!previous.members.some((m) => m.identity === self) && localMember())
    )
      report.record("admitted");
    for (const ticket of contacts.keys())
      if (ticket !== verified.invitation) contacts.delete(ticket);
    if (
      verified.invitation &&
      localMember() &&
      !contacts.has(verified.invitation)
    ) {
      for (const [id, edge] of edges)
        if (edge.ready && member(id))
          void edge
            .send({ kind: "invitation-request", ticket: verified.invitation })
            .catch(() => {});
    }
    filePeers.clear();
    consents.clear();
    viaCoordinator.clear();
    signedLeaves.clear();
    lossChecks.reset();
    election.reset();
    pausing.clear();
    pauseVotes.clear();
    protectedBackups.clear();
    lastBackupReport = "";
    delegation = undefined;
    standbyAcknowledged = false;
    issuingDelegation = "";
    stopDeliveries();
    poll = undefined;
    removalTries = 0;
    clearTimeout(removalTimer);
    removalTimer = undefined;
    electionTries = 0;
    unavailableElection = false;
    clearTimeout(electionTimer);
    electionTimer = undefined;
    if (
      sponsor &&
      sponsor.head !== verified.head &&
      !(admission && admission === sponsor.edge.peer?.identity)
    ) {
      const stale = sponsor,
        authorized = !!stale.edge.peer && !!member(stale.edge.peer.identity);
      finishInvite(authorized);
      if (!authorized)
        stale.edge.close(
          "The roster changed before this invitation was accepted.",
        );
    }
    // A restored seat gets a quiet period before it can be paused again.
    for (const seat of previous.paused ?? [])
      if (member(seat.identity)) pauseLimiter.restored(seat.identity);
    // A retired seat takes its prekeys and pending envelopes with it.
    for (const before of [...previous.members, ...(previous.paused ?? [])])
      if (!retainsSeat(before.identity))
        void envelopeSession
          ?.then((session) => session.dropPeer(before.identity))
          .catch(() => {});
    for (const before of previous.members)
      if (!member(before.identity)) {
        recoveryLinks.delete(before.identity);
        waitUntil.delete(before.identity);
        lost.delete(before.identity);
        if (!outgoingRetirement.has(before.identity))
          edges
            .get(before.identity)
            ?.close("The roster retired this membership.");
      }
    if (
      pendingDoor &&
      verified.door?.state === "on" &&
      verified.door.epoch === pendingDoor.key.epoch &&
      verified.door.doorKey === toBase64Url(pendingDoor.key.key.publicKey)
    ) {
      doorWords = pendingDoor.words;
      doorKey = pendingDoor.key;
      pendingDoor = undefined;
    }
    if (
      verified.door?.state !== "on" ||
      verified.door.epoch !== previous.door?.epoch
    )
      doorShared.clear();
    queueMicrotask(() => void shareDoorSecrets());
    if (localMember() && guestInvite) {
      admittedInviteId = guestInvite.id;
      guestInvite = undefined;
      clearTimeout(admissionTimer);
    }
    if (
      previous.members.some((m) => m.identity === self) &&
      !localMember() &&
      !verified.paused?.some((m) => m.identity === self)
    ) {
      joinFailed = true;
      if (leaveToken) leaveConfirmed.resolve();
      else error("This tab's membership was retired.");
      for (const e of edges.values()) e.close();
    }
    retryCounts.clear();
    for (const [id, head] of pendingAdds)
      if (head !== verified.head) pendingAdds.delete(id);
    // Admitted peers' held records are read in arrival order through their
    // links' queues; peers no longer being admitted lose theirs.
    for (const [, { edge, frame }] of earlyRecords.take(
      retainsSeat,
      admissionPending,
    ))
      if (edge.peer && edges.get(edge.peer.identity) === edge)
        void queueControl(edge, frame);
    changed();
    for (const edge of edges.values()) void prepareRecovery(edge);
    void announceOptions();
    void prepareStandby();
    reconcile();
    scheduleRemoval();
    // Every member advertises a newly installed certificate. A recipient that
    // missed the coordinator's commit can recover through any surviving edge.
    clearTimeout(tipTimer);
    tipTimer = setTimeout(() => {
      if (closed || view !== verified) return;
      for (const [id, edge] of edges)
        if (edge.ready && member(id)) {
          void edge
            .send({ kind: "tip", epoch: verified.epoch, head: verified.head })
            .catch(() => {});
        }
    }, 200);
  }
  async function apply(cert: RollingCertificate) {
    if (!view || !chain || cert.proposal.parent !== view.head) return false;
    const previous = view,
      verified = await applyRollingCertificate(view, cert);
    if (closed || view !== previous) return false;
    install(
      verified,
      [cert],
      cert.proposal.type === "add"
        ? cert.proposal.grant.member.identity
        : undefined,
    );
    return true;
  }
  type Sync = {
    suffix: HistorySuffix;
    base?: RollingView;
    genesis: RollingGenesis;
    grant?: RollingGrant;
    timeout?: ReturnType<typeof setTimeout>;
  };
  const syncing = new Map<DynamicGroupLink, Sync>();
  function clearSync(edge: DynamicGroupLink) {
    const s = syncing.get(edge);
    if (s) clearTimeout(s.timeout);
    syncing.delete(edge);
  }
  async function endPage(edge: DynamicGroupLink, s: Sync) {
    if (closed || syncing.get(edge) !== s) return;
    const suffix = s.suffix;
    if (!suffix.complete) {
      clearTimeout(s.timeout);
      s.timeout = setTimeout(() => {
        if (syncing.get(edge) !== s) return;
        clearSync(edge);
        if (s.grant) {
          edge.close("The room’s host stopped sending its history.");
          return;
        }
        for (const [id, e] of edges)
          if (e !== edge && e.ready && member(id))
            void e.send({ kind: "tip-request" }).catch(() => {});
      }, 15_000);
      await edge.send(suffix.request());
      return;
    }
    clearSync(edge);
    if (s.grant) {
      const invite = s.base ? returnOffers.get(edge) : guestInvite,
        verified = suffix.view;
      if (
        (s.base
          ? view !== s.base || !verified.paused?.some((m) => same(m, contact))
          : !!view) ||
        !invite ||
        invite.head !== verified.head ||
        (guestTicket &&
          (verified.invitation !== guestTicket.ticket ||
            verified.invitationParent !== guestTicket.parent)) ||
        verified.host !== edge.peer?.identity ||
        verified.roomId !== groupId ||
        !same(
          verified.members.find((m) => m.identity === verified.host)!,
          edge.peer,
        )
      )
        throw Error("This invitation belongs to another host.");
      observeRollingView(signer, verified);
      const proof = await proveRollingJoin(
        verified,
        s.grant,
        signer,
        options.door?.entered?.holdDoor === true &&
          (s.grant as RollingGrant).door !== undefined,
      );
      if (proof.type !== "add" || !same(proof.grant.member, contact))
        throw Error("The admission grant is for another contact.");
      if (s.base) {
        if (s.base !== verified) install(verified, suffix.certificates);
      } else {
        view = verified;
        chain = { genesis: s.genesis, certificates: suffix.certificates };
      }
      await edge.send({ kind: "proof", proposal: proof });
      changed();
    } else if (view === s.base && chain) {
      install(suffix.view, suffix.certificates);
    }
  }
  async function requestHistory(
    edge: DynamicGroupLink,
    head: string,
    epoch: number,
  ) {
    if (
      !view ||
      !chain ||
      syncing.has(edge) ||
      syncing.size >= 2 ||
      epoch <= view.epoch
    )
      return;
    const s: Sync = {
      base: view,
      genesis: chain.genesis,
      suffix: new HistorySuffix(view, head, epoch),
    };
    syncing.set(edge, s);
    await endPage(edge, s).catch(() => clearSync(edge));
  }
  async function prepareStandby() {
    const v = view;
    if (
      closed ||
      !v ||
      v.host !== self ||
      v.members.length !== 2 ||
      issuingDelegation === v.head
    )
      return;
    const backup = v.members.find((m) => m.identity !== self)!;
    if (!online(backup.identity)) return;
    issuingDelegation = v.head;
    try {
      const grant = await signRollingStandby(v, signer, true);
      if (view !== v || closed) return;
      await route(backup.identity, { kind: "standby", head: v.head, grant });
    } catch {
      if (view === v) issuingDelegation = "";
    }
  }
  async function finishPoll() {
    const p = poll,
      old = view;
    if (!p || !old) return;
    const reserve =
      p.proposal.type === "handoff" &&
      old.members.length === 2 &&
      p.votes.size === 1
        ? delegation
        : undefined;
    if (!reserve && p.votes.size < rollingMajority(old.members.length)) return;
    let cert: RollingCertificate;
    try {
      cert = await certifyRollingChange(
        old,
        p.proposal,
        [...p.votes.values()],
        reserve,
      );
    } catch {
      return;
    }
    if (p !== poll || closed) return;
    const candidate =
      p.proposal.type === "add" ? p.proposal.grant.member.identity : undefined;
    const retiring =
      p.proposal.type === "handoff"
        ? old.host
        : p.proposal.type === "remove"
          ? p.proposal.departed
          : undefined;
    const retireEdge = retiring ? edges.get(retiring) : undefined;
    if (retiring && retireEdge?.ready) outgoingRetirement.add(retiring);
    if (!(await apply(cert))) return;
    const commit: DynamicFrame =
      cert.votes.length <= GROUP_VOTES_PER_PAGE
        ? { kind: "commit", cert }
        : { kind: "tip", epoch: view!.epoch, head: view!.head };
    if (retiring && retireEdge?.ready) {
      void retireEdge.send(commit).catch(() => {});
      setTimeout(() => {
        outgoingRetirement.delete(retiring);
        retireEdge.close();
      }, 15_000);
    }
    // Send to the candidate before existing peers may introduce their links.
    if (candidate && edges.get(candidate)?.ready)
      await route(candidate, commit).catch(() => {});
    if (candidate && candidate === sponsor?.edge.peer?.identity)
      finishInvite(true);
    void Promise.allSettled(
      [...edges]
        .filter(([id, e]) => e.ready && id !== candidate && !!member(id))
        .map(([, e]) => e.send(commit)),
    );
    changed();
  }
  async function begin(proposal: RollingProposal) {
    if (!view || closed) return;
    const p = await verifyRollingProposal(view, proposal),
      id = await rollingProposalId(p);
    if (poll && poll.id !== id) return;
    poll ??= { id, proposal: p, votes: new Map() };
    const proof = localLoss(p);
    if (!proof) return;
    // A pause carries the coordinator's own signed disconnect, so voters
    // that never had a link to the member can rely on it.
    if (
      p.type === "remove" &&
      p.retain &&
      view.host === self &&
      !poll.observation
    ) {
      const current = view,
        lostAt = lost.get(p.departed);
      if (lostAt === undefined) return;
      const observation = await signRollingDisconnect(
        current,
        signer,
        p.departed,
        lostAt,
      );
      if (view !== current || !poll || poll.id !== id) return;
      poll.observation = observation;
    }
    const retiring =
      p.type === "handoff"
        ? view.host
        : p.type === "remove"
          ? p.departed
          : undefined;
    const notice = retiring ? signedLeaves.get(retiring) : undefined;
    if (notice && (await rollingProposalId(notice.proposal)) === id)
      poll.votes.set(notice.from, notice.vote);
    const own = await voter.vote(view, p, proof);
    poll.votes.set(self, own);
    if (p.type === "add" && sponsor) sponsor.voted = true;
    await Promise.allSettled(
      [...edges]
        .filter(([id, e]) => e.ready && !!member(id) && !poll?.votes.has(id))
        .map(([, e]) =>
          e.send({
            kind: "propose",
            proposal: p,
            ...(p.type === "invitation" &&
              p.ticket && { introduction: contacts.get(p.ticket)?.contact }),
            ...(notice ? { notice } : {}),
            ...(poll?.observation && { observation: poll.observation }),
          }),
        ),
    );
    await finishPoll();
    changed();
  }
  /** Pause on disconnect. A voter pauses a seat only on an observed
   * disconnect: its own direct link to the member dropped, or the
   * coordinator's signed observation for this head. It needs no probe. A
   * voter relying on the coordinator's observation first asks the member
   * once through its neighbours; only a signed answer stops the vote. */
  async function pauseVote(
    edge: DynamicGroupLink,
    p: Extract<RollingProposal, { type: "remove" }>,
    signed: unknown,
  ) {
    const current = view;
    if (!current || online(p.departed) || pauseLimiter.quiet(p.departed) > 0)
      return;
    const own = localLoss(p);
    if (own) {
      const grounds = pauseGrounds({
        departed: p.departed,
        reachable: online(p.departed),
        ownLoss: "disconnectedMember" in own,
      });
      if (!grounds) return;
      let vote: RollingVote;
      try {
        vote = await voter.vote(current, p, grounds);
      } catch {
        return;
      }
      await edge.send({ kind: "vote", vote }).catch(() => {});
      return;
    }
    let observation: RollingDisconnect;
    try {
      observation = await verifyRollingDisconnect(current, signed);
    } catch {
      return;
    }
    if (
      observation.departed !== p.departed ||
      observation.observer !== current.host
    )
      return;
    const cacheKey = p.parent + p.departed,
      cached = pauseVotes.get(cacheKey);
    if (cached) {
      await edge.send({ kind: "vote", vote: cached }).catch(() => {});
      return;
    }
    if (pausing.has(cacheKey)) return;
    pausing.add(cacheKey);
    // Off the read loop: the member's answer may arrive on this same link.
    void lossChecks
      .probe(current, p.departed)
      .then(async (probe) => {
        const grounds = pauseGrounds({
          departed: p.departed,
          reachable: online(p.departed),
          ownLoss: false,
          observation,
          probe,
        });
        if (!grounds || closed || view !== current || !edge.ready) return;
        const vote = await voter.vote(current, p, grounds);
        if (view === current) {
          pauseVotes.set(cacheKey, vote);
          await edge.send({ kind: "vote", vote });
        }
      })
      .catch(() => {})
      .finally(() => pausing.delete(cacheKey));
  }
  function localLoss(p: RollingProposal) {
    if (!view) return;
    const explicit =
      p.type === "handoff"
        ? signedLeaves.get(view.host)
        : p.type === "remove"
          ? signedLeaves.get(p.departed)
          : undefined;
    if (explicit && (p.type === "handoff" || p.type === "remove") && !p.retain)
      return { signedLeave: explicit };
    if ((p.type === "handoff" || p.type === "remove") && !p.retain) return;
    if (p.type === "handoff")
      return !online(view.host) && (waitUntil.get(view.host) ?? 0) <= Date.now()
        ? { hostDisconnected: true }
        : undefined;
    if (p.type === "remove")
      return observedLoss(p.departed)
        ? { disconnectedMember: p.departed }
        : undefined;
    return {};
  }
  function observedLoss(id: string) {
    const at = lost.get(id);
    return (
      at !== undefined &&
      !online(id) &&
      Date.now() - at >= removalGrace &&
      (waitUntil.get(id) ?? 0) <= Date.now()
    );
  }
  function scheduleRemoval() {
    if (
      leaveToken ||
      closed ||
      !view ||
      view.host !== self ||
      removalTimer !== undefined
    )
      return;
    const candidates = [...lost.keys()]
      .filter((id) => member(id) && id !== view!.host && !online(id))
      .sort();
    if (!candidates.length) return;
    const id =
      poll?.proposal.type === "remove" ? poll.proposal.departed : candidates[0];
    if (!candidates.includes(id) || (poll && poll.proposal.type !== "remove"))
      return;
    const wait = Math.max(
      (waitUntil.get(id) ?? 0) - Date.now(),
      removalGrace - (Date.now() - lost.get(id)!),
      pauseLimiter.quiet(id),
      removalTries ? retryDelay(450, removalTries) : 50,
    );
    removalTimer = setTimeout(() => {
      removalTimer = undefined;
      if (
        !view ||
        view.host !== self ||
        !observedLoss(id) ||
        !member(id) ||
        view.members.filter((m) => online(m.identity)).length <
          rollingMajority(view.members.length)
      ) {
        changed();
        return;
      }
      const head = view.head;
      // One pause round per seat and head, none soon after a restore. A
      // round in progress may still ask the voters it has not heard from.
      const resending =
        poll?.proposal.type === "remove" && poll.proposal.departed === id;
      if (!resending && !pauseLimiter.start(id, head)) {
        if (pauseLimiter.quiet(id) > 0) scheduleRemoval();
        return;
      }
      const work = serialized.then(async () => {
        if (view?.head === head && observedLoss(id))
          await begin(rollingDeparture(view, id, true));
      });
      serialized = work.catch(() => {});
      void work
        .finally(() => {
          if (view?.head === head && observedLoss(id)) {
            removalTries++;
            scheduleRemoval();
          }
        })
        .catch(() => {});
    }, wait);
  }
  function maybeElect() {
    const v = view;
    if (
      leaveToken ||
      closed ||
      !v ||
      !localMember() ||
      online(v.host) ||
      v.members.length < 2
    )
      return;
    const evaluate = async () => {
      if (v.members.length === 2) {
        if (!delegation) return;
      } else {
        await election.refresh();
        if (!election.prepared(v)) return;
      }
      if (view !== v || online(v.host)) return;
      const remaining = (waitUntil.get(v.host) ?? 0) - Date.now();
      if (remaining > 0) {
        scheduleElection(remaining);
        return;
      }
      const task = serialized.then(async () => {
        if (
          view !== v ||
          online(v.host) ||
          (v.members.length > 2 && !election.prepared(v))
        )
          return;
        await begin(rollingHandoff(v, self, true));
      });
      serialized = task.catch(() => {
        unavailableElection = true;
        changed();
      });
      try {
        await task;
      } finally {
        if (!closed && view === v && !online(v.host)) {
          scheduleElection(retryDelay(450, ++electionTries));
        }
      }
    };
    void evaluate().catch(() => {});
  }
  function scheduleElection(delay = 200) {
    if (
      closed ||
      !view ||
      !localMember() ||
      online(view.host) ||
      electionTimer !== undefined
    )
      return;
    electionTimer = setTimeout(() => {
      electionTimer = undefined;
      maybeElect();
    }, delay);
  }
  async function receive(edge: DynamicGroupLink, f: DynamicFrame) {
    if (closed || !edge.peer || edges.get(edge.peer.identity) !== edge) return;
    const from = edge.peer.identity;
    if (
      f.kind === "history-request" &&
      chain &&
      (member(from) || sponsor?.edge === edge || outgoingRetirement.has(from))
    ) {
      const page = historyPage(chain, f);
      if (page) await edge.send(page);
      return;
    }
    if (f.kind === "history-page") {
      const s = syncing.get(edge);
      if (!s || s.suffix.target !== f.goal) return;
      if (s.base && s.base !== view) {
        clearSync(edge);
        return;
      }
      await s.suffix.accept(f);
      await endPage(edge, s);
      return;
    }
    const joining = view ? returnOffers.get(edge) : guestInvite;
    if (
      f.kind === "welcome" &&
      joining &&
      !syncing.has(edge) &&
      from === joining.coordinator.identity
    ) {
      if (f.head !== joining.head || typeof f.epoch !== "number")
        throw Error("The private invitation head changed.");
      const base =
        view ?? (await verifyRollingGenesis(f.genesis, joining.anchor));
      const s: Sync = {
        base: view,
        genesis: chain?.genesis ?? (f.genesis as RollingGenesis),
        grant: f.grant as RollingGrant,
        suffix: new HistorySuffix(base, joining.head, f.epoch),
      };
      syncing.set(edge, s);
      await endPage(edge, s);
      return;
    }
    if (
      f.kind === "proof" &&
      view &&
      sponsor?.edge === edge &&
      self === view.host
    ) {
      const p = await verifyRollingProposal(view, f.proposal);
      if (p.type !== "add" || !same(p.grant.member, edge.peer))
        throw new Error("Invalid candidate proof.");
      await begin(p);
      return;
    }
    if (view && !member(from) && ENVELOPE_CONTROL_KINDS.has(f.kind)) {
      // A newcomer's first prekeys can arrive before this tab installs its
      // admission. Keep a few while that admission is pending.
      earlyRecords.hold(from, { edge, frame: f }, admissionPending(from));
      return;
    }
    if (!view || !member(from)) return;
    if (
      f.kind === "member-return-request-v1" &&
      view.host === self &&
      options.recovery
    ) {
      await prepareRecovery(edge, true);
      return;
    }
    if (f.kind === "member-return-v1") {
      if (options.recovery && localMember() && from === view.host) {
        const checked = readRecoveryContact(f, from, view.anchor);
        if (
          checked &&
          (checked.route === "invitation") === !!view.reusableInvitation
        )
          recoveryContact = checked;
      }
      return;
    }
    if (f.kind === "recovery-request" || f.kind === "recovery-offer") {
      if ((f.kind === "recovery-request") === self < from)
        await prepareRecovery(edge, true);
      return;
    }
    if (f.kind === "recovery-contact") {
      if (
        options.recovery &&
        localMember() &&
        from < self &&
        typeof f.key === "string" &&
        typeof f.secret === "string" &&
        /^[A-Za-z0-9_-]{43}$/.test(f.key) &&
        /^[A-Za-z0-9_-]{43}$/.test(f.secret) &&
        f.key !== f.secret
      )
        recoveryLinks.set(from, {
          groupId,
          coordinator: from,
          key: f.key,
          secret: f.secret,
          expires: 0,
          recovery: true,
          ...(options.recoveryOperators && {
            service: {
              kind: "operators",
              operators: options.recoveryOperators,
            },
          }),
        });
      return;
    }

    if (
      f.kind === "leave" &&
      validRollingRoomId(f.token) &&
      f.head === view.head
    ) {
      const v = view,
        notice = await verifyRollingLeave(v, f.notice);
      if (
        v !== view ||
        notice.from === self ||
        (from !== notice.from && from !== v.host)
      )
        return;
      const fresh = !signedLeaves.has(notice.from);
      signedLeaves.set(notice.from, notice);
      if (fresh && self === v.host && from === notice.from) {
        await Promise.allSettled(
          [...edges]
            .filter(([id, e]) => id !== from && member(id) && e.ready)
            .map(([, e]) => e.send(f)),
        );
      }

      const p = notice.proposal;
      if (
        (p.type === "handoff" && p.successor === self) ||
        (p.type === "remove" && v.host === self)
      )
        await begin(p);
      return;
    }
    if (leaveToken && !["commit", "tip", "tip-request"].includes(f.kind))
      return;
    if (f.kind === "tip-request") {
      await edge.send({ kind: "tip", epoch: view.epoch, head: view.head });
      return;
    }
    if (f.kind === "tip") {
      if (
        checkingReturnHead &&
        localMember() &&
        f.epoch === view.epoch &&
        f.head === view.head
      ) {
        checkingReturnHead = false;
        for (const ready of edges.values()) void prepareRecovery(ready);
        syncRecoveryListener();
        changed();
      }
      if (
        typeof f.epoch === "number" &&
        Number.isSafeInteger(f.epoch) &&
        f.epoch > view.epoch &&
        isRollingDigest(f.head)
      )
        await requestHistory(edge, f.head, f.epoch);
      return;
    }
    if (
      f.kind === "standby" &&
      f.head === view.head &&
      from === view.host &&
      localMember() &&
      view.members.length === 2
    ) {
      delegation = await verifyRollingStandby(view, f.grant);
      await edge.send({ kind: "standby-ready", head: view.head });
      changed();
      return;
    }
    if (
      f.kind === "standby-ready" &&
      view.host === self &&
      view.members.length === 2 &&
      f.head === view.head
    ) {
      standbyAcknowledged = true;
      changed();
      return;
    }
    if (f.kind === "commit") {
      const c = f.cert as RollingCertificate;
      try {
        if (c.proposal.parent === view.head) await apply(c);
        else if (c.proposal.epoch > view.epoch)
          await edge.send({ kind: "tip-request" });
      } catch (cause) {
        // A door suite this browser does not know: leave, never fall back.
        if (cause instanceof DoorSuiteUnknown) {
          error(cause.message);
          close();
          return;
        }
        throw cause;
      }
      return;
    }
    if (!localMember()) return;
    if (
      f.kind === "invitation-request" &&
      view.invitation &&
      f.ticket === view.invitation &&
      member(from)
    ) {
      const known = contacts.get(view.invitation);
      if (
        known &&
        (known.entry.expires === 0 || known.entry.expires > Date.now())
      )
        await edge.send({
          kind: "invitation-contact",
          ticket: view.invitation,
          contact: known.contact,
        });
      return;
    }
    if (
      f.kind === "invitation-contact" &&
      view.invitation &&
      f.ticket === view.invitation &&
      member(from) &&
      !contacts.has(view.invitation)
    ) {
      if (await rememberIntroduction(f.contact, view.invitation, view))
        changed();
      return;
    }
    if (f.kind === "propose") {
      if ((f.proposal as RollingProposal)?.parent !== view.head) return;
      const p = await verifyRollingProposal(view, f.proposal);
      if (p.type === "handoff" ? from !== p.successor : from !== view.host)
        return;
      if (p.type === "add") pendingAdds.set(p.grant.member.identity, p.parent);
      if (
        p.type === "invitation" &&
        p.ticket &&
        (!(await rememberIntroduction(f.introduction, p.ticket, view, true)) ||
          (contacts.get(p.ticket)?.entry.expires === 0) !== !!p.reusable)
      )
        return;
      if (f.notice) {
        const notice = await verifyRollingLeave(view, f.notice);
        if (
          (await rollingProposalId(notice.proposal)) !==
          (await rollingProposalId(p))
        )
          return;
        signedLeaves.set(notice.from, notice);
      } else if (
        p.type === "handoff" &&
        p.successor !== election.selected(view)
      )
        return;
      if (p.type === "remove" && p.retain) {
        await pauseVote(edge, p, f.observation);
        return;
      }
      const evidence = localLoss(p);
      if (!evidence) return;
      let vote: RollingVote;
      try {
        vote = await voter.vote(view, p, evidence);
      } catch {
        return;
      }
      await edge.send({ kind: "vote", vote }).catch(() => {});
      return;
    }
    if (f.kind === "vote" && poll && poll.proposal.parent === view.head) {
      if ((f.vote as RollingVote)?.proposal !== poll.id) return;
      const v = await verifyRollingVote(view, poll.proposal, f.vote);
      if (v.voter !== from) return;
      poll.votes.set(from, v);
      await finishPoll();
      return;
    }
    if (f.kind === "signal") {
      await signal(from, f);
      return;
    }
    if (f.kind === "path-probe") {
      // The link works both ways: use it, and tell the prober to as well.
      heard(from, from);
      if (f.reply !== true)
        await edge.send({ kind: "path-probe", reply: true }).catch(() => {});
      return;
    }
    if (
      f.kind === "door-admit" ||
      f.kind === "door-reply" ||
      f.kind === "door-cancel"
    ) {
      await onDoorRecord(from, f);
      return;
    }
    if (f.kind === "door-held") {
      await onDoorHeld(edge, from, f);
      return;
    }
    if (f.kind === "door-pass") {
      await onDoorPass(from, f);
      return;
    }
    if (f.kind === "door-request") {
      await onDoorRequest(from, f);
      return;
    }
    if (f.kind === "group-door") {
      await onDoorSecret(from, f);
      return;
    }
    if (f.kind === "paths" || f.kind === "path-request") {
      await paths(from, f);
      return;
    }
    if (f.kind === "group-text" || f.kind === "group-file") {
      await onText(from, f);
      return;
    }
    if (ENVELOPE_CONTROL_KINDS.has(f.kind)) {
      await onEnvelopeControl(edge, from, f);
      return;
    }
    if (f.kind === "group-receipt") {
      await onReceipt(from, f);
      return;
    }
  }
  // How each member's own records last reached this tab. A member whose
  // records arrive only through the coordinator may have lost its side of a
  // direct edge this tab still counts as live; answer it the same way.
  const heardVia = new Map<string, "direct" | "coordinator">();
  const probedAt = new Map<string, number>();
  const lastDirect = new Map<string, number>();
  function heard(source: string, author: string) {
    if (!view || author === view.host || author === self) return;
    const now = Date.now();
    if (source === author) {
      heardVia.set(author, "direct");
      lastDirect.set(author, now);
      return;
    }
    // A member whose side of the link answered lately is still reachable
    // over it, whatever path its other records take.
    if (source !== view.host || now - (lastDirect.get(author) ?? 0) < 30_000)
      return;
    heardVia.set(author, "coordinator");
    // The member's records come through the coordinator although this tab
    // has a live link to it. Ask over that link: if the member gets it, its
    // side is alive, and both answer directly again. Without this, two
    // members that once used the coordinator would keep using it.
    const edge = edges.get(author);
    if (edge?.ready && now - (probedAt.get(author) ?? 0) > 10_000) {
      probedAt.set(author, now);
      void edge.send({ kind: "path-probe" }).catch(() => {});
    }
  }
  function viaHostOnly(id: string) {
    return (
      !!view &&
      heardVia.get(id) === "coordinator" &&
      view.host !== self &&
      id !== view.host &&
      online(view.host) &&
      viaCoordinator.has(id)
    );
  }
  /** Where to send this tab's own record for a member. */
  function sendPath(id: string) {
    return viaHostOnly(id) ? view!.host : pathTo(id);
  }
  function pathTo(id: string) {
    if (online(id)) return id;
    return view && online(view.host) && viaCoordinator.has(id)
      ? view.host
      : undefined;
  }
  async function applyFile(
    from: string,
    id: string,
    digest: string,
    bytes: Uint8Array<ArrayBuffer>,
  ) {
    const signal = lifetime.signal;
    const check = () => {
      signal.throwIfAborted();
      if (!member(from) || !localMember()) throw Error("File sender left.");
    };
    check();
    if (!bytes.length) {
      cancelledFiles.set(from, id);
      if (readers.get(from)?.id === id) {
        forgetFile(from);
        await storage?.drop("incoming", from);
      }
      return;
    }
    if (cancelledFiles.get(from) === id) throw Error("Cancelled file.");
    let reader = readers.get(from);
    if (reader?.id !== id) {
      const state = await storage?.get<Incoming>(["incoming", from, "state"]);
      const codec = await files(),
        write = codec.receiver();
      reader = {
        id,
        count: 0,
        complete: false,
        digest: "",
        write,
        digests: new Set(),
      };
      if (state?.id === id) {
        Object.assign(reader, state);
        if (!state.complete)
          for (let part = 0; part < state.count; part++) {
            check();
            const bytes = await storage!.get<Uint8Array<ArrayBuffer>>([
              "incoming",
              from,
              "writes",
              part,
            ]);
            if (!bytes) throw Error("The browser lost a saved file part.");
            await write(bytes, signal);
          }
      } else if (state) await storage!.drop("incoming", from);
      check();
      readers.set(from, reader);
    }
    if (
      reader.digest === digest ||
      reader.digests.has(digest) ||
      (storage && (await storage.get(["incoming", from, "digests", digest])))
    )
      return;
    if (reader.complete) throw Error("This file is already complete.");
    const progress = await reader.write(bytes, signal);
    check();
    const state: Incoming = {
      id,
      count: reader.count + 1,
      digest,
      complete: !!progress.file,
    };
    await options.onFile?.(from, progress, from + "/" + id);
    if (storage) {
      await storage.putAll([
        [["incoming", from, "state"], state],
        [["incoming", from, "digests", digest], true],
        [["incoming", from, "writes", reader.count], bytes],
      ]);
      if (state.complete) await storage.drop("incoming", from, "writes");
    }
    if (!storage) reader.digests.add(digest);
    Object.assign(reader, state);
  }
  /** Prekey advertisements, stock requests and re-seal requests. The
   * coordinator relays a member's own record to its addressee unchanged. */
  async function onEnvelopeControl(
    edge: DynamicGroupLink,
    source: string,
    f: DynamicFrame,
  ) {
    const current = view;
    if (
      !current ||
      !localMember() ||
      typeof f.from !== "string" ||
      typeof f.to !== "string"
    )
      return;
    if (f.to !== self) {
      if (
        self === current.host &&
        source === f.from &&
        f.to !== source &&
        member(f.to) &&
        online(f.to)
      )
        await route(f.to, f).catch(() => {});
      return;
    }
    if (source !== f.from && source !== current.host) return;
    if (!retainsSeat(f.from)) {
      // Relayed by the coordinator before this tab installed the admission.
      if (isGroupIdentity(f.from))
        earlyRecords.hold(f.from, { edge, frame: f }, admissionPending(f.from));
      return;
    }
    heard(source, f.from);
    const session = await envelopes();
    if (!session || view !== current) return;
    await session.receive(f);
  }
  async function onText(source: string, f: DynamicFrame) {
    const current = view;
    if (!current || !localMember()) return;
    const author = f.author,
      file = f.kind === "group-file",
      index = f.index,
      envelope = f.envelope;
    if (
      typeof author !== "string" ||
      author === self ||
      !member(author) ||
      (source !== author && source !== current.host) ||
      !isRollingDigest(envelope) ||
      typeof index !== "number" ||
      !Number.isSafeInteger(index) ||
      // A text uses its own content key once. A file write's index is the
      // signed sequence that the sealed record carries.
      (file ? index < 1 : index !== 0)
    )
      return;
    heard(source, author);
    const v =
      f.head === current.head
        ? current
        : !file && (await messageView(f.epoch, f.head));
    const roster = v ? [...v.members, ...(v.paused ?? [])] : [];
    if (!v || view !== current || !roster.some((m) => m.identity === self))
      return;
    const session = await envelopes();
    if (!session || view !== current) return;
    const parts = readSealed(f, roster.length);
    if (parts.body.length > groupFrameBudget(roster.length))
      throw Error("Oversized group envelope.");
    if (
      self === current.host &&
      source === author &&
      Array.isArray(f.targets) &&
      f.targets.length <= roster.length
    ) {
      // The coordinator forwards the sealed body and the one capsule each
      // target can open. It needs no plaintext and opens only its own.
      const targets = [...new Set(f.targets)].filter(
        (id): id is string =>
          typeof id === "string" &&
          id !== source &&
          id !== self &&
          !!member(id) &&
          roster.some((m) => m.identity === id) &&
          online(id),
      );
      void Promise.allSettled(
        targets.map(async (to) => {
          const frame = forwardedFrame(
            f,
            parts,
            (await session.digest(to)).hex,
          );
          if (frame && !closed && view === current) return route(to, frame);
        }),
      );
    }
    const capsule = parts.capsules.get(session.self.hex);
    if (!capsule) return;
    // "unknown": this tab reloaded or reset after the author drew its
    // prekey. A capsule or body that fails to open after a pair reset, or
    // one damaged on the way, gets the same answer: ask for a fresh envelope.
    const plain = await session
      .open(author, envelope, capsule, index, parts.body)
      .catch(() => "unknown" as const);
    if (closed || view !== current) return;
    if (plain === "unknown") {
      void session.askReseal(author, envelope).catch(() => {});
      return;
    }
    let payload: unknown, bytes: Uint8Array<ArrayBuffer> | undefined;
    if (file) {
      ({ signed: payload, bytes } = readSignedWrite(plain));
      if (bytes.length > sdk.MAX_ROOM_FILE_WRITE)
        throw Error("Oversized room file write.");
    } else payload = readSignedText(plain);
    const signed = await verifyRollingText(v, payload, self, bytes);
    if (
      closed ||
      current !== view ||
      !member(signed.from) ||
      signed.from !== author ||
      (file && BigInt(signed.n) !== BigInt(index))
    )
      return;
    const w = received.get(signed.from) ?? new RollingTextWindow();
    received.set(signed.from, w);
    const signal = bytes ? lifetime.signal : epoch.signal;
    if (!bytes) {
      const key = signed.from + "/" + signed.n;
      let applying = receivingTexts.get(key);
      if (!applying) {
        // Texts after this one now wait for it for as long as it takes.
        textOrder.arrived(signed.from, signed.n);
        applying = (async () => {
          const path = ["received-text", signed.from, signed.n];
          const prior = storage
            ? await storage.get<string>(path)
            : volatileTexts.get(key);
          if (prior) {
            textOrder.shown(signed.from, signed.n);
            return prior;
          }
          // Show a sender's texts in the order it signed them. A text this
          // tab showed before a reload no longer needs waiting for.
          if (!textOrder.passed(signed.from, signed.after)) {
            const shown = storage
              ? await storage.get<string>([
                  "received-text",
                  signed.from,
                  signed.after,
                ])
              : volatileTexts.get(signed.from + "/" + signed.after);
            if (shown) textOrder.shown(signed.from, signed.after);
          }
          await textOrder.wait(signed.from, signed.after, signal);
          signal.throwIfAborted();
          await options.onMessage?.({
            from: signed.from,
            text: signed.text,
            id: signed.id,
          });
          if (storage) await storage.put(path, signed.id);
          else volatileTexts.set(key, signed.id);
          textOrder.shown(signed.from, signed.n);
          return signed.id;
        })()
          .catch((e: unknown) => {
            textOrder.abandoned(signed.from, signed.n);
            throw e;
          })
          .finally(() => receivingTexts.delete(key));
        receivingTexts.set(key, applying);
      }
      // Show and acknowledge off the link's read loop: this text may wait
      // for the one it follows, which can arrive next on this same link.
      void applying
        .then((id) => {
          if (id === signed.id && !closed && view === current)
            acknowledge(v, current, signed);
        })
        .catch(() => {});
      return;
    }
    let applied: boolean;
    try {
      applied = await w.deliver(signed, async () => {
        signal.throwIfAborted();
        const previous = fileWrites.get(signed.from) ?? Promise.resolve();
        const task = previous
          .catch(() => {})
          .then(() =>
            applyFile(
              signed.from,
              signed.text,
              verifiedFileDigest(signed)!,
              bytes,
            ),
          );
        fileWrites.set(signed.from, task);
        try {
          await task;
        } finally {
          if (fileWrites.get(signed.from) === task)
            fileWrites.delete(signed.from);
        }
      });
    } catch {
      if (view === current && readers.get(signed.from)?.id === signed.text)
        forgetFile(signed.from);
      return;
    }
    if (!applied || closed || view !== current) return;
    acknowledge(v, current, signed);
  }
  /** Send this member's signed receipt for a delivered record. */
  function acknowledge(
    v: RollingView,
    current: RollingView,
    signed: RollingText,
  ) {
    // A retry of a delivered record gets the receipt already signed for it.
    // Slow signers (SLH-DSA takes seconds) would otherwise sign every retry.
    const signedReceipt = sentReceipts.get(signed.from + "/" + signed.id);
    if (signedReceipt) {
      const to = sendPath(signed.from);
      if (to)
        void route(to, {
          kind: "group-receipt",
          head: v.head,
          payload: signedReceipt,
        }).catch(() => {});
      return;
    }
    // A slow signature must not block reading the next membership certificate
    // on this edge. Limit outstanding work to the existing replay window per sender.
    const queued = signingReceipts.get(signed.from) ?? new Set<string>();
    if (
      queued.has(signed.id) ||
      queued.size >= Number(PRIVATE_GROUP_RECEIVE_WIDTH)
    )
      return;
    signingReceipts.set(signed.from, queued);
    queued.add(signed.id);
    void signRollingReceipt(v, signer, signed, current)
      .then((receipt) => {
        sentReceipts.set(signed.from + "/" + signed.id, receipt);
        if (sentReceipts.size > 512)
          sentReceipts.delete(sentReceipts.keys().next().value!);
        const to = sendPath(signed.from);
        if (!closed && view === current && to)
          return route(to, {
            kind: "group-receipt",
            head: v.head,
            payload: receipt,
          });
        return undefined;
      })
      .catch(() => {})
      .finally(() => {
        queued.delete(signed.id);
        if (!queued.size) signingReceipts.delete(signed.from);
      });
  }
  async function onReceipt(source: string, f: DynamicFrame) {
    const current = view;
    if (!current || !localMember()) return;
    const raw = f.payload as RollingReceipt;
    if (!raw || !isGroupIdentity(raw.from) || !isGroupIdentity(raw.to)) return;
    if (!member(raw.from) || !member(raw.to)) return;
    const job = raw.to === self ? outbox.get(raw.id) : undefined;
    if (raw.to === self && !job && !pending.has(raw.id)) return;
    const v = await messageView(raw.epoch, f.head);
    if (!v || current !== view) return;
    if (job) {
      if (
        !job.waiting.has(raw.from) ||
        (source !== raw.from && source !== current.host)
      )
        return;
      await verifyRollingReceipt(v, raw, job.signed, raw.from);
      if (view !== current || !job.waiting.delete(raw.from)) return;
      job.confirmations?.get(raw.from)?.resolve(true);
      report.record("first-ack");
      if (!job.waiting.size) outbox.delete(job.signed.id);
      await saveText(job);
      changed();
      // A confirmed text frees a place in this recipient's window.
      scheduleTexts();
      return;
    }
    if (raw.to === self) {
      const record = pending.get(raw.id);
      const wait = record?.members.get(raw.from);
      if (!wait || !record || (source !== raw.from && source !== current.host))
        return;
      await verifyRollingReceipt(v, raw, record.text, raw.from);
      if (view === current) {
        record.members.delete(raw.from);
        report.record("first-ack");
        record.confirmed?.(raw.from);
        wait.resolve(true);
      }
      return;
    }
    if (current.host !== self || source !== raw.from || !online(raw.to)) return;
    const receipt = await inspectRollingReceipt(v, raw);
    if (view === current)
      void route(receipt.to, {
        kind: "group-receipt",
        head: v.head,
        payload: receipt,
      }).catch(() => {});
  }
  /** Send one sealed envelope: each direct recipient gets the body and its
   * own capsule; the coordinator gets the body, the capsules of the members
   * it forwards to (and its own when it is a recipient), and their names. */
  async function dispatchSealed(
    v: RollingView,
    kind: "group-text" | "group-file",
    text: RollingText,
    sealed: SealedText,
    index: number,
    targets: string[],
    throughHost = false,
    audience?: ReadonlySet<string>,
  ) {
    const session = await envelopes();
    if (!session) return;
    const direct: string[] = [],
      relayed: string[] = [];
    for (const id of targets) {
      if (
        id !== v.host &&
        v.host !== self &&
        (!online(id) ||
          viaHostOnly(id) ||
          (throughHost && online(v.host) && viaCoordinator.has(id)))
      ) {
        if (!audience || audience.has(v.host)) relayed.push(id);
        else if (online(id)) direct.push(id);
      } else direct.push(id);
    }
    if (relayed.length && !direct.includes(v.host)) direct.push(v.host);
    const header = {
      kind,
      head: text.head,
      epoch: text.epoch,
      author: self,
      envelope: sealed.envelope,
      index,
    };
    await Promise.allSettled(
      direct.map(async (id) => {
        const forwarding = id === v.host ? relayed : [];
        const frame = await sealedFrame(
          (member) => session.digest(member),
          header,
          sealed,
          [...(targets.includes(id) ? [id] : []), ...forwarding],
          forwarding,
        );
        if (frame) return route(id, frame);
      }),
    );
  }
  /** Seal a queued text for the recipients that have none yet, then send. A
   * recipient without this tab's share of its prekeys waits in the outbox. */
  async function sendText(
    v: RollingView,
    job: QueuedText,
    targets: string[],
    throughHost: boolean,
  ) {
    const session = await envelopes();
    if (!session) return;
    const sealed = (job.sealed ??= new Map());
    const missing = targets.filter((id) => !sealed.has(id));
    if (missing.length) {
      const { key } = await session.seal(missing, epoch.signal);
      if (key)
        try {
          const envelope: SealedText = {
            envelope: key.envelope,
            body: (await key.key.seal(
              0,
              packSignedText(job.signed),
            )) as Uint8Array<ArrayBuffer>,
            capsules: key.capsules,
          };
          for (const id of key.recipients) sealed.set(id, envelope);
        } finally {
          key.key.wipe();
        }
    }
    if (outbox.get(job.signed.id) !== job || view !== v || closed) return;
    const groups = new Map<SealedText, string[]>();
    const sentAt = (job.sentAt ??= new Map());
    for (const id of targets) {
      const envelope = sealed.get(id);
      if (!envelope) continue;
      groups.set(envelope, [...(groups.get(envelope) ?? []), id]);
      sentAt.set(id, Date.now());
    }
    await Promise.allSettled(
      [...groups].map(([envelope, ids]) =>
        dispatchSealed(
          v,
          "group-text",
          job.signed,
          envelope,
          0,
          ids,
          throughHost,
          job.audience,
        ),
      ),
    );
  }
  function saveText(job: QueuedText) {
    return job.waiting.size
      ? storage?.put(["text-outbox", job.signed.id], {
          signed: job.signed,
          waiting: [...job.waiting],
        })
      : storage?.drop("text-outbox", job.signed.id);
  }
  function scheduleTexts(delay = 0) {
    if (closed || !outbox.size || (delay && outboxTimer !== undefined)) return;
    clearTimeout(outboxTimer);
    outboxTimer = setTimeout(() => {
      outboxTimer = undefined;
      void flushTexts().catch((e) =>
        error(
          e instanceof Error
            ? e.message
            : "The queued message could not be sent.",
        ),
      );
    }, delay);
  }
  async function flushTexts() {
    if (closed || !view || !localMember() || checkingReturnHead) return;
    const current = view;
    // Each recipient has up to TEXT_WINDOW of the oldest texts it still
    // waits for in flight. A text in flight is resent only after RESEND_MS.
    const slots = new Map<string, number>();
    const now = Date.now();
    for (const job of outbox.values()) {
      if (view !== current || closed) return;
      let removed = false;
      const targets: string[] = [];
      for (const id of job.waiting) {
        if (!member(id)) {
          if (current.paused?.some((m) => m.identity === id)) continue;
          job.waiting.delete(id);
          job.confirmations?.get(id)?.resolve(false);
          removed = true;
          continue;
        }
        const used = slots.get(id) ?? 0;
        if (used >= TEXT_WINDOW) continue;
        slots.set(id, used + 1);
        const path = pathTo(id);
        if (
          path &&
          job.audience.has(path) &&
          now - (job.sentAt?.get(id) ?? 0) >= RESEND_MS
        )
          targets.push(id);
      }
      if (removed) {
        if (!job.waiting.size) outbox.delete(job.signed.id);
        await saveText(job);
        changed();
      }
      if (!targets.length) continue;
      if (sendingTexts.has(job.signed.id)) {
        // Still sealing or sending to others: come back for these targets
        // as soon as it is done, not at the next resend.
        flushAgain = true;
        continue;
      }
      sendingTexts.add(job.signed.id);
      const through = firstChat;
      firstChat = false;
      void sendText(current, job, targets, through)
        .catch(() => {})
        .finally(() => {
          sendingTexts.delete(job.signed.id);
          if (flushAgain) {
            flushAgain = false;
            scheduleTexts();
          }
        });
    }
    if (slots.size && [...slots.keys()].some((id) => pathTo(id)))
      scheduleTexts(RESEND_MS);
  }
  function recipients() {
    live();
    const state = snapshot();
    if (!view || !state.canSend)
      throw Error("Wait for the other group members to become reachable.");
    return { view, targets: state.reachable };
  }
  class UnconfirmedDelivery extends Error {}
  /** Sign one file write and seal it under each target's file key. The
   * write's sequence is its content index, so a retry that signs again never
   * reuses a nonce under the same key. */
  async function broadcast(
    room: ReturnType<typeof recipients>,
    text: string,
    signal: AbortSignal,
    bytes: Uint8Array<ArrayBuffer>,
    fileDelivery: {
      audience: ReadonlySet<string>;
      keys: ReadonlyMap<string, EnvelopeKey>;
      confirmed?: (id: string) => void;
    },
  ) {
    signal.throwIfAborted();
    const n = await reserveSequence();
    if (BigInt(n) > BigInt(Number.MAX_SAFE_INTEGER))
      throw Error("This tab used up its group sequence numbers.");
    const index = Number(n);
    const signed = await signRollingText(room.view, signer, n, text, bytes);
    signal.throwIfAborted();
    const plain = packSignedWrite(signed, bytes);
    const byKey = new Map<EnvelopeKey, string[]>();
    for (const id of room.targets) {
      const key = fileDelivery.keys.get(id);
      if (!key) throw Error("A file recipient has no sealed key.");
      byKey.set(key, [...(byKey.get(key) ?? []), id]);
    }
    const sealed = await Promise.all(
      [...byKey].map(async ([key, ids]) => ({
        ids,
        envelope: {
          envelope: key.envelope,
          body: (await key.key.seal(index, plain)) as Uint8Array<ArrayBuffer>,
          capsules: key.capsules,
        },
      })),
    );
    signal.throwIfAborted();
    const dispatch = (targets: string[], throughHost: boolean) =>
      Promise.allSettled(
        sealed.map(({ ids, envelope }) => {
          const chosen = ids.filter((id) => targets.includes(id));
          return chosen.length
            ? dispatchSealed(
                room.view,
                "group-file",
                signed,
                envelope,
                index,
                chosen,
                throughHost,
                fileDelivery.audience,
              )
            : undefined;
        }),
      );
    const members = new Map(
      room.targets.map((id) => [id, deferred<boolean>()]),
    );
    const all = Promise.all([...members.values()].map((wait) => wait.promise));
    const stop = () => {
      for (const wait of members.values()) wait.resolve(false);
    };
    pending.set(signed.id, {
      text: signed,
      members,
      confirmed: fileDelivery.confirmed,
    });
    signal.addEventListener("abort", stop, { once: true });
    let retry: ReturnType<typeof setTimeout> | undefined;
    const timer = setTimeout(stop, 10_000);
    try {
      void dispatch(room.targets, false).then(() => {
        if (!pending.has(signed.id) || !members.size || signal.aborted) return;
        // Keep an idle backup ready: the retry may use the coordinator.
        retry = setTimeout(() => {
          if (members.size && !signal.aborted)
            void dispatch([...members.keys()], true);
        }, 2500);
      });
      const confirmed = await all;
      signal.throwIfAborted();
      if (confirmed.some((ok) => !ok))
        throw new UnconfirmedDelivery(
          "Delivery was not confirmed by every member.",
        );
    } finally {
      clearTimeout(timer);
      clearTimeout(retry);
      pending.delete(signed.id);
      signal.removeEventListener("abort", stop);
    }
  }
  type Outgoing = {
    id: string;
    audience: string[];
    prepared: boolean;
    count: number;
    next: number;
    cursors?: Record<string, number>;
  };
  async function deliverFile(
    job: Outgoing,
    file: File,
    signal: AbortSignal,
    confirmed: (bytes: number) => void,
    saved = false,
  ) {
    if (sendingFile) throw Error("Wait for the current attachment to finish.");
    sendingFile = true;
    const active = AbortSignal.any([signal, lifetime.signal]),
      audience = new Set(job.audience);
    // When durable browser storage is unavailable, the tab owns these Blobs
    // until the last intended recipient acknowledges each write.
    const parts = new Map<number, { data: Blob; sentSize: number }>();
    // One content key per file for each group of recipients sealed together.
    // A reload, a re-seal request or a reset pool drops a recipient's entry.
    const keys = new Map<string, EnvelopeKey>(),
      owned = new Set<EnvelopeKey>();
    fileKeys = keys;
    let cancelling: Promise<unknown> | undefined;
    try {
      if (storage && !saved)
        await storage.saveFile(
          ["outgoing", "source", job.id],
          file,
          [["outgoing", "state"], job],
          active,
        );
      if (!job.prepared) {
        const codec = await files();
        job.count = 0;
        for await (const part of codec.encode(file, active)) {
          if (storage)
            await storage.put(["outgoing", "parts", job.count], part);
          else
            parts.set(job.count, {
              data: new Blob([part.bytes]),
              sentSize: part.sentSize,
            });
          job.count++;
        }
        job.prepared = true;
        if (storage) await storage.put(["outgoing", "state"], job);
      }
      // Older saved transfers only recorded writes acknowledged by everyone.
      const cursors = (job.cursors ??= Object.fromEntries(
        job.audience.map((id) => [id, job.next]),
      ));
      while (job.next < job.count) {
        active.throwIfAborted();
        const current = view;
        if (!current || !retainsSeat(self))
          throw Error("Your group membership ended.");
        for (const id of Object.keys(cursors))
          if (!retainsSeat(id)) delete cursors[id];
        const remaining = Object.entries(cursors);
        if (!remaining.length)
          throw Error("Everyone you were sending to has left.");
        if (remaining.every(([, n]) => n === job.count)) {
          job.next = job.count;
          confirmed(file.size);
          break;
        }
        const ready = remaining.filter(
          ([id, n]) =>
            n < job.count && member(id) && audience.has(pathTo(id) ?? ""),
        );
        if (!ready.length || checkingReturnHead || !localMember()) {
          fileWaiting = remaining
            .filter(([, n]) => n < job.count)
            .map(([id]) => id);
          changed();
          await until(connectivity.promise, active);
          continue;
        }
        if (fileWaiting.length) {
          fileWaiting = [];
          changed();
        }
        const offset = ready.reduce(
          (min, [, n]) => Math.min(min, n),
          job.count,
        );
        const targets = ready.filter(([, n]) => n === offset).map(([id]) => id);
        const missing = targets.filter((id) => !keys.has(id));
        if (missing.length) {
          const session = await envelopes();
          if (!session) throw Error("Your group membership ended.");
          const { key } = await session.seal(missing, active);
          if (key) {
            owned.add(key);
            for (const id of key.recipients) keys.set(id, key);
          }
        }
        const keyed = targets.filter((id) => keys.has(id));
        if (!keyed.length) {
          // These recipients have none of their prekeys here yet.
          fileWaiting = targets;
          changed();
          await until(
            Promise.race([
              connectivity.promise,
              stock.promise,
              new Promise((wake) => setTimeout(wake, 2500)),
            ]),
            active,
          );
          continue;
        }
        const inTab = parts.get(offset);
        const part = storage
          ? await storage.get<{
              bytes: Uint8Array<ArrayBuffer>;
              sentSize: number;
            }>(["outgoing", "parts", offset])
          : inTab && {
              bytes: new Uint8Array(await inTab.data.arrayBuffer()),
              sentSize: inTab.sentSize,
            };
        if (!part)
          throw Error("The browser lost the prepared file. Select it again.");
        const attempt = AbortSignal.any([active, epoch.signal]);
        try {
          await broadcast(
            { view: current, targets: keyed },
            job.id,
            attempt,
            part.bytes,
            {
              audience,
              keys,
              confirmed: (id) => {
                cursors[id] = offset + 1;
              },
            },
          );
        } catch (error) {
          active.throwIfAborted();
          if (!attempt.aborted && !(error instanceof UnconfirmedDelivery))
            throw error;
        }
        const next = Object.values(cursors).reduce(
          (min, n) => Math.min(min, n),
          job.count,
        );
        if (next > job.next) {
          for (let i = job.next; i < next; i++) parts.delete(i);
          job.next = next;
          if (next === offset + 1) confirmed(part.sentSize);
        }
        await storage?.put(["outgoing", "state"], job);
      }
      await storage?.drop("outgoing");
    } catch (cause) {
      if (!closed) {
        await storage?.drop("outgoing");
        if (view && localMember()) {
          const targets = job.audience.filter(
            (id) =>
              member(id) && audience.has(pathTo(id) ?? "") && keys.has(id),
          );
          if (targets.length)
            cancelling = broadcast(
              { view, targets },
              job.id,
              epoch.signal,
              new Uint8Array(),
              { audience, keys },
            ).catch(() => {});
        }
      }
      throw cause;
    } finally {
      sendingFile = false;
      fileWaiting = [];
      if (fileKeys === keys) fileKeys = undefined;
      const wipe = () => {
        for (const key of owned) key.key.wipe();
      };
      if (cancelling) void cancelling.finally(wipe);
      else wipe();
      changed();
    }
  }
  function close() {
    if (closed) return;
    closed = true;
    lifetime.abort(Error("The group closed."));
    roomRecovery?.abort();
    lossChecks.reset();
    election.reset();
    clearTimeout(admissionTimer);
    clearTimeout(electionTimer);
    clearTimeout(removalTimer);
    clearTimeout(directoryTimer);
    clearTimeout(outboxTimer);
    clearTimeout(tipTimer);
    for (const a of attempts.values()) clearTimeout(a.timer);
    for (const t of retryTimers.values()) clearTimeout(t);
    clearTimeout(trimTimer);
    for (const edge of syncing.keys()) clearSync(edge);
    stopDeliveries();
    sponsor?.done.resolve(false);
    sponsor?.edge.close();
    for (const edge of edges.values()) edge.close();
    edges.clear();
    clearTimeout(advertTimer);
    clearTimeout(rotateTimer);
    keeper?.close();
    doorDirectory?.close();
    for (const link of doorLinks.values()) link.cancel();
    doorLinks.clear();
    void envelopeSession?.then((session) => session.destroy()).catch(() => {});
    wipeGroupIdentity(identity);
    changed();
  }
  if (saved && storage && view) {
    const last = BigInt(
      (await storage.get<string>(["sender-sequence"])) ?? "0",
    );
    if (last > sequence) sequence = last;
    for (const record of await storage.list<{
      signed: RollingText;
      waiting: string[];
    }>("text-outbox")) {
      // A saved text that no longer verifies costs the member that text,
      // never its group. This tab's own texts from before `after` are
      // signed again in the current format and keep their ids.
      let signed: RollingText | undefined,
        original: RollingView | undefined,
        resigned = false;
      try {
        original = await messageView(record.signed.epoch, record.signed.head);
        if (original && record.signed.from === self)
          signed = await verifyRollingText(original, record.signed).catch(
            (cause: unknown) => {
              if (record.signed && !("after" in record.signed)) {
                resigned = true;
                return resignRollingText(original!, signer, record.signed);
              }
              throw cause;
            },
          );
      } catch (cause) {
        console.warn(
          "Dropped a saved group text that no longer verifies.",
          cause,
        );
      }
      if (!signed || !original) {
        await storage
          .drop("text-outbox", String(record.signed?.id ?? ""))
          .catch(() => {});
        continue;
      }
      const audience = new Set(
        [...original.members, ...(original.paused ?? [])]
          .map((m) => m.identity)
          .filter((id) => id !== self),
      );
      const waiting = new Set(
        record.waiting.filter(
          (id) =>
            audience.has(id) &&
            (member(id) || view?.paused?.some((m) => m.identity === id)),
        ),
      );
      if (waiting.size) {
        const job = { signed, audience, waiting };
        outbox.set(signed.id, job);
        if (resigned) await Promise.resolve(saveText(job)).catch(() => {});
      }
      if (BigInt(signed.n) > sequence) sequence = BigInt(signed.n);
      if (
        waiting.size &&
        BigInt(signed.n) >
          BigInt((lastQueued && outbox.get(lastQueued)?.signed.n) ?? "0")
      )
        lastQueued = signed.id;
    }
  }
  changed();
  void announceOptions();
  async function prepareHandoff(signal: AbortSignal) {
    if (!allowDirect || !view || view.members.length < 2) return;
    const preparing = view;
    const timeout = AbortSignal.timeout(ROLLING_PROBE_TTL_MS);
    const active = AbortSignal.any([signal, timeout, lifetime.signal]);
    while (view === preparing && !snapshot().standbyReady && !active.aborted)
      await until(connectivity.promise, active).catch(() => {
        signal.throwIfAborted();
        lifetime.signal.throwIfAborted();
      });
  }
  const api: DynamicGroup = {
    verifyIntroducers: options.verifyIntroducers,
    async lookupAfterIntroduction(stores, signal) {
      if (options.confirmIntroducedLookup) {
        const urls = await options.confirmIntroducedLookup(stores, signal);
        signal.throwIfAborted();
        if (closed) throw Error("The group has closed.");
        lookupUrls.splice(0, lookupUrls.length, ...urls);
      }
      return lookupUrls;
    },
    prepareHandoff,
    async waitForAdmission(invite, signal) {
      const active = AbortSignal.any([signal, lifetime.signal]);
      for (;;) {
        active.throwIfAborted();
        if (
          invite.groupId !== groupId ||
          (view && view.anchor !== invite.anchor)
        )
          throw Error("The admission belongs to another group.");
        if (admittedInviteId === invite.id && localMember()) return;
        if (
          guestInvite?.id !== invite.id ||
          guestInvite.anchor !== invite.anchor
        )
          throw Error("This invitation has no verified membership.");
        await until(connectivity.promise, active);
      }
    },
    contact,
    groupId,
    async signInvitationLookup(entry) {
      if (!options.lookupPolicy) return;
      if (
        !view ||
        self !== view.host ||
        entry.coordinator !== self ||
        entry.groupId !== groupId ||
        (entry.authority &&
          (entry.authority.anchor !== view.anchor ||
            entry.authority.parent !== view.head))
      )
        throw Error("The group changed while signing the lookup policy.");
      const { groupLookupBinding, groupEntryLink } =
        await import("./groupIntroduction");
      const { MAX_BLIND_GROUP_CODE } =
        await import("./privateGroupInviteRoute");
      const { signRoomLookup } = await import("./roomLookupAuthority");
      const authority = entry.authority;
      const signed = await signRoomLookup(
        signer,
        groupLookupBinding(entry),
        options.lookupPolicy,
        (lookup) =>
          groupEntryLink(
            authority
              ? { ...entry, authority: { ...authority, lookup } }
              : { ...entry, lookup },
          ).length,
        MAX_BLIND_GROUP_CODE,
      );
      if (signed) (authority ?? entry).lookup = signed;
    },
    invitationOrigin() {
      if (
        !view ||
        (!view.invitation &&
          !view.members.every(
            (member) =>
              member.identity === self ||
              edges.get(member.identity)?.supportsTransferableInvites,
          ))
      )
        return;
      return { anchor: view.anchor, head: view.head };
    },
    activeIntroduction() {
      if (!view?.invitation || view.host !== self || !localMember()) return;
      return contacts.get(view.invitation);
    },
    async setIntroduction(contact) {
      live();
      const before = view;
      if (!before || before.host !== self || !snapshot().canInvite)
        throw Error("The group must be able to confirm the invitation.");
      const { introductionCommitment } = await import("./groupIntroduction");
      const ticket = contact ? await introductionCommitment(contact) : null;
      if (
        contact &&
        ticket &&
        !(await rememberIntroduction(contact, ticket, before, true))
      )
        throw Error("The group changed while preparing the invitation.");
      if (view !== before)
        throw Error("The group changed while preparing the invitation.");
      const proposal = rollingInvitation(
        before,
        ticket,
        !!ticket && contacts.get(ticket)?.entry.expires === 0,
      );
      const waiting = AbortSignal.any([
        lifetime.signal,
        AbortSignal.timeout(45_000),
      ]);
      await begin(proposal);
      while (!closed && view === before) {
        if (poll?.proposal.parent !== before.head)
          throw Error("The invitation could not be certified.");
        await until(connectivity.promise, waiting);
      }
      if (!view || closed || (view.invitation ?? null) !== ticket)
        throw Error("The group did not confirm the invitation change.");
      if (ticket && allowDirect && view.members.length > 1) {
        // Form a spare path before showing a new link. A group that explicitly
        // limits its peer links can still use the current coordinator.
        await prepareHandoff(lifetime.signal);
        if (closed || view.invitation !== ticket || view.host !== self)
          throw Error(
            "The group changed before the invitation was ready to share.",
          );
      }
    },
    checkpoint() {
      if (closed || leaveToken || !view || !chain || !localMember()) return;
      return {
        version: ROLLING_VERSION,
        groupId,
        contact,
        chain,
        vote: voteCheckpoint(signer, view),
        sequence: String(sequence),
        firstChatPending: firstChat,
        received: [...received].map(([id, w]) => [id, w.checkpoint()]),
        recoveryLinks: [...recoveryLinks],
        ...(recoveryContact && { roomRecovery: recoveryContact }),
        doorOperators: doorOperators.checkpoint(),
        ...(doorSecrets() && {
          door: {
            epoch: doorSecrets()!.epoch,
            name: doorSecrets()!.name,
            words: doorSecrets()!.words,
            ...(doorSecrets()!.seed && { seed: doorSecrets()!.seed }),
          },
        }),
        ...(view.invitation && {
          introduction: contacts.get(view.invitation)?.contact,
        }),
      };
    },
    async resumeFile(signal, confirmed) {
      const record = await storage?.get<Outgoing & { file?: File }>([
        "outgoing",
        "state",
      ]);
      if (!storage || !record) return;
      const { file: original, ...job } = record;
      const file =
        original ?? (await storage.readFile(["outgoing", "source", job.id]));
      await deliverFile(job, file, signal, confirmed, !original);
      return file;
    },
    reconnect() {
      if (
        !options.recovery ||
        !view ||
        closed ||
        leaveToken ||
        (!localMember() && !view.paused?.some((m) => same(m, contact))) ||
        view.members.length + (view.paused?.length ?? 0) < 2 ||
        roomRecovery ||
        snapshot().connected.length
      )
        return;
      const restored = returningFromCheckpoint;
      returningFromCheckpoint = false;
      const opening = view.invitation && contacts.get(view.invitation)?.entry;
      if (
        view.host === self &&
        !(restored && view.reusableInvitation && opening)
      ) {
        syncRecoveryListener();
        return;
      }
      const controller = new AbortController();
      roomRecovery = controller;
      const host = view.host;
      void (async () => {
        const { enterGroup, recoveryOpeningAllowed } =
          await import("./groupIntroduction");
        if (controller.signal.aborted || snapshot().connected.length) return;
        // A verified, reusable invitation follows certified coordinator changes.
        // A former coordinator can use it once on restore, just like another
        // isolated member. A running coordinator still listens for guest claims.
        const shared =
          opening && recoveryOpeningAllowed(opening, options.recoveryOperators)
            ? opening
            : undefined;
        const returningEntry =
          shared ??
          (recoveryContact?.coordinator === host &&
          recoveryContact.anchor === view?.anchor &&
          recoveryContact.route === "members"
            ? privateRecoveryEntry(recoveryContact)
            : undefined);
        if (returningEntry) {
          await enterGroup({
            entry: returningEntry,
            group: api,
            host: false,
            lookup: Boolean(options.useStun),
            lookupUrls,
            roomReturn: true,
            membersOnly: !shared,
            signal: AbortSignal.any([
              lifetime.signal,
              controller.signal,
              AbortSignal.timeout(recoveryGrace),
            ]),
          });
        } else if (self !== host && recoveryLinks.has(host)) {
          await recoverCoordinator(host, controller.signal);
        }
      })()
        .catch(() => {})
        .finally(() => {
          if (roomRecovery === controller) roomRecovery = undefined;
          if (!closed && !leaveToken && !snapshot().connected.length)
            error(
              "The room couldn’t restore your place. Ask a member for a new invitation.",
            );
        });
    },
    async createInvite(target, ticket, handCarried = true, roomReturn, via) {
      live();
      const door =
        via?.door !== undefined &&
        view?.door?.state === "on" &&
        view.door.epoch === via.door
          ? via.door
          : undefined;
      if (via?.door !== undefined && door === undefined)
        throw new Error("The room's door is not open.");
      const acceptsReturn = !!(
        roomReturn &&
        !checkingReturnHead &&
        options.recovery &&
        view &&
        view.host === self &&
        (roomReturn === "members-only"
          ? recoveryContact?.coordinator === self &&
            recoveryContact.route === "members" &&
            !view.reusableInvitation
          : view.reusableInvitation &&
            view.invitation &&
            ticket === view.invitation) &&
        localMember() &&
        !leaveToken &&
        !sponsor &&
        !poll
      );
      const canAdd = snapshot().canInvite;
      if (
        !view ||
        (!target &&
          !acceptsReturn &&
          door === undefined &&
          ticket !== view.invitation) ||
        (target
          ? !localMember() ||
            !member(target) ||
            online(target) ||
            sponsor ||
            leaveToken
          : !canAdd && !acceptsReturn)
      )
        throw new Error("Only the room’s current host can invite someone.");
      const id = newDynamicGroupId(),
        expiresAt = deadline(),
        edge = make(true, view.anchor),
        head = view.head;
      if (target) recoveryEdges.add(edge);
      const active: Sponsor = {
        target,
        acceptsReturn,
        returnOnly: roomReturn === "members-only" || (!canAdd && !target),
        id,
        expiresAt,
        edge,
        head,
        done: deferred<boolean>(),
        voted: false,
        accepting: false,
        ...(door !== undefined && !target && { door }),
      };
      sponsor = active;
      admissionTimer = setTimeout(() => {
        if (active === sponsor && !active.voted) {
          finishInvite(false);
          edge.close("The invitation expired.");
        }
      }, expiresAt - Date.now());
      changed();
      try {
        const description = await edge.description("offer");
        if (sponsor !== active || view.head !== head)
          throw new Error("The invitation changed.");
        const invitation: DynamicGroupInvite = {
          version: ROLLING_VERSION,
          groupId,
          id,
          expiresAt,
          anchor: view.anchor,
          head,
          coordinator: contact,
          description,
        };
        const policy = options.carriedLookupPolicy ?? options.lookupPolicy;
        if (handCarried && policy) {
          const { rollingLookupBinding, rollingInviteLink } =
            await import("./rollingGroupInvite");
          const { MAX_EXTENDED_GROUP_CODE } =
            await import("./privateGroupInviteRoute");
          const { signRoomLookup } = await import("./roomLookupAuthority");
          invitation.lookup = await signRoomLookup(
            signer,
            rollingLookupBinding(invitation),
            policy,
            (lookup) => rollingInviteLink({ ...invitation, lookup }).length,
            MAX_EXTENDED_GROUP_CODE,
          );
        }
        return invitation;
      } catch (e) {
        if (sponsor === active) finishInvite(false);
        edge.close();
        throw e;
      }
    },
    async answerInvite(invite, trusted, ticket, returning = false) {
      live();
      const issuer = rollingMember(trusted);
      if (
        guestInvite ||
        (view &&
          ((!localMember() && !view.paused?.some((m) => same(m, contact))) ||
            view.anchor !== invite.anchor ||
            !member(issuer.identity) ||
            !same(member(issuer.identity)!, issuer) ||
            online(issuer.identity)))
      )
        throw new Error(
          "This invitation cannot reconnect the certified member.",
        );
      if (
        invite.version !== ROLLING_VERSION ||
        invite.groupId !== groupId ||
        !validRollingRoomId(invite.id) ||
        !isRollingDigest(invite.anchor) ||
        !isRollingDigest(invite.head) ||
        !same(rollingMember(invite.coordinator), issuer) ||
        issuer.identity === self ||
        fingerprint(invite.description, "offer") !== issuer.fingerprint
      )
        throw new Error("This invitation does not match the room’s host.");
      const expiresAt = deadline(invite.expiresAt),
        edge = make(false, invite.anchor);
      if (returning) {
        recoveryEdges.add(edge);
        returnOffers.set(edge, invite);
      }
      if (!view) {
        guestInvite = { ...invite };
        guestTicket = ticket;
      }
      edges.set(issuer.identity, edge);
      changed();
      if (!view)
        admissionTimer = setTimeout(() => {
          if (!localMember()) {
            edge.close("The invitation expired.");
            error("This invitation expired.");
          }
        }, expiresAt - Date.now());
      try {
        await edge.accept(issuer, invite.description, "offer");
        const description = await edge.description("answer");
        edge.start();
        return {
          version: ROLLING_VERSION,
          groupId,
          id: invite.id,
          member: contact,
          description,
        };
      } catch (e) {
        clearTimeout(admissionTimer);
        guestInvite = undefined;
        edge.close();
        changed();
        throw e;
      }
    },
    async acceptAnswer(reply, trusted, returning = false) {
      live();
      const active = sponsor,
        m = rollingMember(trusted),
        paused = view?.paused?.find((seat) => same(seat, m));
      if (
        !active ||
        active.accepting ||
        !view ||
        reply.version !== ROLLING_VERSION ||
        reply.groupId !== groupId ||
        reply.id !== active.id ||
        Date.now() >= active.expiresAt ||
        active.head !== view.head ||
        !same(rollingMember(reply.member), m) ||
        (returning && !active.acceptsReturn) ||
        (!returning && active.returnOnly) ||
        (active.target || returning
          ? (active.target !== undefined && active.target !== m.identity) ||
            (!paused &&
              (!member(m.identity) || !same(member(m.identity)!, m))) ||
            online(m.identity)
          : member(m.identity) ||
            view.members.some((p) => p.fingerprint === m.fingerprint)) ||
        fingerprint(reply.description, "answer") !== m.fingerprint
      )
        throw new Error(
          "This reply does not match the outstanding invitation and trusted contact.",
        );
      active.accepting = true;
      if (returning && !paused) active.target = m.identity;
      edges.set(m.identity, active.edge);
      try {
        await active.edge.accept(m, reply.description, "answer");
        active.edge.start();
        const timer = setTimeout(() => {
          if (active === sponsor) {
            active.done.resolve(false);
            if (!active.voted) {
              finishInvite(false);
              active.edge.close("Admission timed out.");
            }
          }
        }, 45_000);
        try {
          if (!(await active.done.promise))
            throw new Error("The new membership was not confirmed.");
        } finally {
          clearTimeout(timer);
        }
      } catch (e) {
        if (sponsor === active && !active.voted) {
          finishInvite(false);
          active.edge.close();
        }
        throw e;
      }
    },
    cancelInvite(id) {
      if (!sponsor || (id && sponsor.id !== id)) return;
      if (sponsor.voted)
        throw new Error("An admission vote is already signed.");
      const edge = sponsor.edge;
      finishInvite(false);
      edge.close();
    },
    retryLinks() {
      live();
      retryCounts.clear();
      electionTries = 0;
      removalTries = 0;
      unavailableElection = false;
      reconcile();
      scheduleElection();
      scheduleRemoval();
      changed();
    },
    async send(text, queued) {
      const room = recipients();
      if (
        !text ||
        text.length > ROLLING_TEXT_BYTES ||
        encoder.encode(text).length > ROLLING_TEXT_BYTES
      )
        throw Error("Choose a shorter nonempty text.");
      const confirmations = queued
        ? undefined
        : new Map(room.targets.map((id) => [id, deferred<boolean>()]));
      await senderQueue.send(async () => {
        if (room.view !== view || closed)
          throw Error("The group changed before the message was queued.");
        const audience = new Set(
          [...room.view.members, ...(room.view.paused ?? [])]
            .map((m) => m.identity)
            .filter((id) => id !== self),
        );
        // Follow the previous text while it is still in flight to someone
        // and every recipient of this one is a recipient of it too. Once all
        // have confirmed it, each has shown it and there is nothing to order.
        const prior = lastQueued && outbox.get(lastQueued);
        const after =
          prior && [...audience].every((id) => prior.audience.has(id))
            ? prior.signed.n
            : "0";
        const signed = await signRollingText(
          room.view,
          signer,
          await reserveSequence(),
          text,
          undefined,
          after,
        );
        if (room.view !== view || closed)
          throw Error("The group changed before the message was queued.");
        const job = {
          signed,
          waiting: new Set(audience),
          audience,
          confirmations,
        };
        await saveText(job);
        outbox.set(signed.id, job);
        lastQueued = signed.id;
        queued?.(signed.id);
        changed();
        scheduleTexts();
      });
      if (confirmations) {
        try {
          const receipts = await until(
            Promise.all(
              [...confirmations.values()].map(({ promise }) => promise),
            ),
            AbortSignal.any([lifetime.signal, AbortSignal.timeout(10_000)]),
          );
          if (receipts.some((ok) => !ok))
            throw new UnconfirmedDelivery(
              "A recipient left before confirming delivery.",
            );
        } finally {
          for (const wait of confirmations.values()) wait.resolve(false);
          confirmations.clear();
        }
      }
    },
    async sendFile(file, signal, confirmed) {
      const room = recipients();
      if (sendingFile)
        throw Error("Wait for the current attachment to finish.");
      if (
        room.targets.some(
          (id) =>
            !(
              (edges.get(id)?.supportsRoomFiles && online(id)) ||
              (edges.get(room.view.host)?.supportsRoomFiles &&
                filePeers.has(id))
            ),
        )
      )
        throw Error(
          "An older browser in this group needs to reopen the updated site before receiving files.",
        );
      await deliverFile(
        {
          id: newDynamicGroupId(),
          audience: [...room.view.members, ...(room.view.paused ?? [])]
            .map((m) => m.identity)
            .filter((id) => id !== self),
          prepared: false,
          count: 0,
          next: 0,
        },
        file,
        signal,
        confirmed,
      );
    },
    async setDoor(on) {
      live();
      const v = view;
      if (!v || !localMember() || checkingReturnHead || doorChanging)
        throw Error("Wait until the room is connected to change its door.");
      if (!options.door)
        throw Error("This room was opened without a door service.");
      doorChanging = true;
      changed();
      try {
        if (!on) {
          if (v.door?.state !== "on") return null;
          await proposeDoor(v, { state: "off" });
          return null;
        }
        const fresh = await sdk.createOneRoomDoor();
        const key = await newDoorSigningKey();
        const fields = {
          state: "on" as const,
          locatorCommitment: fresh.locatorCommitment,
          doorKey: toBase64Url(key.publicKey),
          by: self,
        };
        if (view !== v) throw Error("The room changed. Try again.");
        const record = nextDoor(v, fields);
        pendingDoor = {
          words: { name: fresh.name, words: fresh.words, keys: fresh },
          key: { epoch: record.epoch, key, seed: await exportDoorKey(key) },
        };
        await proposeDoor(v, fields, await signDoorConsent(v, record, signer));
        return { name: fresh.name, words: fresh.words };
      } finally {
        doorChanging = false;
        changed();
      }
    },
    leave() {
      if (closed) return Promise.resolve();
      if (leaving) return leaving;
      leaveToken = newDynamicGroupId();
      roomRecovery?.abort();
      recoveryListener?.controller.abort();
      changed();
      const membership = view,
        members = [...edges].filter(([id, e]) => e.ready && !!member(id));
      let timer: ReturnType<typeof setTimeout>;
      leaving = (async () => {
        await keeper?.leave().catch(() => {});
        if (!membership || !localMember() || membership.members.length === 1) {
          close();
          return;
        }
        const nominee =
          self === membership.host ? availableSuccessor() : undefined;
        if (!members.length || (self === membership.host && !nominee))
          throw Error("No reachable member can confirm the handoff.");
        const notice = await signRollingLeave(membership, signer, nominee);
        signedLeaves.set(self, notice);
        const frame = {
          kind: "leave",
          head: membership.head,
          notice,
          token: leaveToken,
        };
        await Promise.allSettled(members.map(([, e]) => e.send(frame)));
        await Promise.race([
          leaveConfirmed.promise,
          new Promise<void>((_, reject) => {
            timer = setTimeout(
              () =>
                reject(
                  Error(
                    "The other members have not yet confirmed your departure.",
                  ),
                ),
              9000,
            );
          }),
        ]);
        close();
      })().finally(() => {
        clearTimeout(timer);
        leaving = undefined;
        if (!closed) changed();
      });
      return leaving;
    },
    close,
  };
  return api;
}
