import { supportsNativeRoomMedia } from "./nativeRoomCall";
import { randomBytes, sha512 } from "@p2party/crypto";
import { pickForRoom } from "@p2party/net";
import { AdmissionLanes } from "./admissionLanes";
import { DoorRefusals } from "./doorSession";
import { isRollingDigest } from "./rollingGroupProtocol";
import { connectionAttempt } from "./connectionTimeline";
import { canonicalIp, BASE64URL } from "@p2party/protocol";
import type { FileProgress } from "@p2party/session";
import {
  createOneRoomDoor,
  deriveOneRoomDoor,
  type OneRoomDoorKeys,
} from "./oneRoomKeys";
import { OfflineTextKeys, OFFLINE_TEXT_MS } from "./offlineText";
import { TEXT_BOARD_MAX_BYTES, type TextBoard } from "./textBoard";
import {
  TextCleanup,
  TextInbox,
  TextPostSchedule,
  TextReader,
  VolunteerTexts,
  type StoredCopy,
} from "./textCopies";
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
  GATHER_MS,
  until,
  type VolunteerDescription,
} from "./volunteerChannels";
import { HistorySuffix, historyPage } from "./dynamicGroupHistory";
import { GROUP_VOTES_PER_PAGE } from "./dynamicGroupWire";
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
  type RollingText,
} from "./rollingGroupDelivery";
import {
  fileReceiptBytes,
  packParts,
  prepareFile,
  readParts,
  type FileManifest,
  type SealedPart,
} from "./roomContent";
import { RoomCalls } from "./roomCalls";
import {
  cleanRoomFiles,
  dropRoomFiles,
  FileReceiver,
  RoomFileSeeds,
  FileSender,
} from "./roomFiles";
import {
  DynamicGroupLink,
  type LinkPath,
  SCOUT_FRESH_MS,
  scoutCandidates,
  type DynamicFrame,
} from "./dynamicGroupLink";
import type { OperatorRelay } from "./operatorRelay";
import type { OpenPeerRecovery } from "./peerRoomRecovery";
import { ControlQueue, EarlyRecords } from "./groupControlQueue";
import {
  DoorKeeper,
  iceUrlHost,
  type DoorHeld,
  type DoorNotice,
  type DoorSecrets,
} from "./doorKeeper";
import {
  admitThroughCarrier,
  doorRequest,
  enterThroughDoor,
  forwardAdmission,
  LinkCarrier,
  type DoorInstance,
  type DoorRequest,
} from "./doorAdmission";
import type { IntroductionCarrier } from "./linkExchange";
import { deriveLinkDoor, linkDoorInstances, linkDoorOrigin } from "./linkDoor";
import { newLinkCertificate } from "./joinSeat";
import {
  exportDoorKey,
  importDoorKey,
  newDoorSigningKey,
  signDoor,
  verifyDoor,
  type DoorSignaling,
  type DoorSigningKey,
} from "./doorSignaling";
import { rollingBytes, verifyRollingSignature } from "./rollingGroupKeys";
import {
  DOOR_FRESH_EVERY_MS,
  doorAttested,
  doorCurrent,
  DoorFreshnessBook,
  doorQuorum,
  signDoorFreshness,
} from "./doorFreshness";
import {
  packSuccessorProof,
  verifyAdmissionHead,
  type AdmissionDoor,
} from "./linkAdmission";
import { sameMember as same } from "./rollingGroupRecords";
import {
  AdmissionEnded,
  problemOf,
  type ConnectionProblem,
} from "./connectionProblems";
import {
  DoorDirectory,
  DoorOperators,
  PendingHeld,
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
/** How long a coordinator keeps a seat nobody took, unless `seatWaitMs`
 * says otherwise. */
const SEAT_WAIT_MS = 15 * 60_000;
const RESEND_MS = 2500;
/** How often a link that runs over an operator's relay checks whether the
 * browser moved it to a direct path, which returns the grant. */
const RELAY_CHECK_MS = 5000;
// An advertisement holds at most seven prekeys and its signatures.
const MAX_CONTROL_BODY =
  GROUP_ENVELOPE_MAX_STOCK * GROUP_ENVELOPE_ADVERT_ENTRY_BYTES + 32 * 1024;
import {
  ENVELOPE_CONTROL_KINDS,
  GroupEnvelopeSession,
  packSignedText,
  readSignedText,
} from "./groupEnvelopeSession";
import {
  applyRollingCertificate,
  authorizeRollingJoin,
  certifyRollingChange,
  createRollingGenesis,
  createRollingSigner,
  createRollingVoter,
  proveRollingJoin,
  proveRollingSeat,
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
  /** R1: directory origins where the room's door was served. A newcomer
   * keeps their operators out of ICE from its first link on. */
  served?: string[];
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
  /** Still checking, and found no successor: this coordinator answers its
   * members' returns, and grants nothing until one of them confirms its
   * head. */
  answeringReturns?: true;
  /** This member has a room with others in it and no live path to any of
   * them yet: after a reload, or while a lost link is retried. Messages
   * queue meanwhile. */
  reconnecting?: true;
  /** Current work to restore a path when no recipient is reachable. */
  recoveryStage?:
    | "peers"
    | "introduction"
    | "door"
    | "relay-busy"
    | "relay-signaling"
    | "relay-data"
    | "waiting";
  /** Certified members awaiting a usable route while others may be reachable. */
  recovering?: string[];
  epoch: number;
  connected: string[];
  reachable: string[];
  relayed: string[];
  /** The operator whose relay carries this member's link to the
   * coordinator, while it does (operatorRelay.ts): this member entered
   * through that operator's door and could not connect directly. */
  operatorRelay?: string;
  canSend: boolean;
  /** A text handed to send(text, queued) can be kept for the current roster. */
  canQueueText?: true;
  /** Recipients whose signed pickup keys this tab has received. */
  offlinePeers?: string[];
  /** A stored recipient still owes a live receipt. */
  pendingTexts: {
    id: string;
    waiting: string[];
    stored?: string[];
    audience?: string[];
  }[];
  /** Texts for which an original recipient left before acknowledging. */
  unconfirmedTexts?: string[];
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
    /** This browser has the door key: it may hold the door. */
    key?: true;
    /** The member that announced it holds the door. */
    holder?: string;
    /** A door change this browser asked for is waiting for votes. */
    pending?: true;
    /** A member that knew the words left for good: they admit nobody, and
     * the room is replacing them or closing the door. */
    stale?: true;
  };
  /** The door of the room's live invitation link, while this browser
   * coordinates: whether it holds it at a signaling server now. */
  linkDoor?: { holding: boolean };
};
/** The words-and-PIN door of a room (spec sections 2 to 6). */
export type DynamicGroupDoorOptions = {
  /** Signal-role entries of the signed directory. Read only by a member
   * that holds the door: a private member never contacts its operator. */
  instances(): Promise<readonly DoorInstance[]>;
  /** Turn the door on at Create. Its words are always generated. */
  open?: true;
  /** This browser came in through the door with these words. `holdDoor`:
   * it agreed to hold the door when no other holder is online, after the
   * one-line disclosure. */
  entered?: {
    origin: string;
    name: string;
    words: string;
    keys?: OneRoomDoorKeys;
    holdDoor: boolean;
  };
  onNotice?(notice: DoorNotice): void;
  /** For tests: open door sockets another way. */
  connect?(url: string, origin: string): Promise<DoorSignaling>;
  /** For tests: how often a holder looks at the other ranked instances. */
  probeMs?: number;
};
type VerifyIntroducers = (
  operators: import("./introductionOperators").OperatorPair,
  signal: AbortSignal,
) => Promise<void>;
export type DynamicGroupOptions = {
  /** Optional public stores for unpadded encrypted offline text. Requires a
   * reload vault. Stores see network addresses, sizes and times. */
  textBoard?: TextBoard | readonly [TextBoard, TextBoard];
  /** Hold up to 8 MiB of other members' offline copies for returning peers. */
  volunteerTexts?: boolean;
  /** Optional, opaque capability to request a generic push alert. Only
   * shared in a signed and encrypted live peer exchange. */
  textAlerts?: {
    ticket(): Promise<string | undefined>;
    notify(ticket: string): Promise<void>;
  };
  /** Opt into adaptive encrypted RTP with participating direct peers. Packet sizes and timing become visible. */
  adaptiveMedia?: boolean;
  /** Volunteer to re-seal verified room attachment chunks to other original recipients. */
  fileSwarming?: boolean | (() => boolean);
  verifyIntroducers?: VerifyIntroducers;
  lookupPolicy?: RoomLookupPolicy;
  carriedLookupPolicy?: RoomLookupPolicy;
  confirmLookup?: () => Promise<string[]>;
  confirmIntroducedLookup?: (
    stores: readonly string[],
    signal: AbortSignal,
  ) => Promise<string[]>;
  /**
   * With the lookup on: which lookup servers of the operators this browser
   * contacted for this room (the door it knocked at or held) its links may
   * use, given those operators' signed directory entries. Return only what
   * the person agreed to, such as `consentedLookupUrls` of their
   * introduction lookup consent. Without it, none.
   */
  confirmContactedLookup?: (
    entries: readonly DoorInstance[],
  ) => readonly string[];
  groupId: string;
  founder?: boolean;
  allowDirect?: boolean;
  name?: string;
  useStun?: boolean | "auto";
  recovery?: boolean;
  /** On reload, try a previously contacted operator’s signaling door first.
   * Its operator can associate the returning member’s current IP with the room. */
  fastGuestReload?: boolean;
  /** How long this browser, as coordinator, keeps a seat nobody took
   * (15 minutes). A page that lets a reload take longer passes its own. */
  seatWaitMs?: number;
  recoveryOperators?: import("./introductionOperators").OperatorPair;
  /** The identity this browser already used for the room, with what it
   * knew of the room. Without `state` it returns as that identity knowing
   * nothing: a join it never saw through, tried again. */
  restored?: {
    state?: GroupCheckpoint;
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
    progress: FileProgress | null,
    transferId?: string,
  ) => void | Promise<void>;
  /** A failure to show, as its stable code (connectionProblems.ts) for the
   * page to word. Never an internal error's text. */
  onError?: (problem: ConnectionProblem) => void;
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
  /** R1: operators that served this room's door, with their hosts, and
   * those this member contacted for it. */
  doorOperators?: import("./doorAnnouncements").DoorOperatorsCheckpoint;
  /** The head at which this coordinator of a room of two handed the other
   * member its succession, which that member acknowledged: it may have
   * taken the room over while this page was away. */
  standby?: string;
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
  readonly calls: RoomCalls;
  verifyIntroducers?: VerifyIntroducers;
  contact: RollingMember;
  lookupAfterIntroduction(
    stores: readonly string[],
    signal: AbortSignal,
  ): Promise<string[]>;
  /** R1: the lookup servers of a list this room may use. Every ICE
   * configuration the room or its introductions build goes through it. */
  filterLookup(urls: readonly string[]): string[];
  /** An introduction begins: with `useStun: "auto"`, look at this
   * browser's own candidates now, while the two browsers meet, so that the
   * invitation link made after need not (SCOUT_FRESH_MS). */
  scout(): void;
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
    roomReturn?: "member-link" | "members-only" | "door",
    /** The door the guest knocked at: the words-and-PIN door of this epoch,
     * or the door of the link whose ticket this is. `relay`: this browser
     * holds that door, so it reached the door's operator, as the guest did:
     * their link may use that operator's relay. */
    via?: { door?: number; link?: true; relay?: true },
  ): Promise<DynamicGroupInvite>;
  /**
   * Drop an invitation this browser answered and was not yet admitted by,
   * so that it can answer another one as the same identity (a guest whose
   * private introduction is slow moves to its link's door). False when
   * there is nothing to drop it for: the room is already certifying this
   * browser, admitted it, or this session's join failed.
   */
  abandonInvite(): boolean;
  /** This browser contacted the operator at `origin` to enter the room (its
   * introduction or its door): R1 keeps that operator's lookup role, and a
   * member that entered through it may ask it for a relay. */
  enteredThrough(origin: string): void;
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
    via?: {
      /** The door this browser came through: checked against the certified
       * head over the link, before it signs its admission. */
      door?: AdmissionDoor;
      /** False when a carrier takes this link's candidates after its
       * description ({@link DynamicGroup.trickle}); otherwise the answer is
       * a code carried by hand and waits for them. */
      handCarried?: boolean;
      /** A relay grant of the operator whose door this browser came
       * through: the link may run over it. The room returns it, and closes
       * its socket, once the link is direct or ends. */
      relay?: OperatorRelay;
    },
  ): Promise<DynamicGroupAnswer>;
  /**
   * Trickle ICE for the link invitation `id` negotiates, when its offer or
   * answer was made with `handCarried` false: `found` receives this end's
   * candidates as the browser finds them (null: no more), and the result
   * takes the other end's. Undefined once the invitation is gone.
   */
  trickle(
    id: string,
    found: (candidate: string | null) => void,
  ): ((candidate: string | null) => Promise<void>) | undefined;
  /** The verified view this member holds: what a returning member knows of
   * its room before it knocks. */
  view(): RollingView | undefined;
  /** Extend this member's verified chain with certificates it was shown
   * before a link exists (a successor's proof at a door). */
  advance(certificates: readonly RollingCertificate[]): Promise<void>;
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
export const newDynamicGroupId = () => randomBytes(16).toHex();
const encoder = new TextEncoder();
const retryDelay = (initial: number, attempts: number) =>
  Math.min(30_000, initial * 2 ** Math.min(attempts, 7));
type Sponsor = {
  target?: string;
  acceptsReturn?: boolean;
  returnOnly?: boolean;
  /** The guest holds a seat and has lost what it knew of the room. */
  reseat?: boolean;
  /** The certified invitation this offer answers, when a link carried it. */
  ticket?: string;
  id: string;
  expiresAt: number;
  edge: DynamicGroupLink;
  head: string;
  done: ReturnType<typeof deferred<boolean>>;
  voted: boolean;
  accepting: boolean;
  /** An admission through the door of this epoch. */
  door?: number;
  /** The newcomer or returning member came through the door: it is shown
   * that the head is current. */
  throughDoor?: true;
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
  const saved = options.restored?.state;
  if (saved && saved.version !== ROLLING_VERSION)
    throw new Error("This saved group uses a retired room format.");
  const [wasmBinary, certificate, envelopeModule] = await Promise.all([
    roomWasmBinary(),
    options.restored?.certificate ?? newLinkCertificate(),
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
    name: saved?.contact.name ?? options.name,
  });
  const self = contact.identity,
    signer = await createRollingSigner(identity),
    voter = createRollingVoter(signer);
  // This member's directory of received files in the origin-private file
  // system: one per room and identity, removed when the room retires it.
  const filesDirectory = (
    await sha512(
      new TextEncoder().encode(
        `p2party/one-room/files/v1\0${groupId}\0${self}`,
      ),
    )
  )
    .subarray(0, 32)
    .toHex();
  // The door's words, and the door key's seed while this member may hold it.
  let doorWords:
    | {
        name: string;
        words: string;
        keys: OneRoomDoorKeys;
      }
    | undefined;
  let doorKey: { epoch: number; key: DoorSigningKey; seed: string } | undefined;
  let founding: import("./rollingGroupMembership").DoorRecord | undefined;
  if (options.founder && !saved && options.door?.open) {
    const fresh = await createOneRoomDoor({ wasmBinary });
    const key = await newDoorSigningKey();
    doorWords = { name: fresh.name, words: fresh.words, keys: fresh };
    doorKey = { epoch: 1, key, seed: await exportDoorKey(key) };
    founding = foundingDoor(
      self,
      fresh.locatorCommitment,
      key.publicKey.toBase64(BASE64URL),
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
        (await deriveOneRoomDoor(entered.name, entered.words, {
          wasmBinary,
        })),
    };
  if (saved?.door && view?.door?.state === "on") {
    const keys = await deriveOneRoomDoor(saved.door.name, saved.door.words, {
      wasmBinary,
    });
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
  let fastReload = !!options.fastGuestReload && !!saved;
  // A restored identity and room chain have been verified locally. Confirm
  // the named lookup origin before any edge or recovery listener can start.
  const lookupUrls = (await options.confirmLookup?.()) ?? [];
  const storage = await options.storage?.(identity, certificate);
  let sponsor: Sponsor | undefined,
    guestInvite: DynamicGroupInvite | undefined,
    admittedInviteId: string | undefined,
    poll: Poll | undefined;
  let admissionTimer: ReturnType<typeof setTimeout> | undefined,
    electionTimer: ReturnType<typeof setTimeout> | undefined;
  const verifiedLinks = new WeakSet<DynamicGroupLink>(),
    lost = new Map<string, number>();
  const removalGrace = ROLLING_PROBE_GRACE_MS;
  // How long a seat nobody took waits for its browser: as long as a reload
  // may still return as that identity.
  const seatWaitMs = options.seatWaitMs ?? SEAT_WAIT_MS;
  let removalTimer: ReturnType<typeof setTimeout> | undefined,
    removalTries = 0;
  const signedLeaves = new Map<string, RollingLeave>();
  const redundant = new WeakSet<DynamicGroupLink>();
  // Returns run beside a link being set up to the same member until their
  // handshake proves the key (acceptAnswer, `proven`).
  const besideLinks = new WeakSet<DynamicGroupLink>();
  let trimTimer: ReturnType<typeof setTimeout> | undefined;
  let leaving: Promise<void> | undefined,
    leaveToken = "";
  let closed = false,
    joinFailed = false,
    // Why this browser's own admission ended, for waitForAdmission.
    joinEnd: AdmissionEnded | undefined,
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
  const peerRoutes = new Map<string, DynamicGroupLink>();
  const replacing = new WeakMap<DynamicGroupLink, DynamicGroupLink>();
  const pendingPeerLinks = new Map<
    DynamicGroupLink,
    ReturnType<typeof setTimeout>
  >();
  const routeTimers = new Map<string, ReturnType<typeof setTimeout>[]>();
  const interrupted = new Map<string, DynamicGroupLink>();
  const wakeProbes = new Map<DynamicGroupLink, ReturnType<typeof setTimeout>>();
  let gaveRelayReturnGrace = false;
  let recoveryStage: DynamicGroupState["recoveryStage"];
  const recoveringWith = (
    stage: NonNullable<DynamicGroupState["recoveryStage"]>,
  ) => {
    if (recoveryStage !== stage && !closed) {
      recoveryStage = stage;
      changed();
    }
  };
  let peerSearchUntil = 0;
  function clearRouteTimers(id: string) {
    for (const timer of routeTimers.get(id) ?? []) clearTimeout(timer);
    routeTimers.delete(id);
  }
  function checkPathAfterWake(id: string, edge: DynamicGroupLink) {
    if (!edge.ready || !member(id) || wakeProbes.has(edge)) return;
    // Safari can keep a suspended tab's SCTP channel marked open long after
    // the other endpoint lost it. Give the existing authenticated link a
    // round trip before gathering anything or contacting an operator.
    wakeProbes.set(
      edge,
      setTimeout(() => {
        if (closed || leaveToken || edges.get(id) !== edge || !member(id))
          return;
        if (!interrupted.has(id)) {
          interrupted.set(id, edge);
          searchPeerRoutes(id);
          changed();
        }
        reconnectRoom();
      }, 1200),
    );
    void edge.send({ kind: "path-probe" }).catch(() => {});
  }
  function clearWakeProbe(edge: DynamicGroupLink) {
    clearTimeout(wakeProbes.get(edge));
    return wakeProbes.delete(edge);
  }
  function searchPeerRoutes(id: string) {
    const saved = peerRoutes.get(id);
    if (!saved?.peerRoutes || closed || leaveToken || !member(id)) return;
    clearRouteTimers(id);
    const timers: ReturnType<typeof setTimeout>[] = [];
    routeTimers.set(id, timers);
    const attempt = (lookup: boolean, allowRelay = false) => {
      if (!closed && !leaveToken && (!online(id) || interrupted.has(id)))
        void saved.peerRoutes?.search(lookup, allowRelay).catch(() => {});
    };
    // A closed transport can only be rescued by another room or tab.
    // Give those local carriers first turn, then let the existing consented
    // operator return proceed while the peer search remains available.
    const pc = saved.link.pc;
    const transportLost =
      pc.connectionState === "closed" ||
      pc.connectionState === "failed" ||
      pc.iceConnectionState === "failed" ||
      pc.iceConnectionState === "closed";
    // The lower identity offers first. Offsets are measured from the break.
    const [first, lookup, relay] = transportLost
      ? self < id
        ? [0, 300, 650]
        : [160, 500, 850]
      : self < id
        ? [0, 900, 2900]
        : [450, 1600, 3600];
    peerSearchUntil = Math.max(
      peerSearchUntil,
      Date.now() + (transportLost ? 1100 : 4500),
    );
    recoveringWith("peers");
    // Both endpoints can detect a break. Give the lower identity first turn.
    timers.push(setTimeout(() => attempt(false), first));
    if (options.useStun) timers.push(setTimeout(() => attempt(true), lookup));
    // An existing, eligible relayed connection can also carry ICE after the
    // direct carriers had their turn. It needs no new operator grant.
    timers.push(setTimeout(() => attempt(!!options.useStun, true), relay));
    timers.push(
      setTimeout(() => {
        if (peerRoutes.get(id) === saved && !online(id)) {
          saved.retirePeerRoutes();
          peerRoutes.delete(id);
        }
        clearRouteTimers(id);
      }, 75_000),
    );
  }
  const received = new Map<string, RollingTextWindow>(
      saved?.received.map(([id, n]) => [id, new RollingTextWindow(BigInt(n))]),
    ),
    consents = new Map<string, DirectConsent>();
  const viaCoordinator = new Set<string>();
  const recoveryLinks = new Map<string, GroupEntry>(saved?.recoveryLinks);
  let recoveryContact = view
    ? readRecoveryContact(saved?.roomRecovery, view.host, view.anchor)
    : undefined;
  // A restored member checks with the others that its head is still the
  // room's before it acts on it, unless the others alone are no majority:
  // then nothing was certified while it was away (a room of two). A
  // coordinator of two whose standby held its succession checks too: the
  // standby may have taken the room over.
  let checkingReturnHead =
    !!saved &&
    !!view &&
    view.members.length + (view.paused?.length ?? 0) > 1 &&
    (saved.standby === view.head ||
      !(
        view.members.some((m) => m.identity === self) &&
        view.members.length - 1 < rollingMajority(view.members.length)
      ));
  // A restored coordinator that found no successor answers returns while it
  // still checks. Otherwise a room whose other members cannot elect (they
  // are linked to this coordinator only) has every member calling and nobody
  // answering. A return grants nothing: the member proves its certified key
  // and its first record, a tip, confirms this head or replaces it.
  let answeringReturns = false;
  const headConfirmed = () => {
    checkingReturnHead = false;
    answeringReturns = false;
  };
  const answerReturns = () => {
    if (answeringReturns || !checkingReturnHead || view?.host !== self) return;
    answeringReturns = true;
    syncRecoveryListener();
    changed();
  };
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
    copies?: Map<string, StoredCopy>;
    waiting: Set<string>;
    audience: Set<string>;
    confirmations?: Map<string, ReturnType<typeof deferred<boolean>>>;
    // Each recipient's own sealed copy and the receipt token only it can
    // make. A retry resends the same copy; a re-seal request or a recipient
    // reload drops its entry.
    sealed?: Map<string, { part: SealedPart; token: string }>;
    // When this text last left for each recipient; a resend waits this long.
    sentAt?: Map<string, number>;
  };
  async function reserveSequence() {
    const n = String(++sequence);
    // Persist the reservation before a signed text or file write can leave this
    // tab. File and chat callers start their IndexedDB transactions in order.
    await storage?.put(["sender-sequence"], n);
    return n;
  }
  const outbox = new Map<string, QueuedText>();
  const unconfirmedTexts = new Set<string>();
  async function markUnconfirmed(id: string) {
    if (unconfirmedTexts.has(id)) return;
    await storage?.put(["text-unconfirmed", id], id);
    unconfirmedTexts.add(id);
  }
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
  let recoveryTimer: ReturnType<typeof setTimeout> | undefined;
  let recoveryAttempts = 0;
  /** When this browser last found itself without any member, or 0. */
  let roomLostAt = 0;
  /** A new host may appear at any moment after the room is lost: ask again
   * soon at first, then less often. */
  const returnRetryMs = () => {
    const lost = roomLostAt ? Date.now() - roomLostAt : Infinity;
    return lost < 30_000
      ? 2000
      : lost < 90_000
        ? 5000
        : lost < 300_000
          ? 15_000
          : 30_000;
  };
  const recoveryRelay = { directTried: false, signalingTried: false };
  const recoveryEdges = new WeakSet<DynamicGroupLink>();
  const returnOffers = new WeakMap<DynamicGroupLink, DynamicGroupInvite>();
  const waitUntil = new Map<string, number>();
  const recoveryGrace = 75_000;
  const hostRecoveryGrace = 24_000;
  /** After a host of three or more closed its links on purpose. */
  const closedHostGrace = 1000;
  // A returning member asks at the room's contact and at its door in turn.
  // The first has to outlast a puzzle and the store exchange (about 5 s),
  // and a coordinator that answers one return at a time.
  const returnIntroductionMs = 12_000;
  const returnDoorMs = 8000;
  const filePeers = new Set<string>();
  const boardPeers = new Set<string>();
  // Receipts this tab sent, by author and text, for retries of the text.
  const sentReceipts = new Map<string, DynamicFrame>();
  let directoryTimer: ReturnType<typeof setTimeout> | undefined;
  let tipTimer: ReturnType<typeof setTimeout> | undefined;
  let epoch = new AbortController();
  const lifetime = new AbortController();
  const boards =
    !options.textBoard || !storage
      ? []
      : "post" in options.textBoard
        ? [options.textBoard]
        : options.textBoard;
  const inbox = new TextInbox(receiveOffline);
  const cleanup =
    storage && boards.some((b) => b.ack)
      ? new TextCleanup(boards, storage, lifetime.signal)
      : undefined;
  const readers = boards.map(
    (board) => new TextReader(board, lifetime.signal, storage),
  );
  const volunteer =
    options.volunteerTexts && boards.length && storage
      ? new VolunteerTexts(storage, lifetime.signal)
      : undefined;
  let offline: OfflineTextKeys | undefined;
  const adaptiveMedia =
    options.adaptiveMedia === true && supportsNativeRoomMedia();
  const calls = new RoomCalls({
    adaptiveMedia,
    relayAddresses,
    mediaEdge: (id) => (sendPath(id) === id ? edges.get(id) : undefined),
    signer,
    groupId,
    envelopes,
    send: (peer, index, part) =>
      sendContentPart(peer, { kind: "group-call", index }, part),
  });
  lifetime.signal.addEventListener("abort", () => calls.close(), {
    once: true,
  });
  // What the latest scout saw of this browser's candidates, and since when
  // (`scout`); `lookup` is unset while it looks.
  let scouted: { at: number; lookup?: boolean } | undefined;
  let connectivity = deferred<void>();
  // Resolved whenever another member's prekeys arrive.
  let stock = deferred<void>();
  let envelopeSession: Promise<GroupEnvelopeSession> | undefined;
  let advertTimer: ReturnType<typeof setTimeout> | undefined;
  // The file this tab is sending, if any.
  let fileSender: FileSender | undefined;
  let rotateTimer: ReturnType<typeof setTimeout> | undefined;
  // Control records from a peer whose admission this tab is certifying,
  // held per peer until the roster names it.
  const earlyRecords = new EarlyRecords<
    string,
    { edge: DynamicGroupLink; frame: DynamicFrame }
  >();
  // Candidates of add proposals this tab verified, with the head they extend.
  const pendingAdds = new Map<string, string>();
  /** A member the room has added that has yet to prove it learned so. */
  function arriving(id: string) {
    return view?.arriving?.find((m) => m.identity === id);
  }
  function admissionPending(id: string) {
    return (
      !!arriving(id) ||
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
          // A door secret that waited for this member's prekeys can go now.
          scheduleOffline();
          void shareDoorSecrets();
        },
        reseal,
      },
      wasmBinary,
    )
      .then((session) => {
        envelopeFailures = 0;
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
            for (const id of fileSender?.audience ?? []) fileSender?.forget(id);
            scheduleAdverts();
            if (outbox.size) scheduleTexts();
          },
          Math.max(0, session.expires - Date.now() - 10 * 60_000),
        );
        return session;
      })
      .catch((cause: unknown) => {
        if (envelopeSession === created) envelopeSession = undefined;
        // Never silent: say so, and start again with backoff. Every caller
        // that needs the session asks again; the retry starts the pools.
        envelopeFailures++;
        if (!closed && (envelopeFailures === 1 || envelopeFailures % 5 === 0))
          error("encryption");
        clearTimeout(envelopeRetry);
        envelopeRetry = setTimeout(
          () => {
            envelopeRetry = undefined;
            if (closed) return;
            scheduleAdverts();
            if (outbox.size) scheduleTexts();
          },
          retryDelay(1000, envelopeFailures),
        );
        throw cause;
      });
    envelopeSession = created;
    return created;
  }
  let envelopeFailures = 0;
  let envelopeRetry: ReturnType<typeof setTimeout> | undefined;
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
    offered.delete(peer);
    for (const job of outbox.values()) {
      job.sealed?.delete(peer);
      job.sentAt?.delete(peer);
    }
    roomSeeds.forget(peer);
    fileSender?.forget(peer);
    fileReceiver.forget(peer);
  }
  /** A recipient lost the prekey behind this envelope: seal again for it. */
  function reseal(from: string, envelope: string) {
    if (offered.get(from)?.envelope === envelope) {
      offered.delete(from);
      scheduleOffline();
      return;
    }
    for (const job of outbox.values())
      if (job.sealed?.get(from)?.part.envelope === envelope) {
        job.sealed.delete(from);
        job.sentAt?.delete(from);
        scheduleTexts();
        return;
      }
    roomSeeds.forget(from, envelope);
    fileSender?.forget(from, envelope);
  }
  function stopDeliveries() {
    epoch.abort(
      new Error(
        "Group membership changed or the group closed. Send again to the current members.",
      ),
    );
    epoch = new AbortController();
  }
  let serialized: Promise<void> = Promise.resolve(),
    previousStatus = "";
  const error = (problem: ConnectionProblem) => options.onError?.(problem);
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
  /** The member offers direct links to other members (R2 is off). */
  function allowsDirect(id: string) {
    return id === self ? allowDirect : consents.has(id);
  }
  /**
   * The successor a leaving coordinator names. A member that keeps its
   * address from other members (R2) never coordinates while one that allows
   * direct links is online; if none is, it may, and then admits nobody.
   */
  function availableSuccessor() {
    const online_ = [
      ...new Set([
        ...(preparedBackup() ? [preparedBackup()!] : []),
        ...backups,
        ...(view?.members.map((m) => m.identity) ?? []),
      ]),
    ].filter((id) => id !== view?.host && online(id));
    return online_.find(allowsDirect) ?? online_[0];
  }
  /** Some member other than this browser allows direct links and is
   * reachable now: an R2 member must not take the room over. */
  function directMemberOnline() {
    return (
      !!view &&
      view.members.some(
        (m) =>
          m.identity !== self &&
          consents.has(m.identity) &&
          (online(m.identity) ||
            (online(view!.host) && viaCoordinator.has(m.identity))),
      )
    );
  }
  // The head whose path directory this browser received from the
  // coordinator: until then, the coordinator's own consent is unknown.
  let pathsHead = "";
  /**
   * The coordinator admits members: it allows direct links. A coordinator
   * that keeps its address from other members (R2) admits nobody, and the
   * words-and-PIN door closes, until a member that allows direct links
   * coordinates again.
   */
  function coordinatorAdmits() {
    if (!view) return false;
    if (view.host === self) return allowDirect;
    return pathsHead !== view.head || consents.has(view.host);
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
      doorKey.key.publicKey.toBase64(BASE64URL) === door.doorKey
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
  // Members' signatures that the current head is current, kept by the
  // coordinator for the arrivals it admits through the door.
  const freshBook = new DoorFreshnessBook();
  let freshTimer: ReturnType<typeof setTimeout> | undefined;
  let freshSigned = "";
  /** Sign this member's head for the coordinator: when it changes, and
   * every minute while the room has a door to attest for (the typed door,
   * or the door of a live invitation link). */
  function scheduleFreshness() {
    const v = view;
    if (closed || !v || !doorAttested(v) || !localMember()) return;
    const due = freshSigned !== v.head;
    if (!due && freshTimer !== undefined) return;
    clearTimeout(freshTimer);
    freshTimer = setTimeout(
      () => {
        freshTimer = undefined;
        const current = view;
        if (closed || !current || !doorAttested(current)) return;
        freshSigned = current.head;
        void signDoorFreshness(current, signer)
          .then(async (signed) => {
            if (view !== current) return;
            if (current.host === self) await freshBook.add(current, signed);
            else
              await route(current.host, {
                kind: "door-fresh",
                head: current.head,
                ...signed,
              });
          })
          .catch(() => {
            freshSigned = "";
          })
          .finally(() => scheduleFreshness());
      },
      due ? 0 : DOOR_FRESH_EVERY_MS,
    );
  }
  /** Wait until enough members signed that this coordinator's head is
   * current: a door admission starts only then, so the newcomer's first link
   * can carry the signatures with the chain. */
  async function freshQuorum(signal: AbortSignal) {
    const v = view;
    if (!v) throw Error("The room is not open.");
    scheduleFreshness();
    await freshBook.ready(
      v,
      AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
    );
  }
  /** door-fresh: a member's signature over its head, for the coordinator. */
  async function onDoorFresh(from: string, f: DynamicFrame) {
    const v = view;
    if (
      !v ||
      v.host !== self ||
      !doorAttested(v) ||
      f.member !== from ||
      f.head !== v.head
    )
      return;
    await freshBook.add(v, f);
  }
  // The coordinator's door admissions: one at a time, the room has one
  // sponsor; each door, and each holder that forwards for it, queues apart.
  const admissionLanes = new AdmissionLanes();
  // Door sessions this browser forwards (holder) or answers (coordinator).
  const doorLinks = new Map<string, LinkCarrier>();
  /** The coordinator's side of one door arrival. A newcomer is offered a
   * link only once a quorum signed that this head is current; a returning
   * member needs no current door. */
  async function admitAtDoor(
    carrier: IntroductionCarrier,
    request: DoorRequest,
    knockId: string,
    signal: AbortSignal,
    /** This browser holds the door: not a session another member forwards. */
    held = false,
  ) {
    const v = view;
    if (!v || v.host !== self || v.door?.state !== "on")
      throw Error("The door is closed.");
    if (request.kind === "join" && !doorCurrent(v))
      throw Error("The door's words are stale.");
    if (doorCurrent(v)) await freshQuorum(signal);
    if (view !== v) throw Error("The room changed during this admission.");
    await admitThroughCarrier(carrier, request, {
      group: api,
      module: envelopeModule,
      anchor: v.anchor,
      coordinator: self,
      signer,
      knockId,
      door: v.door.epoch,
      ...(held && { relay: true as const }),
      proof: successorProof(v),
      wasmBinary,
      signal,
    });
  }
  /** For an arrival that names an earlier coordinator: the changes that
   * made this one, with the members' signatures that its head is current. */
  const successorProof =
    (v: RollingView) => async (known: { head: string; stored: boolean }) =>
      view === v && chain
        ? packSuccessorProof(chain, freshBook.attestation(v), {
            ...known,
            quorum: doorQuorum(v),
          })
        : undefined;
  /** The coordinator's side of one arrival at the door of the room's link:
   * the same exchange, for a guest that proves it holds the link. */
  async function admitAtLinkDoor(
    ticket: string,
    entry: GroupEntry,
    carrier: IntroductionCarrier,
    request: DoorRequest,
    knockId: string,
    signal: AbortSignal,
  ) {
    const v = view;
    if (!v || v.host !== self || v.invitation !== ticket)
      throw Error("The link is no longer this room's.");
    await freshQuorum(signal);
    if (view !== v) throw Error("The room changed during this admission.");
    // An offer this link's introduction made and nobody answered: its guest
    // came here instead. One that was answered runs to its end first.
    if (sponsor?.ticket === ticket && !sponsor.accepting && !sponsor.voted) {
      const unanswered = sponsor.edge;
      finishInvite(false);
      unanswered.close("The guest came through the link's door.");
    }
    const { reusableGroupEntry, verifyGuestReply } =
      await import("./groupIntroduction");
    await admitThroughCarrier(carrier, request, {
      group: api,
      module: envelopeModule,
      anchor: v.anchor,
      coordinator: self,
      signer,
      knockId,
      // The coordinator holds its link's door itself.
      relay: true,
      link: {
        ticket,
        reusable: reusableGroupEntry(entry),
        verify: (answer) => verifyGuestReply(entry, ticket, answer),
      },
      proof: successorProof(v),
      wasmBinary,
      signal,
    });
  }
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
      await admissionLanes.run("door", () =>
        admitAtDoor(carrier, request, knockId, signal, true),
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
      // Only the session's own holder, or the coordinator, cancels it.
      if (forwarders.get(knock) === from || from === view?.host)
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
      if (forwarders.get(knock) === from) known.push(f.seq, f.bytes);
      return;
    }
    // One forwarded admission per holder at a time, none from a holder
    // whose last arrival gave no answer, and a few in all.
    if (
      f.seq !== 0 ||
      doorLinks.size >= 4 ||
      [...forwarders.values()].includes(from) ||
      admissionLanes.penalized("door:" + from) ||
      !coordinatorAdmits()
    )
      return;
    let request: DoorRequest;
    try {
      request = doorRequest(JSON.parse(new TextDecoder().decode(f.bytes)));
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
    forwarders.set(knock, from);
    const signal = AbortSignal.any([
      lifetime.signal,
      AbortSignal.timeout(58_000),
    ]);
    // An arrival that gives no valid answer held the room's admissions
    // up, through this holder: the holder's next ones wait a minute.
    void admissionLanes
      .run(
        "door:" + from,
        () => admitAtDoor(link, request, knock, signal),
        true,
      )
      .catch(() => {
        if (doorLinks.get(knock) === link) link.close();
      })
      .finally(() => {
        if (doorLinks.get(knock) === link) doorLinks.delete(knock);
        forwarders.delete(knock);
      });
  }
  // The holder each forwarded door session came from.
  const forwarders = new Map<string, string>();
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
        () => {
          rankDoorOperators();
          changed();
          // Announcements that arrived before the directory did.
          replayHeld();
        },
      )
    : undefined;
  // A guest that knocked contacted the door's operator (above).
  if (entered) prepareContactedLookup();
  // door-held frames waiting for the signed directory, or for this
  // browser's own seat.
  const pendingHeld = new PendingHeld<DynamicGroupLink>();
  /** Read again the announcements kept until they could be checked. */
  function replayHeld() {
    for (const { edge, from, f } of pendingHeld.take())
      void onDoorHeld(edge, from, f).catch(() => {});
  }
  // The latest verified door-held of each holder at the current door epoch:
  // the coordinator gives them to every member whose link opens (R1 for
  // members admitted after the announcement).
  const heldFrames = new Map<string, DynamicFrame>();
  // Door locators whose top-ranked instances this member already counts as
  // the door's operators.
  const rankedLocators = new Set<string>();
  /**
   * R1: the three instances pickForRoom ranks first for the door's locator
   * may have seen it (a holder opens at the first that answers and looks at
   * the others for squatters). A member that knows the words keeps their
   * operators out of ICE too, unless it contacted them for this room.
   */
  function rankDoorOperators() {
    const secrets = doorSecrets(),
      directory = doorDirectory?.value;
    if (!directory) return;
    doorOperators.verify(directory);
    if (!secrets || rankedLocators.has(secrets.keys.locator)) return;
    rankedLocators.add(secrets.keys.locator);
    for (const instance of pickForRoom(
      directory,
      "signal",
      Uint8Array.fromHex(secrets.keys.locator),
    ).slice(0, 3))
      doorOperators.servedAt(instance.origin, directory);
  }
  async function onDoorHeld(
    edge: DynamicGroupLink,
    from: string,
    f: DynamicFrame,
  ) {
    const v = view;
    if (!v || (from !== f.holder && from !== v.host)) return;
    const directory = doorDirectory?.value;
    if (!directory) {
      // Checked once the signed directory is here.
      pendingHeld.keep(v, edge, from, f);
      doorDirectory?.ensure();
      return;
    }
    const held = await readDoorHeld(
      v,
      f,
      new Set(directory.map((i) => i.origin)),
    );
    if (!held || view !== v) return;
    keeper?.heardHolder(held as DoorHeld);
    heldFrames.set(held.holder, f);
    doorOperators.servedAt(held.origin, directory);
    // The coordinator passes a holder's announcement on to the others.
    if (self === v.host && from === held.holder)
      for (const [id, other] of edges)
        if (other !== edge && other.ready && member(id))
          void other.send(f).catch(() => {});
    changed();
  }
  /**
   * A member whose link opens, or a newcomer that takes its seat, learns who
   * holds the door: from the holder itself, and from the coordinator, which
   * passes on every verified announcement of the current door epoch (R1).
   * A newcomer hears none while it is arriving.
   */
  function tellHeld(edge: DynamicGroupLink, id: string) {
    if (!edge.ready || !member(id)) return;
    if (lastHeld && keeper?.held) void edge.send(lastHeld).catch(() => {});
    if (view?.host === self)
      for (const frame of heldFrames.values())
        if (frame.epoch === view.door?.epoch && frame !== lastHeld)
          void edge.send(frame).catch(() => {});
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
    const one = await session.sealFor(to, lifetime.signal);
    if (!one) throw Error("No prekey of this member yet.");
    let body: Uint8Array<ArrayBuffer>;
    try {
      body = (await one.key.seal(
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
      one.key.wipe();
    }
    const path = sendPath(to);
    if (!path || view !== v) throw Error("The member moved.");
    await route(
      path,
      packParts(
        {
          kind: "group-door",
          head: v.head,
          epoch: v.epoch,
          author: self,
          index: 0,
          ...(path !== to && { targets: [to] }),
        },
        [
          {
            to: one.digest,
            envelope: one.envelope,
            capsule: one.capsule,
            body,
          },
        ],
      ),
    );
  }
  /** A door secret another member sealed to this member alone. */
  async function onDoorSecret(author: string, plain: Uint8Array) {
    const current = view;
    if (!current || !localMember()) return;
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
    const keys =
      doorWords?.name === secret.name && doorWords.words === secret.words
        ? doorWords.keys
        : await deriveOneRoomDoor(secret.name, secret.words, { wasmBinary });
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
    // Retried with backoff until the room certifies new words or the door
    // changes some other way.
    if (notice !== "squatted") return;
    const epoch = view?.door?.epoch;
    let tries = 0;
    const attempt = () => {
      if (closed || view?.door?.state !== "on" || view.door.epoch !== epoch)
        return;
      if (doorChanging) {
        setTimeout(attempt, 1000);
        return;
      }
      void rotateDoor().catch(() => {
        if (++tries < 8) setTimeout(attempt, retryDelay(1000, tries));
      });
    };
    attempt();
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
      await route(v.host, { kind: "door-request", head: v.head, door: fields });
    const waiting = AbortSignal.any([
      lifetime.signal,
      AbortSignal.timeout(45_000),
    ]);
    while (!closed && (view?.door?.epoch ?? 0) < target)
      await until(connectivity.promise, waiting);
    if (view?.door?.epoch !== target || view.door.state !== fields.state)
      throw Error("The room did not confirm the door change.");
  }
  async function onDoorRequest(f: DynamicFrame) {
    const v = view;
    if (!v || v.host !== self || f.head !== v.head) return;
    const fields = f.door as { state?: unknown; epoch?: unknown } | undefined;
    // Any member may close the door, or ask for new words for the open door
    // it found squatted; only the coordinator opens it (rotateDoor).
    if (fields?.state === "off")
      await begin(await rollingDoor(v, { state: "off" }));
    else if (
      fields?.state === "rotate" &&
      v.door?.state === "on" &&
      fields.epoch === v.door.epoch &&
      !doorChanging
    )
      await rotateDoor();
  }
  /**
   * New words for the open door, after a squat or after a member that knew
   * them left for good. Turning a door on exposes the coordinator to
   * everyone who enters by it, so only the coordinator does it: when it is
   * one of the door's holders, which reached the operator for it already,
   * it turns the door on again; otherwise it closes the door. A member that
   * found a squat asks the coordinator.
   */
  async function rotateDoor() {
    const v = view;
    if (!v || v.door?.state !== "on") return;
    if (v.host !== self) {
      await route(v.host, {
        kind: "door-request",
        head: v.head,
        door: { state: "rotate", epoch: v.door.epoch },
      });
      return;
    }
    const again = doorHolders(v).includes(self);
    await api.setDoor(again);
    options.door?.onNotice?.(again ? "rotated" : "closed");
  }
  /** R1: ICE servers without the door operator's hosts unless this browser
   * contacted that operator for this room. Without `urls`, the room's own
   * (roomLookup). */
  function iceUrls(urls?: readonly string[]) {
    // A room whose door is on has an operator to keep out; until the signed
    // directory names its hosts, use no lookup server at all.
    if (
      (view?.door?.state === "on" ||
        (view?.invitation && contacts.has(view.invitation))) &&
      doorDirectory &&
      !doorDirectory.value
    ) {
      doorDirectory.ensure();
      return [];
    }
    rankDoorOperators();
    return doorOperators.lookup(urls ?? roomLookup());
  }
  /**
   * The room's lookup servers: those it was given and, with the lookup on,
   * those of the operators this browser contacted for this room (a guest
   * reached the door's operator to knock, a holder to hold the door) that
   * confirmContactedLookup allows: a lookup server the person agreed to, of
   * an operator this browser already reached for this room. That STUN
   * server sees this browser's public address, which may differ from the
   * one its connection to the operator came from (through a proxy, or a VPN
   * that carries only some traffic). None until the signed directory names
   * those operators' entries, and it loads.
   */
  function roomLookup(): string[] {
    const confirm = options.useStun
      ? options.confirmContactedLookup
      : undefined;
    if (!confirm) return lookupUrls;
    const entries = doorOperators.contactedEntries(doorDirectory?.value);
    if (!entries) doorDirectory?.ensure();
    if (!entries?.length) return lookupUrls;
    return [...new Set([...lookupUrls, ...confirm(entries)])];
  }
  /** This browser contacted an operator for this room: a link may soon ask
   * roomLookup for its lookup servers, so the signed directory that names
   * them loads now. */
  function prepareContactedLookup() {
    if (options.useStun && options.confirmContactedLookup)
      doorDirectory?.ensure();
  }
  /** This browser reached the door's operator at `origin` for this room.
   * The keeper's instances come from the signed directory. */
  function contactedOperator(origin: string) {
    const changedNow = doorOperators.contactedAt(origin);
    prepareContactedLookup();
    void options.door?.instances().then((directory) => {
      const contacted = doorOperators.contactedAt(origin, directory);
      if (doorOperators.servedAt(origin, directory) || contacted) changed();
    });
    return changedNow;
  }
  const keeper = options.door
    ? new DoorKeeper({
        self,
        module: envelopeModule,
        wasmBinary,
        lookupUrls: () => (options.useStun ? iceUrls() : []),
        view: () => view,
        door: () =>
          view?.door && {
            record: view.door,
            holders: doorHolders(view),
            stale: view.doorStale,
          },
        reachable: (id) =>
          online(id) || (!!view && online(view.host) && viaCoordinator.has(id)),
        secrets: doorSecrets,
        instances: () => options.door!.instances(),
        connect: options.door.connect,
        admit: doorAdmit,
        announce: announceDoor,
        pass: (to) => passDoor(to),
        contacted: (origin) => contactedOperator(origin),
        notice: doorNotice,
        changed: () => changed(),
        admitting: coordinatorAdmits,
        probeMs: options.door.probeMs,
      })
    : undefined;
  // --------------------------------------------- the door of the link
  // While this browser coordinates and the room's invitation link is live,
  // it holds that link's door (linkDoor.ts) at the operator that runs the
  // link's introductions. A guest whose private introduction is slow or
  // blocked knocks there and is admitted into the same room by the same
  // exchange. One keeper for each link; it goes with the link.
  let linkKeeper: { ticket: string; keeper: DoorKeeper } | undefined;
  let linkDoorFor = "";
  /** The signal instances a link's door may be held at. */
  const linkInstances = async (entry: GroupEntry) =>
    linkDoorInstances(entry, await options.door!.instances());
  function syncLinkDoor() {
    const v = view,
      ticket = v?.invitation,
      known = ticket ? contacts.get(ticket)?.entry : undefined;
    // R1: the operator of the link's door served this room's door. A member
    // that did not contact it keeps it out of its lookup servers: the origin
    // the invitation names at once, and no lookup server until the signed
    // directory names its hosts (never, for a room opened without one).
    const directory = doorDirectory?.value;
    if (known) {
      const origin = linkDoorOrigin(known);
      if (origin) doorOperators.servedAt(origin, directory);
      if (directory)
        for (const instance of linkDoorInstances(known, directory))
          doorOperators.servedAt(instance.origin, directory);
      else doorDirectory?.ensure();
    }
    const wanted =
      options.door &&
      !closed &&
      !leaveToken &&
      !checkingReturnHead &&
      v?.host === self &&
      known?.authority &&
      localMember()
        ? ticket
        : undefined;
    if (linkKeeper && linkKeeper.ticket !== wanted) {
      const { keeper: old } = linkKeeper;
      linkKeeper = undefined;
      void old.release(true).finally(() => old.close());
    }
    if (!wanted || !known || linkDoorFor === wanted) {
      linkKeeper?.keeper.schedule();
      return;
    }
    linkDoorFor = wanted;
    void deriveLinkDoor(known.secret, known.coordinator)
      .then((door) => {
        if (closed || linkKeeper || view?.invitation !== wanted) return;
        const keeper = new DoorKeeper({
          self,
          module: envelopeModule,
          wasmBinary,
          lookupUrls: () => (options.useStun ? iceUrls() : []),
          view: () => view,
          door: () =>
            view?.invitation === wanted && view.host === self
              ? { record: door.record, holders: [self] }
              : undefined,
          reachable: () => false,
          secrets: () => ({
            epoch: door.record.epoch,
            keys: door.keys,
            doorKey: door.doorKey,
          }),
          instances: () => linkInstances(known),
          connect: options.door!.connect,
          admit: (request, carrier, knockId, signal) =>
            admissionLanes.run("link", () =>
              admitAtLinkDoor(wanted, known, carrier, request, knockId, signal),
            ),
          // One eligible holder, the coordinator: nothing to tell the room.
          announce: () => {},
          pass: () => {},
          contacted: (origin) => contactedOperator(origin),
          // Whoever has the link can hold its door. That only denies the
          // door: the link's introduction is untouched, and the page learns.
          notice: (notice) => {
            if (notice === "squatted")
              options.door?.onNotice?.("link-squatted");
          },
          changed: () => changed(),
          admitting: coordinatorAdmits,
          probeMs: options.door!.probeMs,
          // The link's secret is not guessed: no window of refusals, only
          // the bound on knocks in flight.
          refusals: new DoorRefusals(Infinity),
        });
        linkKeeper = { ticket: wanted, keeper };
        keeper.schedule(0);
      })
      .catch(() => {})
      .finally(() => {
        if (linkDoorFor === wanted && !linkKeeper) linkDoorFor = "";
      });
  }
  /**
   * A member left for good while the door was on (`doorStale`): it knew the
   * words, and perhaps the key. The coordinator gives the door new words or
   * closes it (rotateDoor), retrying with backoff until the room certifies
   * one or the other.
   */
  let rotationTimer: ReturnType<typeof setTimeout> | undefined;
  let rotationTries = 0;
  function scheduleDoorRotation() {
    const v = view;
    if (
      !options.door ||
      closed ||
      leaveToken ||
      rotationTimer !== undefined ||
      v?.host !== self ||
      !localMember() ||
      checkingReturnHead ||
      v.door?.state !== "on" ||
      !v.doorStale
    )
      return;
    rotationTimer = setTimeout(
      () => {
        rotationTimer = undefined;
        const current = view;
        if (
          closed ||
          current?.host !== self ||
          current.door?.state !== "on" ||
          !current.doorStale ||
          doorChanging
        ) {
          if (current?.doorStale) scheduleDoorRotation();
          return;
        }
        void rotateDoor()
          .then(() => {
            rotationTries = 0;
          })
          .catch(() => {
            rotationTries++;
            scheduleDoorRotation();
          });
      },
      rotationTries ? retryDelay(1000, rotationTries) : 0,
    );
  }
  function available(id: string) {
    return online(id) && !interrupted.has(id);
  }
  function isReachable(id: string) {
    return (
      id !== self &&
      !!member(id) &&
      (available(id) ||
        (!!view &&
          view.host !== self &&
          available(view.host) &&
          viaCoordinator.has(id)))
    );
  }
  function snapshot(): DynamicGroupState {
    const voters = view?.members ?? [];
    const members = [...voters, ...(view?.paused ?? [])],
      connected = voters
        .map((m) => m.identity)
        .filter((id) => id !== self && available(id));
    const reachable = voters.map((m) => m.identity).filter(isReachable);
    const relayed = reachable.filter((id) => !available(id));
    const recovering = voters
      .map((m) => m.identity)
      .filter(
        (id) =>
          id !== self &&
          !reachable.includes(id) &&
          (interrupted.has(id) ||
            routeTimers.has(id) ||
            lost.has(id) ||
            waitUntil.has(id)),
      );
    const writable =
      !checkingReturnHead && !closed && !leaveToken && !!localMember();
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
      ...(checkingReturnHead &&
        answeringReturns && { answeringReturns: true as const }),
      ...(!closed &&
        !leaveToken &&
        (localMember() || !!view?.paused?.some((m) => same(m, contact))) &&
        members.length > 1 &&
        !reachable.length && {
          reconnecting: true as const,
          ...(recoveryStage && { recoveryStage }),
        }),
      ...(recovering.length && !closed && !leaveToken ? { recovering } : {}),
      members,
      connected,
      reachable,
      relayed,
      ...(heldRelay?.relayed && { operatorRelay: heldRelay.relay.origin }),
      canSend: writable && reachable.length > 0,
      ...(writable &&
        (voters.some((m) => m.identity !== self) ||
          (offline &&
            view?.paused?.some((m) =>
              offline?.peers.includes(m.identity),
            ))) && {
          canQueueText: true as const,
        }),
      fileWaiting,
      ...(offline && { offlinePeers: offline.peers }),
      pendingTexts: [...outbox.values()].map(
        ({ signed, waiting, copies, audience }) => ({
          id: signed.id,
          audience: [...audience],
          waiting: [...waiting],
          ...(copies && {
            stored: [...waiting].filter((id) => {
              const copy = copies.get(id);
              return (
                copy &&
                copy.expires > Date.now() &&
                copy.confirmed.every(Boolean)
              );
            }),
          }),
        }),
      ),
      ...(unconfirmedTexts.size && { unconfirmedTexts: [...unconfirmedTexts] }),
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
          ...(doorSecrets()?.doorKey && { key: true as const }),
          ...(keeper?.holder()?.origin && {
            holder: keeper.holder()!.holder,
          }),
          ...((pendingDoor || doorChanging) && { pending: true as const }),
          ...(view.doorStale && { stale: true as const }),
        },
      }),
      ...(linkKeeper && { linkDoor: { holding: !!linkKeeper.keeper.held } }),
      canInvite:
        !leaveToken &&
        !closed &&
        admissionQuorum &&
        view?.host === self &&
        allowDirect &&
        !sponsor &&
        !poll,
    };
  }
  function syncCallPeers(state: DynamicGroupState) {
    calls.peers(
      !closed && !leaveToken && localMember()
        ? state.reachable.filter((id) => {
            const path = sendPath(id);
            return path && edges.get(path)?.supportsCalls;
          })
        : [],
      state.members.map((m) => m.identity),
    );
  }
  function changed() {
    scheduleOffline();
    const state = snapshot(),
      encoded = JSON.stringify(state);
    if (encoded !== previousStatus) {
      previousStatus = encoded;
      connectivity.resolve();
      connectivity = deferred<void>();
      syncCallPeers(state);
      options.onState?.(state);
      if (outbox.size) scheduleTexts();
      scheduleAdverts();
      keeper?.schedule();
      syncLinkDoor();
      scheduleDoorRotation();
      scheduleFreshness();
      if (view?.door?.state === "on" || doorOperators.unverified)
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
  function prune(edge: DynamicGroupLink) {
    clearWakeProbe(edge);
    clearTimeout(pendingPeerLinks.get(edge));
    pendingPeerLinks.delete(edge);
    releaseRelay(edge);
    const id =
      edge.peer?.identity ??
      [...edges].find(([, existing]) => existing === edge)?.[0];
    if (id && !member(id) && peerRoutes.get(id) === edge) {
      edge.retirePeerRoutes();
      peerRoutes.delete(id);
      clearRouteTimers(id);
    }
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
        // A two-person host has already signed the current standby's authority.
        // On an explicit channel close it can take over at the next election
        // tick. A larger room waits only until its other members have seen
        // the same close, then elects. An interrupted network still gets the
        // full recovery interval.
        scouted = undefined;
        if (!routeTimers.has(id)) searchPeerRoutes(id);
        const disconnectedAt = edge.link.disconnectedSince ?? Date.now();
        const closedHost =
          id === view?.host &&
          !edge.peerRoutes?.available &&
          edge.link.closedByPeer &&
          edge.link.disconnectedSince === undefined;
        const hostGrace = !closedHost
          ? hostRecoveryGrace
          : view!.members.length > 2
            ? closedHostGrace
            : delegation?.head === view!.head
              ? 0
              : hostRecoveryGrace;
        const deadline =
          id !== view?.host
            ? Date.now() + recoveryGrace
            : disconnectedAt + hostGrace;
        waitUntil.set(id, Math.max(waitUntil.get(id) ?? 0, deadline));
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
    }
    for (const [invitation, known] of inviteEdges)
      if (known === edge) inviteEdges.delete(invitation);
    if (sponsor?.edge === edge && !sponsor.voted) finishInvite(false);
    releaseAbsentArrival();
    if (closed) return;
    if (
      guestInvite &&
      id === guestInvite.coordinator.identity &&
      !localMember()
    ) {
      joinFailed = true;
      joinEnd = new AdmissionEnded("link", edge.endReason);
      clearTimeout(admissionTimer);
      // This browser's own refusal of the room says why; otherwise the link
      // to the coordinator dropped before the room admitted it.
      error(admissionRefusal ? problemOf(admissionRefusal) : "link");
    }
    changed();
    void announceOptions();
    scheduleDirectory();
    scheduleElection();
    scheduleRemoval();
    if (id && view && member(id) && localMember() && !redundant.has(edge))
      scheduleRepair(id);
  }
  /** The operator's relay grant this browser's link to the coordinator
   * was negotiated with (operatorRelay.ts), while the link lives. */
  let heldRelay:
    | {
        relay: OperatorRelay;
        edge: DynamicGroupLink;
        relayed?: true;
        timer?: ReturnType<typeof setTimeout>;
      }
    | undefined;
  function holdRelay(edge: DynamicGroupLink, relay: OperatorRelay) {
    releaseRelay();
    heldRelay = { relay, edge };
    for (const server of relay.servers)
      for (const url of [server.urls].flat()) {
        const address = canonicalIp(iceUrlHost(url) ?? "");
        if (address) grantRelayAddresses.add(address);
      }
  }
  // The relay addresses of grants this browser was given (M3).
  const grantRelayAddresses = new Set<string>();
  /** Operators' relay addresses this browser knows, in canonical form: its
   * grants', and the signed directory's, where each relay role names its
   * public addresses (and its URLs may name some). A host name in a URL
   * gives none: a browser cannot resolve names. */
  function relayAddresses() {
    const addresses = new Set(grantRelayAddresses);
    for (const entry of doorDirectory?.value ?? []) {
      for (const address of entry.roles.relay?.addresses ?? [])
        addresses.add(address);
      for (const url of entry.roles.relay?.urls ?? []) {
        const address = canonicalIp(iceUrlHost(url) ?? "");
        if (address) addresses.add(address);
      }
    }
    return addresses;
  }
  /**
   * A link that may not use a relay runs through none: no relay candidate
   * of its own, and no operator's relay the peer reaches it from (learned
   * as a peer-reflexive address, which candidate filtering cannot stop).
   * Such a link closes, and the room links again or routes through the
   * coordinator. Checked when the link is up and from time to time after,
   * since the peer may move the selected pair.
   */
  function watchPath(edge: DynamicGroupLink) {
    let wait = RELAY_CHECK_MS;
    const check = async () => {
      if (edge.ended || closed) return;
      const relayed = await edge
        .relayed(relayAddresses())
        .catch(() => undefined);
      if (edge.ended) return;
      if (relayed) {
        edge.close("The link ran through an operator's relay.");
        return;
      }
      setTimeout(() => void check(), wait);
      wait = Math.min(wait * 2, 60_000);
    };
    void check();
  }
  /** Return the grant and close its socket: the link it was for is
   * direct, ended, or (without `edge`) the room closed. */
  function releaseRelay(edge?: DynamicGroupLink) {
    const held = heldRelay;
    if (!held || (edge && held.edge !== edge)) return;
    heldRelay = undefined;
    clearTimeout(held.timer);
    held.relay.release();
    if (held.relayed) changed();
  }
  /** Keep the grant while the link's selected path runs through the relay;
   * return it once the browser reports a direct path, at once or later. */
  function watchRelay(held: NonNullable<typeof heldRelay>) {
    const check = async () => {
      if (heldRelay !== held) return;
      const relayed = await held.edge
        .relayed(relayAddresses())
        .catch(() => undefined);
      if (heldRelay !== held) return;
      if (relayed === false) return releaseRelay(held.edge);
      if (relayed && !held.relayed) {
        held.relayed = true;
        changed();
      }
      if (relayed) held.edge.retryDirect();
      held.timer = setTimeout(() => void check(), RELAY_CHECK_MS);
    };
    void check();
  }
  function make(
    offerer: boolean,
    anchor: string,
    ice: boolean | "auto" = options.useStun ?? false,
    path?: LinkPath,
  ) {
    return new DynamicGroupLink(
      {
        identity,
        own: contact,
        wasmBinary,
        certificate,
        groupId,
        anchor,
        useStun: ice,
        adaptiveMedia,
        textBoard: !!boards.length,
        volunteerTexts: !!volunteer,
        lookupUrls: () => iceUrls(),
        scouted: () =>
          scouted && performance.now() - scouted.at < SCOUT_FRESH_MS
            ? scouted.lookup
            : undefined,
      },
      offerer,
      {
        rosterSize: () =>
          (view?.members.length ?? 1) +
          (view?.arriving?.length ?? 0) +
          (view?.paused?.length ?? 0),
        disconnectGraceMs: (edge) => {
          const peer = edge.peer?.identity;
          if (peer && view?.members.length === 2 && member(peer)) return 45_000;
          return peer && peer === view?.host
            ? ROLLING_PROBE_GRACE_MS
            : undefined;
        },
        capabilities: (edge) => {
          if (edge.supportsTextBoard) {
            scheduleDirectory();
            scheduleOffline();
          }
          syncCallPeers(snapshot());
          void prepareRecovery(edge);
        },
        ...(options.recovery && { peerRoutes: attachPeerRoutes }),
        // A reply's link that ran beside one being set up to the same
        // member (acceptAnswer) proved the key: it is that member's link
        // now, and the other attempt ends.
        proven: (edge) => {
          const id = edge.peer?.identity;
          const previous = replacing.get(edge);
          if (previous && id) {
            const current = edges.get(id);
            if (
              !localMember() ||
              !member(id) ||
              !same(edge.peer!, member(id)!) ||
              (current?.ready && current !== previous)
            ) {
              edge.close("The certified member already has another path.");
              return;
            }
            edges.set(id, edge);
            if (current && current !== edge) {
              redundant.add(current);
              current.close("A new direct room connection was authenticated.");
            }
            clearAttempt(id);
            return;
          }
          if (!id || !besideLinks.delete(edge)) return;
          const other = edges.get(id);
          if (other?.ready) {
            // The member came back over the other link first.
            redundant.add(edge);
            edge.close("The member is back over another link.");
            return;
          }
          edges.set(id, edge);
          if (!other) return;
          clearAttempt(id);
          redundant.add(other);
          other.close("The member came back over another link.");
        },
        ready: async (edge) => {
          const remote = edge.peer!;
          if (edge.ended) return;
          verifiedLinks.add(edge);
          interrupted.delete(remote.identity);
          if (remote.identity === view?.host) gaveRelayReturnGrace = false;
          recoveryStage = undefined;
          clearTimeout(pendingPeerLinks.get(edge));
          pendingPeerLinks.delete(edge);
          clearRouteTimers(remote.identity);
          peerSearchUntil = 0;
          clearTimeout(recoveryTimer);
          recoveryTimer = undefined;
          recoveryAttempts = 0;
          roomLostAt = 0;
          recoveryRelay.directTried = false;
          recoveryRelay.signalingTried = false;
          if (heldRelay?.edge === edge) watchRelay(heldRelay);
          if (!edge.relayAllowed) watchPath(edge);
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
          // A guest that holds the seat it asks for and lost what it knew
          // of the room gets the certified history again, with nothing new
          // to grant, whether the room named it or not. A member that knows
          // the room is simply back.
          if (
            sponsor?.edge === edge &&
            sponsor.target === remote.identity &&
            !sponsor.reseat &&
            member(remote.identity)
          )
            finishInvite(true);
          if (
            sponsor?.edge === edge &&
            (!sponsor.target || sponsor.reseat) &&
            view &&
            chain
          ) {
            const active = sponsor;
            const grant = active.reseat
              ? undefined
              : await authorizeRollingJoin(view, remote, signer, active.door);
            // A door arrival is shown, with the chain, that this head is
            // the room's current one.
            const fresh = active.throughDoor
              ? freshBook.attestation(view)
              : undefined;
            await edge.send({
              kind: "welcome",
              genesis: chain.genesis,
              epoch: view.epoch,
              head: view.head,
              ...(grant && { grant }),
              ...(fresh && { fresh }),
            });
            if (active.reseat && sponsor === active) finishInvite(true);
          } else if (view && localMember() && member(remote.identity)) {
            await edge.send({
              kind: "tip",
              epoch: view.epoch,
              head: view.head,
            });
          }
          tellHeld(edge, remote.identity);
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
          // A lost pair may have had no authenticated bridge when it broke.
          // This member can now carry its new offer, including while its
          // coordinator is the very peer it needs to reach.
          reconcile();
          scheduleElection();
          scheduleRemoval();
        },
        frame: (edge, data) => {
          if (
            data.kind === "path-probe" &&
            data.reply === true &&
            clearWakeProbe(edge) &&
            edge.peer &&
            interrupted.get(edge.peer.identity) === edge &&
            edges.get(edge.peer.identity) === edge
          ) {
            interrupted.delete(edge.peer.identity);
            clearRouteTimers(edge.peer.identity);
            changed();
          }
          // Independent links may gather candidates concurrently. Membership
          // changes remain serialized and signal() rechecks the certified head.
          if (data.kind === "signal" || data.kind === "candidate") {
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
            data.kind === "group-text-key" ||
            data.kind === "group-text-copy" ||
            data.kind === "group-text-clear" ||
            data.kind === "group-call" ||
            data.kind === "group-file" ||
            data.kind === "group-chunk" ||
            data.kind === "group-file-have" ||
            data.kind === "group-file-ack" ||
            data.kind === "group-file-receipt" ||
            data.kind === "group-receipt" ||
            data.kind === "group-door" ||
            data.kind === "door-admit" ||
            data.kind === "door-reply" ||
            data.kind === "door-cancel" ||
            data.kind === "door-held" ||
            data.kind === "door-pass" ||
            data.kind === "door-fresh"
          )
            return receive(edge, data);
          const task = serialized.then(() => receive(edge, data));
          serialized = task.catch(() => {});
          return task;
        },
        down: prune,
      },
      path,
    );
  }
  // Control records from one link are read in arrival order.
  async function attachPeerRoutes(
    original: DynamicGroupLink,
    open: OpenPeerRecovery,
  ) {
    const peer = original.peer!;
    const id = peer.identity;
    const anchor = view?.anchor ?? guestInvite?.anchor;
    let provisional:
      | {
          edge: DynamicGroupLink;
          token: string;
          timer: ReturnType<typeof setTimeout>;
        }
      | undefined;
    const eligible = () =>
      !closed &&
      !leaveToken &&
      !!localMember() &&
      !!member(id) &&
      (allowDirect || view?.host === id) &&
      same(member(id)!, peer) &&
      (peerRoutes.get(id) === original || edges.get(id) === original) &&
      view?.anchor === anchor;
    const start = (token: string, offerer: boolean, lookup: boolean) => {
      if (!eligible() || !view || (online(id) && edges.get(id) !== original))
        throw Error("The seat changed during direct recovery.");
      if (provisional) {
        if (provisional.edge.ready)
          throw Error("The seat already reconnected.");
        clearTimeout(provisional.timer);
        provisional.edge.close("Another peer recovery attempt started.");
      }
      // The peer proved it still holds this pair's session key. Allow time
      // to finish its direct handshake before electing a replacement host.
      if (routeTimers.has(id) && !provisional && peerSearchUntil > Date.now())
        peerSearchUntil = Math.max(peerSearchUntil, Date.now() + 3400);
      waitUntil.set(
        id,
        Math.max(waitUntil.get(id) ?? 0, Date.now() + hostRecoveryGrace),
      );
      const edge = make(offerer, view.anchor, lookup && !!options.useStun);
      replacing.set(edge, original);
      const timer = setTimeout(() => {
        if (!edge.ready) edge.close("The direct recovery attempt expired.");
      }, 12_000);
      pendingPeerLinks.set(edge, timer);
      provisional = { edge, token, timer };
      return edge;
    };
    const route = await open({
      eligible,
      preferOffer: self < id,
      connecting: () => {
        const state = provisional?.edge.link.pc.iceConnectionState;
        return state === "connected" || state === "completed";
      },
      carrier: async () => {
        const state = original.link.pc.iceConnectionState;
        if (state === "closed" || state === "failed") return;
        const relayed = await original
          .relayed(relayAddresses())
          .catch(() => undefined);
        if (relayed === false) return "direct";
        if (relayed && original.relayAllowed) return "relay";
        return undefined;
      },
      offer: (token, lookup) =>
        start(token, true, lookup).description("offer", 1500),
      answer: async (token, description, lookup) => {
        const edge = start(token, false, lookup);
        await edge.accept(peer, description, "offer");
        const answer = await edge.description("answer", 1500);
        edge.start();
        return answer;
      },
      accept: async (token, description) => {
        if (!provisional || provisional.token !== token || !eligible()) return;
        const edge = provisional.edge;
        await edge.accept(peer, description, "answer");
        edge.start();
      },
    });
    if (closed || original.ended || !anchor) {
      route.close();
      return;
    }
    const old = peerRoutes.get(id);
    if (old && old !== original) old.retirePeerRoutes();
    peerRoutes.set(id, original);
    original.peerRoutes = route;
    original.link.pc.addEventListener(
      "iceconnectionstatechange",
      () => {
        if (!eligible() || edges.get(id) !== original) return;
        const state = original.link.pc.iceConnectionState;
        if (state === "disconnected" && !interrupted.has(id)) {
          interrupted.set(id, original);
          searchPeerRoutes(id);
          changed();
          reconnectRoom();
        } else if (
          (state === "connected" || state === "completed") &&
          interrupted.get(id) === original
        ) {
          interrupted.delete(id);
          clearRouteTimers(id);
          changed();
        }
      },
      { signal: route.signal },
    );
  }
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
  function scheduleRoomRecovery(probe: boolean) {
    if (recoveryTimer !== undefined || closed || leaveToken) return;
    // Let a returning seat finish its authenticated exchange with the current
    // host before that host looks for a successor at its own invitation.
    // A coordinator that stayed online can still answer the missing guest's
    // return. Keep doing so for the guest's recovery grace before giving up
    // that listener to look for a possible successor. A coordinator restoring
    // its own checkpoint already checks the certified head immediately.
    const guest = probe
      ? view?.members.find((m) => m.identity !== self)
      : undefined;
    const guestGraceLeft = guest
      ? (waitUntil.get(guest.identity) ?? 0) - Date.now()
      : 0;
    const delay = Math.max(
      guestGraceLeft,
      probe
        ? retryDelay(hostRecoveryGrace + 5000, recoveryAttempts)
        : Math.min(
            retryDelay(1500, recoveryAttempts),
            Math.max(5000, returnRetryMs()),
          ),
    );
    recoveryTimer = setTimeout(() => {
      recoveryTimer = undefined;
      reconnectRoom(probe);
    }, delay);
  }
  /** After direct recovery times out, only a door operator this browser
   * already contacted for this room can learn the new network address. */
  function returnDoor(entry?: GroupEntry) {
    const contacted = doorOperators.contactedEntries(doorDirectory?.value);
    if (!contacted) doorDirectory?.ensure();
    if (!options.door || !contacted?.length) return undefined;
    if (entry?.authority && linkDoorInstances(entry, contacted).length)
      return {
        link: { ...entry, authority: entry.authority },
        instances: contacted,
      };
    if (view?.door?.state === "on" && doorWords)
      return {
        name: doorWords.name,
        pin: doorWords.words,
        instances: contacted,
      };
    return undefined;
  }
  function reconnectRoom(findSuccessor = false) {
    if (Date.now() < peerSearchUntil) {
      if (!closed && !leaveToken && recoveryTimer === undefined)
        recoveryTimer = setTimeout(() => {
          recoveryTimer = undefined;
          reconnectRoom(findSuccessor);
        }, peerSearchUntil - Date.now());
      return;
    }
    if (
      !options.recovery ||
      !view ||
      closed ||
      leaveToken ||
      roomRecovery ||
      (!localMember() && !view.paused?.some((m) => same(m, contact))) ||
      view.members.length + (view.paused?.length ?? 0) < 2 ||
      snapshot().connected.length
    )
      return;
    roomLostAt ||= Date.now();
    const before = view;
    const opening = view.invitation && contacts.get(view.invitation)?.entry;
    const possibleSuccessor =
      view.host === self &&
      view.members.length === 2 &&
      standbyAcknowledged &&
      !!view.reusableInvitation &&
      !!opening;
    const probing = findSuccessor && possibleSuccessor && !checkingReturnHead;
    const returningGuest = probing
      ? before.members.find((m) => m.identity !== self)
      : undefined;
    if (
      probing &&
      (sponsor ||
        (returningGuest &&
          (waitUntil.get(returningGuest.identity) ?? 0) > Date.now()))
    ) {
      scheduleRoomRecovery(true);
      return;
    }
    if (
      view.host === self &&
      !(opening && view.reusableInvitation && (checkingReturnHead || probing))
    ) {
      // Answer ordinary returns first. Once an acknowledged standby has lost
      // its link it can become coordinator, even while this tab stays open.
      // A restored coordinator whose room has no link to look behind has
      // nowhere to find a successor: it answers at once.
      answerReturns();
      syncRecoveryListener();
      if (possibleSuccessor) scheduleRoomRecovery(true);
      return;
    }
    // A restored coordinator looks for its successor briefly, then answers.
    const checkingHost = checkingReturnHead && view.host === self && !probing;
    const controller = new AbortController();
    roomRecovery = controller;
    if (probing) {
      // Pause our own introduction listener while looking for the successor.
      // Returning uses the same pinned room and certified chain as a reload.
      checkingReturnHead = true;
      changed();
    }
    const host = view.host;
    let attempted = false;
    void (async () => {
      const { enterGroup, recoveryOpeningAllowed } =
        await import("./groupIntroduction");
      if (controller.signal.aborted || snapshot().connected.length) return;
      // The room invitation follows certified changes of coordinator.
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
      const active = AbortSignal.any([
        lifetime.signal,
        controller.signal,
        AbortSignal.timeout(
          probing ? 25_000 : checkingHost ? 10_000 : recoveryGrace,
        ),
      ]);
      const fastReturn = fastReload;
      fastReload = false;
      // The signed directory determines which operators this member may use.
      // Let a local directory load finish without holding up a blind return.
      if (
        fastReturn &&
        doorDirectory &&
        doorOperators.contactedEntries(doorDirectory.value) === undefined
      ) {
        const loading = doorDirectory.ensure();
        if (loading)
          await until(
            loading,
            AbortSignal.any([active, AbortSignal.timeout(250)]),
          ).catch(() => {});
      }
      if (view !== before || snapshot().connected.length) return;
      const door = returnDoor(shared);
      const fastDoor = fastReturn && !!door;
      active.throwIfAborted();
      // A successor holds the link's door. With that door to ask, a restored
      // coordinator answers its members at once and keeps knocking. Without
      // one it first looks for a successor at the room's contact.
      if (checkingHost && door) answerReturns();
      const introduce = async () => {
        // While it answers returns at this contact it would meet itself.
        if (!returningEntry || answeringReturns) return false;
        attempted = true;
        recoveringWith("introduction");
        try {
          await enterGroup({
            entry: returningEntry,
            group: api,
            host: false,
            lookup: Boolean(options.useStun),
            lookupUrls: iceUrls(),
            roomReturn: true,
            membersOnly: !shared,
            signal: door
              ? AbortSignal.any([
                  active,
                  AbortSignal.timeout(returnIntroductionMs),
                ])
              : active,
          });
          return true;
        } catch {
          active.throwIfAborted();
          return false;
        }
      };
      if (
        !fastDoor &&
        (!door || !recoveryRelay.directTried) &&
        (await introduce())
      )
        return;
      if (door && view === before && !snapshot().connected.length) {
        attempted = true;
        recoveringWith("door");
        // A missing door can immediately yield to the blind introduction.
        // Once the door presents a verified room, leave time for cellular ICE.
        const firstKnock =
          fastDoor && returningEntry ? new AbortController() : undefined;
        const knockTimer =
          firstKnock && setTimeout(() => firstKnock.abort(), 2200);
        try {
          await enterThroughDoor({
            ...door,
            ...(firstKnock && {
              onStep: (step) => {
                if (step === "waiting" || step === "retrying")
                  firstKnock.abort();
              },
            }),
            group: async (invite) => {
              clearTimeout(knockTimer);
              // The sealed door exchange has just proved the coordinator's
              // one-use key, issued for this knock, and checked its room.
              if (
                view === before &&
                invite.anchor === before.anchor &&
                member(host) &&
                same(invite.coordinator, member(host)!)
              )
                waitUntil.set(host, Date.now() + hostRecoveryGrace);
              return api;
            },
            seat: { identity: self, view: before },
            seatFor: { own: async () => ({ identity, certificate }) },
            keepsRoom: true,
            relayOnReturn: firstKnock ? undefined : recoveryRelay,
            retryMs: returnRetryMs,
            onRoute: (stage) => {
              recoveringWith(stage);
              // A previously contacted door completed its PIN exchange and
              // obtained a grant. Give this return one bounded opportunity
              // to open its direct path before electing a replacement host.
              if (
                !gaveRelayReturnGrace &&
                stage !== "relay-busy" &&
                view === before &&
                host !== self &&
                !online(host)
              ) {
                gaveRelayReturnGrace = true;
                waitUntil.set(
                  host,
                  Math.max(
                    waitUntil.get(host) ?? 0,
                    Date.now() + hostRecoveryGrace,
                  ),
                );
              }
            },
            connect: options.door?.connect,
            wasmBinary,
            signal: firstKnock
              ? AbortSignal.any([
                  active,
                  firstKnock.signal,
                  AbortSignal.timeout(7000),
                ])
              : AbortSignal.any([active, AbortSignal.timeout(returnDoorMs)]),
          });
          return;
        } catch {
          active.throwIfAborted();
        } finally {
          clearTimeout(knockTimer);
        }
      }
      if (
        fastDoor &&
        view === before &&
        !snapshot().connected.length &&
        (await introduce())
      )
        return;
      if (!returningEntry && self !== host && recoveryLinks.has(host)) {
        attempted = true;
        await recoverCoordinator(host, active);
      }
    })()
      .catch(() => {})
      .finally(() => {
        if (roomRecovery === controller) roomRecovery = undefined;
        // A timeout cannot establish which member holds the current head.
        // Only a certified change or a matching tip from a member clears
        // the same fence that protects a coordinator returning from reload.
        if (
          closed ||
          leaveToken ||
          snapshot().connected.length ||
          view !== before
        )
          return;
        // Nobody held the room's door or answered at its contact, or there
        // was neither to ask.
        if (checkingHost) answerReturns();
        if (!attempted) return;
        if (!probing && !recoveryAttempts) {
          error("seat-lost");
        }
        recoveryAttempts++;
        recoveringWith("waiting");
        scheduleRoomRecovery(probing);
      });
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
          lookupUrls: iceUrls(),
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
      (!checkingReturnHead || answeringReturns) &&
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
          lookupUrls: iceUrls(),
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
        boardPeers: [...edges]
          .filter(([id, edge]) => member(id) && edge.supportsTextBoard)
          .map(([id]) => id),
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
      if (f.grant) {
        const grant = await checkDirect(v, f.grant);
        if (grant.from !== from || v !== view) return;
        consents.set(from, grant);
      }
      // After its consent is stored: while this coordinator allows direct
      // links, a member without one is no standby.
      if (v.members.length === 2 && !standbyAcknowledged) {
        issuingDelegation = "";
        void prepareStandby();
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
    pathsHead = v.head;
    viaCoordinator.clear();
    for (const id of ready) viaCoordinator.add(id);
    boardPeers.clear();
    if (Array.isArray(f.boardPeers) && f.boardPeers.length <= v.members.length)
      for (const id of f.boardPeers)
        if (viaCoordinator.has(id)) boardPeers.add(id);
    scheduleOffline();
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
      !bridges(id).length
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
  function bridges(id: string) {
    const peers =
      view?.members
        .filter(
          (m) =>
            m.identity !== self &&
            m.identity !== id &&
            edges.get(m.identity)?.ready,
        )
        .map((m) => m.identity) ?? [];
    const host = view?.host;
    return host && peers.includes(host)
      ? [host, ...peers.filter((peer) => peer !== host)]
      : peers;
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
    const opening = view;
    const carriers = await Promise.all(
      bridges(id).map(async (via) => {
        const edge = edges.get(via);
        const relay = await edge
          ?.relayed(relayAddresses())
          .catch(() => undefined);
        return { via, edge, relay };
      }),
    );
    if (closed || view !== opening || edges.has(id)) return;
    const liveCarriers = carriers.filter(
      ({ via, edge }) => edge?.ready && edges.get(via) === edge,
    );
    const available = [
      ...liveCarriers.filter((c) => c.relay === false),
      ...liveCarriers.filter((c) => c.relay !== false),
    ];
    if (!available.length) return;
    const attempt = (retryCounts.get(id) ?? 0) + 1;
    const { via, relay } = available[(attempt - 1) % available.length];
    if (relay !== false && Date.now() < peerSearchUntil) {
      scheduleRepair(id);
      return;
    }
    retryCounts.set(id, attempt);
    const help = !!options.useStun && attempt > available.length;
    const edge = make(true, view.anchor, help),
      token = newDynamicGroupId(),
      head = view.head;
    bindAttempt(id, via, token, edge, !help);
    try {
      const description = await edge.description("offer");
      live();
      if (view.head !== head || !member(id)) throw new Error("Changed roster");
      await route(via, {
        kind: "signal",
        retry: help,
        from: self,
        to: id,
        via,
        token,
        head,
        description,
      });
      trickleThrough(edge, via, id, token);
    } catch {
      edge.close("Could not establish a direct member connection.");
    }
  }
  /** Send a member link's candidates after its description, through the
   * member that carried the description. */
  function trickleThrough(
    edge: DynamicGroupLink,
    via: string,
    to: string,
    token: string,
  ) {
    edge.onCandidate((candidate) => {
      if (edges.get(to) !== edge) return;
      void route(via, {
        kind: "candidate",
        from: self,
        to,
        via,
        token,
        candidate,
      }).catch(() => {});
    });
  }
  /** A member's trickled candidate: passed on as its description was, or
   * applied to the link attempt its token names. */
  async function candidate(source: string, f: DynamicFrame) {
    if (
      !view ||
      !localMember() ||
      !isGroupIdentity(f.from) ||
      !isGroupIdentity(f.to) ||
      !isGroupIdentity(f.via) ||
      !validRollingRoomId(f.token) ||
      !member(f.from) ||
      !member(f.to) ||
      !member(f.via) ||
      new Set([f.from, f.to, f.via]).size !== 3 ||
      !permitted(f.from, f.to) ||
      (f.candidate !== null && typeof f.candidate !== "string")
    )
      return;
    if (f.via === self) {
      if (source !== f.from || !edges.get(f.to)?.ready) return;
      await route(f.to, f).catch(() => {});
      return;
    }
    if (!allowDirect || f.to !== self || source !== f.via) return;
    const a = attempts.get(f.from),
      edge = edges.get(f.from);
    if (!a || !edge || a.id !== f.token || a.via !== source) return;
    // One the link refuses (too many, malformed) is dropped.
    await edge.addCandidate(f.candidate).catch(() => {});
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
        !!options.useStun && f.retry === true,
      );
      bindAttempt(id, source, f.token, edge, f.retry !== true);
      try {
        await edge.accept(contactPin, description, "offer");
        const answer = await edge.description("answer");
        if (view.head !== f.head || !member(id))
          throw new Error("Changed roster");
        await route(source, { ...f, from: self, to: id, description: answer });
        trickleThrough(edge, source, id, f.token);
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
    for (const [id, edge] of peerRoutes) {
      // Initial capabilities can arrive while a guest still awaits its seat.
      // Retire only a pair whose previously certified seat was removed.
      const departed = previous.members.some(
        (m) =>
          (m.identity === self || m.identity === id) && !member(m.identity),
      );
      if (!departed) continue;
      edge.retirePeerRoutes();
      peerRoutes.delete(id);
      clearRouteTimers(id);
    }
    if (localMember()) headConfirmed();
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
    // Someone took a seat: this browser, or a member it has just learned of.
    const seated = verified.members.filter(
      (m) => !previous.members.some((p) => p.identity === m.identity),
    );
    if (seated.length) report.record("admitted");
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
    boardPeers.clear();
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
        guest = stale.edge.peer?.identity,
        authorized = !!guest && !!member(guest);
      // A guest the room has added is on its way to its seat. Another
      // change moves the head it must sign, and ends nothing.
      if (!guest || !arriving(guest)) {
        finishInvite(authorized);
        if (!authorized)
          stale.edge.close(
            "The roster changed before this invitation was accepted.",
          );
      }
    }
    releaseAbsentArrival();
    // A restored seat gets a quiet period before it can be paused again.
    for (const seat of previous.paused ?? [])
      if (member(seat.identity)) pauseLimiter.restored(seat.identity);
    // A retired seat takes its prekeys and pending envelopes with it.
    for (const before of [...previous.members, ...(previous.paused ?? [])])
      if (!retainsSeat(before.identity)) {
        offered.delete(before.identity);
        void offline?.forget(before.identity).catch(() => {});
        void envelopeSession
          ?.then((session) => session.dropPeer(before.identity))
          .catch(() => {});
      }
    for (const before of previous.arriving ?? [])
      if (!member(before.identity) && !arriving(before.identity)) {
        arrivedAt.delete(before.identity);
        if (!outgoingRetirement.has(before.identity))
          edges
            .get(before.identity)
            ?.close("The room retired a seat nobody took.");
      }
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
      verified.door.doorKey ===
        pendingDoor.key.key.publicKey.toBase64(BASE64URL)
    ) {
      doorWords = pendingDoor.words;
      doorKey = pendingDoor.key;
      pendingDoor = undefined;
    }
    if (
      verified.door?.state !== "on" ||
      verified.door.epoch !== previous.door?.epoch
    ) {
      doorShared.clear();
      heldFrames.clear();
      pendingHeld.clear();
    }
    queueMicrotask(() => void shareDoorSecrets());
    for (const m of seated) {
      const edge = edges.get(m.identity);
      if (edge) tellHeld(edge, m.identity);
    }
    // Who holds the door, told while this browser's seat was on its way.
    if (seated.some((m) => m.identity === self)) replayHeld();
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
      joinEnd = new AdmissionEnded(
        "retired",
        Error("The certified chain no longer seats this browser."),
      );
      retireFiles();
      if (leaveToken) leaveConfirmed.resolve();
      else error("retired");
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
    void takeSeat().catch(() => {});
    scheduleSeatExpiry();
    // Every member advertises a newly installed certificate. A recipient that
    // missed the coordinator's commit can recover through any surviving edge.
    clearTimeout(tipTimer);
    tipTimer = setTimeout(() => {
      if (closed || view !== verified) return;
      for (const [id, edge] of edges)
        if (edge.ready && (member(id) || arriving(id))) {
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
      cert.proposal.type === "seat"
        ? cert.proposal.member
        : cert.proposal.type === "add"
          ? cert.proposal.grant.member.identity
          : undefined,
    );
    return true;
  }
  /** The room added this browser. Its signature over the head that says so
   * is the proof that it learned of it, and the coordinator certifies that
   * as its seat. A new head needs a new signature, so every install asks
   * again. */
  async function takeSeat() {
    const v = view,
      host = v && edges.get(v.host);
    if (!v || closed || !arriving(self) || !host?.ready) return;
    const proposal = await proveRollingSeat(v, signer);
    if (view === v) await host.send({ kind: "seat", proposal });
  }
  /** The guest was added and its link is gone before it took its seat. Free
   * the coordinator to invite again; the seat waits for the guest's
   * return. */
  function releaseAbsentArrival() {
    const guest = sponsor?.edge.peer?.identity;
    if (
      sponsor &&
      guest &&
      arriving(guest) &&
      edges.get(guest) !== sponsor.edge
    )
      finishInvite(false);
  }
  // A seat nobody took counts toward nothing, so it can wait as long as its
  // browser could still return as that identity, and no longer.
  const arrivedAt = new Map<string, number>();
  let seatTimer: ReturnType<typeof setTimeout> | undefined;
  function scheduleSeatExpiry() {
    clearTimeout(seatTimer);
    seatTimer = undefined;
    const waiting = view?.arriving;
    if (closed || leaveToken || !view || view.host !== self || !waiting?.length)
      return;
    for (const seat of waiting)
      if (!arrivedAt.has(seat.identity))
        arrivedAt.set(seat.identity, Date.now());
    const due = (id: string) => arrivedAt.get(id)! + seatWaitMs;
    seatTimer = setTimeout(
      () => {
        seatTimer = undefined;
        const v = view,
          late = v?.arriving?.find((seat) => due(seat.identity) <= Date.now());
        if (!v || !late || closed || v.host !== self) return;
        const work = serialized.then(async () => {
          if (view === v) await begin(await rollingDeparture(v, late.identity));
        });
        serialized = work.catch(() => {});
        // Another change in progress wins; ask again once it has settled.
        void work.finally(() => {
          if (view === v && !closed && !seatTimer)
            seatTimer = setTimeout(scheduleSeatExpiry, retryDelay(450, 3));
        });
      },
      Math.max(
        0,
        Math.min(...waiting.map((seat) => due(seat.identity))) - Date.now(),
      ),
    );
  }
  type Sync = {
    suffix: HistorySuffix;
    base?: RollingView;
    /** The view the history starts from: this browser's, or the room's
     * first. */
    founding: RollingView;
    genesis: RollingGenesis;
    grant?: RollingGrant;
    /** Members' freshness signatures, as the coordinator's welcome had them. */
    fresh?: unknown;
    timeout?: ReturnType<typeof setTimeout>;
  };
  const syncing = new Map<DynamicGroupLink, Sync>();
  // The link each outstanding invitation negotiates, for its candidates.
  const inviteEdges = new Map<string, DynamicGroupLink>();
  // The door each arriving link came through, for the check at its head.
  const arrivalDoors = new WeakMap<DynamicGroupLink, AdmissionDoor>();
  const admissionTickets = new WeakMap<
    DynamicGroupLink,
    { ticket: string; parent: string }
  >();
  /** Why this browser's own admission was refused, for waitForAdmission. */
  let admissionRefusal: unknown;
  /** A step of this browser's own admission over `edge`: a refusal is kept
   * for the page before the link closes. */
  async function admissionStep(s: Sync, step: Promise<void>) {
    try {
      await step;
    } catch (cause) {
      if (s.grant || !s.base) admissionRefusal ??= cause;
      throw cause;
    }
  }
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
        if (s.grant || !s.base) {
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
    const invite = s.base ? returnOffers.get(edge) : guestInvite;
    // A first history with nothing granted: the coordinator says this
    // identity already holds a seat, which this browser had lost sight of.
    const reseat = !s.grant && !s.base && !view && !!invite;
    if (s.grant || reseat) {
      const verified = suffix.view;
      if (
        (s.base
          ? view !== s.base || !verified.paused?.some((m) => same(m, contact))
          : !!view) ||
        !invite ||
        !edge.peer
      )
        throw Error("This invitation belongs to another host.");
      // The one admission check, whatever door carried this link here.
      await verifyAdmissionHead({
        verified,
        roomId: groupId,
        head: invite.head,
        peer: edge.peer,
        ticket: admissionTickets.get(edge),
        grant: s.grant,
        door: arrivalDoors.get(edge),
        returning: !!s.base,
        fresh: s.fresh,
        ...(reseat && { seat: contact }),
      });
      if (closed || syncing.has(edge) || (s.base ? view !== s.base : !!view))
        return;
      if (!s.grant) {
        // The seat is this identity's already. Take the room's history as
        // it stands; a seat not yet taken is proven by takeSeat.
        view = s.founding;
        chain = { genesis: s.genesis, certificates: [] };
        install(verified, suffix.certificates);
        changed();
        return;
      }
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
      founding: view,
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
    // A member that keeps its address from others (R2) is no standby while
    // this coordinator allows direct links.
    if (allowDirect && !consents.has(backup.identity)) return;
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
      p.proposal.type === "add"
        ? p.proposal.grant.member.identity
        : p.proposal.type === "seat"
          ? p.proposal.member
          : undefined;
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
    // The invitation is done once its guest is a member. A newcomer is
    // only added by now, and its seat follows.
    if (
      candidate &&
      candidate === sponsor?.edge.peer?.identity &&
      member(candidate)
    )
      finishInvite(true);
    void Promise.allSettled(
      [...edges]
        .filter(
          ([id, e]) =>
            e.ready && id !== candidate && (!!member(id) || !!arriving(id)),
        )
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
    // Retiring a seat nobody took needs no observed disconnect.
    if (p.type === "remove" && arriving(p.departed)) return {};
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
          await begin(await rollingDeparture(view, id, true));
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
          (v.members.length > 2 && !election.prepared(v)) ||
          (!allowDirect && directMemberOnline())
        )
          return;
        await begin(await rollingHandoff(v, self, true));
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
    if (f.kind === "room-media") {
      if (
        !leaveToken &&
        localMember() &&
        member(from) &&
        sendPath(from) === from &&
        edge.supportsAdaptiveMedia
      )
        calls.receiveNative(edge, f);
      return;
    }

    if (
      f.kind === "history-request" &&
      chain &&
      (member(from) ||
        arriving(from) ||
        sponsor?.edge === edge ||
        outgoingRetirement.has(from))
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
      await admissionStep(
        s,
        s.suffix.accept(f).then(() => endPage(edge, s)),
      );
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
        founding: base,
        genesis: chain?.genesis ?? (f.genesis as RollingGenesis),
        grant: f.grant as RollingGrant | undefined,
        fresh: f.fresh,
        suffix: new HistorySuffix(base, joining.head, f.epoch),
      };
      syncing.set(edge, s);
      await admissionStep(s, endPage(edge, s));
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
    if (f.kind === "seat" && view && self === view.host && arriving(from)) {
      // A proof for an earlier head proves nothing now. The member signs
      // again when it installs this one.
      if ((f.proposal as RollingProposal | undefined)?.parent !== view.head)
        return;
      const p = await verifyRollingProposal(view, f.proposal);
      if (p.type !== "seat" || p.member !== from)
        throw new Error("Invalid seat proof.");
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
    if (f.kind === "group-text-clear") {
      if (volunteer && localMember() && f.bytes?.length === 32)
        await volunteer.clear(
          new Uint8Array(await crypto.subtle.digest("SHA-256", f.bytes)),
        );
      return;
    }
    if (f.kind === "group-text-copy") {
      if (
        !offline ||
        !localMember() ||
        !f.bytes ||
        f.bytes.length > TEXT_BOARD_MAX_BYTES
      )
        return;
      if (f.keep === true && typeof f.expires === "number") {
        await volunteer?.keep({ cell: f.bytes, expires: f.expires });
      } else if (f.keep === false) await inbox.accept(f.bytes).catch(() => {});
      return;
    }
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
        headConfirmed();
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
      view.members.length === 2 &&
      // R2: never a standby while the other member allows direct links.
      (allowDirect || !consents.has(from))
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
          error("door-suite");
          close();
          return;
        }
        throw cause;
      }
      return;
    }
    if (!localMember()) {
      // Told who holds the door before its own seat arrived: read once it
      // is seated (install).
      if (f.kind === "door-held" && arriving(self))
        pendingHeld.keep(view, edge, from, f);
      return;
    }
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
      // R2: a member that keeps its address from others never coordinates
      // while one that allows direct links is reachable.
      if (
        p.type === "handoff" &&
        p.successor !== self &&
        !consents.has(p.successor) &&
        directMemberOnline()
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
    if (f.kind === "candidate") {
      await candidate(from, f);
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
    if (f.kind === "door-fresh") {
      await onDoorFresh(from, f);
      return;
    }
    if (f.kind === "door-request") {
      await onDoorRequest(f);
      return;
    }

    if (f.kind === "paths" || f.kind === "path-request") {
      await paths(from, f);
      return;
    }
    if (
      f.kind === "group-text-key" ||
      f.kind === "group-text" ||
      f.kind === "group-call" ||
      f.kind === "group-file" ||
      f.kind === "group-chunk" ||
      f.kind === "group-door"
    ) {
      await onSealed(from, f);
      return;
    }
    if (
      f.kind === "group-file-have" ||
      f.kind === "group-file-ack" ||
      f.kind === "group-file-receipt"
    ) {
      await onFileControl(from, f);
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
  const textReceiptData = (id: string) =>
    encoder.encode(JSON.stringify(["p2party/one-room/text-receipt", id]));
  /** A sealed record: one part per recipient, each sealed for it alone.
   * The coordinator passes each target its own part and opens only its
   * own. */
  async function onSealed(source: string, f: DynamicFrame) {
    const current = view;
    if (!current || !localMember()) return;
    const author = f.author,
      index = f.index;
    if (
      typeof author !== "string" ||
      author === self ||
      !member(author) ||
      (source !== author && source !== current.host) ||
      typeof index !== "number" ||
      !Number.isSafeInteger(index) ||
      index < 0 ||
      (f.kind === "group-call"
        ? index > 4096
        : f.kind === "group-chunk"
          ? index < 1
          : index !== 0)
    )
      return;
    heard(source, author);
    const session = await envelopes();
    if (!session || view !== current) return;
    const seats = current.members.length + (current.paused?.length ?? 0);
    const parts = readParts(f, seats);
    if (
      self === current.host &&
      source === author &&
      Array.isArray(f.targets) &&
      f.targets.length <= seats
    ) {
      const { parts: _parts, targets: _targets, bytes: _bytes, ...header } = f;
      const targets = [...new Set(f.targets)].filter(
        (id): id is string =>
          typeof id === "string" &&
          id !== source &&
          id !== self &&
          !!member(id) &&
          online(id),
      );
      void Promise.allSettled(
        targets.map(async (to) => {
          const name = (await session.digest(to)).hex;
          const part = parts.find((p) => p.to === name);
          if (part && !closed && view === current)
            return route(to, packParts(header, [part]));
          return undefined;
        }),
      );
    }
    const own = parts.find((p) => p.to === session.self.hex);
    if (!own) return;
    if (f.kind === "group-call") {
      await calls.receive(author, index, own).catch(() => {});
      return;
    }
    if (f.kind === "group-chunk") {
      if (!fileReceiver.knows(author, own.envelope)) {
        // This tab reloaded since the envelope was sealed: ask again.
        void session.askReseal(author, own.envelope).catch(() => {});
        return;
      }
      await fileReceiver
        .chunk(author, own.envelope, index - 1, own.body)
        .catch(() => {});
      return;
    }
    // "unknown": this tab reloaded or reset after the author drew its
    // prekey. A capsule or body that fails to open after a pair reset, or
    // one damaged on the way, gets the same answer: ask for a fresh envelope.
    const key = await session
      .openKey(author, own.envelope, own.capsule)
      .catch(() => "unknown" as const);
    const plain =
      key === "unknown"
        ? undefined
        : await key.open(0, own.body).catch(() => undefined);
    if (closed || view !== current) return;
    if (key === "unknown" || !plain) {
      void session.askReseal(author, own.envelope).catch(() => {});
      return;
    }
    if (f.kind === "group-text-key") {
      try {
        if (!offline || f.head !== current.head || f.epoch !== current.epoch)
          return;
        await offline.accept(author, current, plain);
        if (!retainsSeat(author)) await offline.forget(author);
        changed();
      } catch {
        /* Wait for another authenticated key offer. */
      } finally {
        plain.fill(0);
      }
      return;
    }
    if (f.kind === "group-door") {
      await onDoorSecret(author, plain);
      return;
    }
    if (f.kind === "group-file") {
      await fileReceiver
        .manifest(author, own.envelope, key, plain)
        .catch(() => {});
      return;
    }
    const v =
      f.head === current.head ? current : await messageView(f.epoch, f.head);
    const roster = v ? [...v.members, ...(v.paused ?? [])] : [];
    if (!v || view !== current || !roster.some((m) => m.identity === self))
      return;
    const signed = await verifyRollingText(v, readSignedText(plain), self);
    if (
      closed ||
      current !== view ||
      !member(signed.from) ||
      signed.from !== author
    )
      return;
    // A predecessor may arrive on this same link while we wait.
    void showText(signed)
      .then((id) => {
        if (id === signed.id && !closed && view === current)
          return acknowledge(signed, key, own.envelope);
        return undefined;
      })
      .catch(() => {});
  }
  function showText(signed: RollingText) {
    const w = received.get(signed.from) ?? new RollingTextWindow();
    received.set(signed.from, w);
    const signal = epoch.signal;
    const name = signed.from + "/" + signed.n;
    let applying = receivingTexts.get(name);
    if (!applying) {
      // Texts after this one now wait for it for as long as it takes.
      textOrder.arrived(signed.from, signed.n);
      applying = (async () => {
        const path = ["received-text", signed.from, signed.n];
        const prior = storage
          ? await storage.get<string>(path)
          : volatileTexts.get(name);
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
        else volatileTexts.set(name, signed.id);
        textOrder.shown(signed.from, signed.n);
        return signed.id;
      })()
        .catch((e: unknown) => {
          textOrder.abandoned(signed.from, signed.n);
          throw e;
        })
        .finally(() => receivingTexts.delete(name));
      receivingTexts.set(name, applying);
    }
    return applying;
  }
  /** This member's receipt for a delivered text: a token of its own content
   * key, which only it and the author hold, so no forwarder can forge it. */
  async function acknowledge(
    signed: RollingText,
    key: import("./groupEnvelopeApi").GroupContentKey,
    envelope: string,
  ) {
    const name = signed.from + "/" + signed.id + "/" + envelope;
    let frame = sentReceipts.get(name);
    if (!frame) {
      frame = {
        kind: "group-receipt",
        from: self,
        to: signed.from,
        id: signed.id,
        envelope,
        token: (await key.receipt(textReceiptData(signed.id))).toHex(),
      };
      sentReceipts.set(name, frame);
      if (sentReceipts.size > 512)
        sentReceipts.delete(sentReceipts.keys().next().value!);
    }
    const to = sendPath(signed.from);
    if (to) await route(to, frame).catch(() => {});
  }
  async function onReceipt(source: string, f: DynamicFrame) {
    const current = view;
    if (
      !current ||
      !localMember() ||
      typeof f.from !== "string" ||
      typeof f.to !== "string" ||
      typeof f.id !== "string" ||
      !member(f.from) ||
      !member(f.to)
    )
      return;
    if (f.to !== self) {
      if (current.host === self && source === f.from && online(f.to))
        await route(f.to, f).catch(() => {});
      return;
    }
    if (source !== f.from && source !== current.host) return;
    const job = outbox.get(f.id);
    const sealed = job?.sealed?.get(f.from);
    if (
      !job ||
      !sealed ||
      !job.waiting.has(f.from) ||
      sealed.part.envelope !== f.envelope ||
      sealed.token !== f.token
    )
      return;
    heard(source, f.from);
    job.waiting.delete(f.from);
    const stored = job.copies?.get(f.from);
    if (stored && offline && stored.expires > Date.now()) {
      // The recipient may have received this via the live link without
      // ever having opened the stored copy.
      void offline
        .sentProof(f.from, job.signed, stored.cell)
        .then((proof) => proof && clearCopy(proof, stored.expires))
        .catch(() => {});
    }
    job.copies?.delete(f.from);
    job.confirmations?.get(f.from)?.resolve(true);
    report.record("first-ack");
    if (!job.waiting.size) outbox.delete(job.signed.id);
    await saveText(job);
    changed();
    // A confirmed text frees a place in this recipient's window.
    scheduleTexts();
  }
  /** Send each recipient its own part: directly, or through the coordinator,
   * which gets its own part and the parts of the members it forwards to. */
  async function dispatchParts(
    v: RollingView,
    header: { kind: string; [key: string]: unknown },
    parts: ReadonlyMap<string, SealedPart>,
    throughHost = false,
    audience?: ReadonlySet<string>,
  ) {
    const direct: string[] = [],
      relayed: string[] = [];
    for (const id of parts.keys()) {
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
    await Promise.allSettled(
      direct.map(async (id) => {
        const forwarding = id === v.host ? relayed : [];
        const list = [
          ...(parts.has(id) ? [parts.get(id)!] : []),
          ...forwarding.map((to) => parts.get(to)!),
        ];
        if (!list.length) return;
        await route(
          id,
          packParts(
            { ...header, ...(forwarding.length && { targets: forwarding }) },
            list,
          ),
        );
      }),
    );
  }
  /** Seal a queued text for each recipient that has no copy yet, each under
   * its own key, then send. A recipient without this tab's share of its
   * prekeys waits in the outbox. */
  async function sendText(
    v: RollingView,
    job: QueuedText,
    targets: string[],
    throughHost: boolean,
  ) {
    const session = await envelopes();
    if (!session) return;
    const sealed = (job.sealed ??= new Map());
    for (const id of targets) {
      if (sealed.has(id)) continue;
      const one = await session.sealFor(id, epoch.signal);
      if (!one) continue;
      try {
        sealed.set(id, {
          part: {
            to: one.digest,
            envelope: one.envelope,
            capsule: one.capsule,
            body: await one.key.seal(0, packSignedText(job.signed)),
          },
          token: (
            await one.key.receipt(textReceiptData(job.signed.id))
          ).toHex(),
        });
      } finally {
        one.key.wipe();
      }
    }
    if (outbox.get(job.signed.id) !== job || view !== v || closed) return;
    const parts = new Map<string, SealedPart>();
    const sentAt = (job.sentAt ??= new Map());
    for (const id of targets) {
      const copy = sealed.get(id);
      if (!copy) continue;
      parts.set(id, copy.part);
      sentAt.set(id, Date.now());
    }
    if (!parts.size) return;
    await dispatchParts(
      v,
      {
        kind: "group-text",
        head: job.signed.head,
        epoch: job.signed.epoch,
        author: self,
        index: 0,
      },
      parts,
      throughHost,
      job.audience,
    );
  }
  function saveText(job: QueuedText) {
    return job.waiting.size
      ? storage?.put(["text-outbox", job.signed.id], {
          signed: job.signed,
          waiting: [...job.waiting],
          ...(job.copies && { copies: job.copies }),
        })
      : storage?.drop("text-outbox", job.signed.id);
  }
  function scheduleTexts(delay = 0) {
    if (closed || !outbox.size || (delay && outboxTimer !== undefined)) return;
    clearTimeout(outboxTimer);
    outboxTimer = setTimeout(() => {
      outboxTimer = undefined;
      void flushTexts().catch(() => error("unsent"));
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
          await markUnconfirmed(job.signed.id);
          job.waiting.delete(id);
          job.copies?.delete(id);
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
  function recipients(queue = false) {
    live();
    const state = snapshot();
    if (!view || !(queue ? state.canQueueText : state.canSend))
      throw Error("Wait for the other group members to become reachable.");
    return { view, targets: state.reachable };
  }
  class UnconfirmedDelivery extends Error {}
  const sharesRoomFiles = () =>
    typeof options.fileSwarming === "function"
      ? options.fileSwarming()
      : options.fileSwarming === true;
  async function sendContentPart(
    to: string,
    header: { kind: string; index: number },
    part: SealedPart,
  ) {
    const v = view,
      path = sendPath(to);
    if (!v || !path) throw Error("The member is unreachable.");
    await route(
      path,
      packParts(
        {
          kind: header.kind,
          author: self,
          head: v.head,
          epoch: v.epoch,
          index: header.index,
          ...(path !== to && { targets: [to] }),
        },
        [part],
      ),
    );
  }
  const roomSeeds = new RoomFileSeeds();
  lifetime.signal.addEventListener("abort", () => roomSeeds.close(), {
    once: true,
  });
  async function forwardRoomChunk(
    manifest: FileManifest,
    targets: readonly string[],
    index: number,
    packed: Uint8Array,
  ) {
    const current = view,
      session = await envelopes();
    if (
      !sharesRoomFiles() ||
      !current ||
      !session ||
      closed ||
      !member(manifest.author)
    )
      return;
    for (const m of current.members) {
      const to = m.identity;
      if (
        to === self ||
        to === manifest.author ||
        !sendPath(to) ||
        !targets.includes((await session.digest(to)).hex)
      )
        continue;
      if (!sharesRoomFiles() || closed || view !== current || !member(to))
        return;
      await roomSeeds.send(
        manifest,
        to,
        index,
        packed,
        AbortSignal.any([lifetime.signal, AbortSignal.timeout(2500)]),
        {
          sealFor: (recipient, active) => session.sealFor(recipient, active),
          sendSealed: sendContentPart,
        },
        () =>
          sharesRoomFiles() &&
          !closed &&
          view === current &&
          !!member(to) &&
          !!member(manifest.author),
      );
    }
  }
  /** Receives files, from their author or any member that re-seals them. */
  const fileReceiver = new FileReceiver({
    forward: options.fileSwarming ? forwardRoomChunk : undefined,
    self,
    anchor: () => view!.anchor,
    signer,
    storage: storage
      ? {
          put: (path, value) => storage.put(path, value),
          putAll: (entries) => storage.putAll(entries),
          fileChunkIds: () => storage.fileChunkIds(),
          get: (path) => storage.get(path),
          list: (...path) => storage.list(...path),
          drop: (...path) => storage.drop(...path),
        }
      : undefined,
    send: (to, frame) => {
      const path = sendPath(to);
      return path
        ? route(path, frame as DynamicFrame)
        : Promise.reject(Error("The member is unreachable."));
    },
    authorOf: async (manifest) => {
      const v = await messageView(manifest.epoch, manifest.head);
      return (
        !!v &&
        [...v.members, ...(v.paused ?? [])].some(
          (m) => m.identity === manifest.author,
        ) &&
        !!member(manifest.author)
      );
    },
    deliver: (author, progress, id) =>
      options.onFile?.(author, progress, author + "/" + id),
    opfs: filesDirectory,
    // Files an earlier session of this room left behind: stored chunks of
    // files no longer being received.
    clean: (keep) => cleanRoomFiles(filesDirectory, keep),
  });
  /** The room retired this browser's membership: its received files go. */
  function retireFiles() {
    roomSeeds.close();
    void dropRoomFiles(filesDirectory);
  }
  /** have, ack and receipt records of a file this tab sends; the
   * coordinator relays them between other members. */
  async function onFileControl(source: string, f: DynamicFrame) {
    const current = view;
    if (
      !current ||
      !localMember() ||
      typeof f.from !== "string" ||
      typeof f.to !== "string" ||
      !member(f.from) ||
      !member(f.to)
    )
      return;
    if (f.to !== self) {
      if (current.host === self && source === f.from && online(f.to))
        await route(f.to, f).catch(() => {});
      return;
    }
    if (source !== f.from && source !== current.host) return;
    heard(source, f.from);
    const sender = fileSender;
    if (!sender) return;
    if (f.kind === "group-file-have")
      await sender.have(f.from, f.envelope, f.missing, f.token);
    else if (f.kind === "group-file-ack")
      await sender.ack(f.from, f.envelope, f.got, f.token);
    else if (f.file === sender.manifest.file && f.root === sender.manifest.root)
      await sender.receipt(f.from, f.signature);
  }
  type OutgoingFile = {
    manifest: FileManifest;
    audience: string[];
    done: string[];
  };
  /** Send a prepared file to every recipient that has not signed for it,
   * each under its own key; resume sends only what each one misses. */
  async function deliverFile(
    job: OutgoingFile,
    file: Blob,
    levels: Uint8Array[][] | undefined,
    signal: AbortSignal,
    confirmed: (bytes: number) => void,
  ) {
    if (sendingFile) throw Error("Wait for the current attachment to finish.");
    sendingFile = true;
    const sender = new FileSender(
      {
        self,
        sealFor: async (to, active) => (await envelopes())?.sealFor(to, active),
        swarm: sharesRoomFiles(),
        sendSealed: sendContentPart,
        reachable: (to) => !!pathTo(to),
        seated: retainsSeat,
        member: (id) => !!member(id),
        verifyReceipt: async (from, manifest, signature) => {
          try {
            await verifyRollingSignature(
              from,
              fileReceiptBytes(manifest.anchor, manifest, from),
              signature,
            );
            return true;
          } catch {
            return false;
          }
        },
        wake: (active) =>
          until(Promise.race([connectivity.promise, stock.promise]), active),
        waiting: (ids) => {
          if (ids.join() === fileWaiting.join()) return;
          fileWaiting = ids;
          changed();
        },
      },
      job.manifest,
      file,
      levels,
      job.audience,
      job.done,
      async (done) => {
        await storage?.put(["outgoing", "job"], { ...job, done });
      },
    );
    fileSender = sender;
    try {
      await sender.run(AbortSignal.any([signal, lifetime.signal]), confirmed);
      await storage?.drop("outgoing");
    } finally {
      if (fileSender === sender) fileSender = undefined;
      sender.close();
      sendingFile = false;
      fileWaiting = [];
      changed();
    }
  }
  function close() {
    if (closed) return;
    closed = true;
    lifetime.abort(Error("The group closed."));
    for (const [edge, timer] of pendingPeerLinks) {
      clearTimeout(timer);
      edge.close();
    }
    pendingPeerLinks.clear();
    for (const edge of wakeProbes.keys()) clearWakeProbe(edge);
    for (const id of routeTimers.keys()) clearRouteTimers(id);
    for (const edge of peerRoutes.values()) edge.retirePeerRoutes();
    peerRoutes.clear();
    clearTimeout(recoveryTimer);
    roomRecovery?.abort();
    lossChecks.reset();
    election.reset();
    clearTimeout(admissionTimer);
    clearTimeout(electionTimer);
    clearTimeout(removalTimer);
    clearTimeout(directoryTimer);
    clearTimeout(outboxTimer);
    clearTimeout(offlineTimer);
    clearTimeout(offlineRetry);
    clearTimeout(storedExpiry);
    offline = undefined;
    offered.clear();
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
    clearTimeout(envelopeRetry);
    keeper?.close();
    linkKeeper?.keeper.close();
    clearTimeout(rotationTimer);
    clearTimeout(freshTimer);
    doorDirectory?.close();
    releaseRelay();
    for (const link of doorLinks.values()) link.cancel();
    doorLinks.clear();
    void envelopeSession?.then((session) => session.destroy()).catch(() => {});
    // What arrived of a file is kept: a page that stays open after the room
    // closes, or opens it again, finds it, and no writable stays open.
    void fileReceiver.flush().catch(() => error("failed"));
    wipeGroupIdentity(identity);
    changed();
  }
  // Live credentials travel only over a negotiated room link, including
  // through a compatible coordinator. A board never sees a key advertisement.
  const offered = new Map<
    string,
    { head: string; edge: DynamicGroupLink; until: number; envelope: string }
  >();
  const offering = new Set<string>();
  const served = new WeakSet<DynamicGroupLink>();
  let offlineTimer: ReturnType<typeof setTimeout> | undefined;
  let offlineRetry: ReturnType<typeof setTimeout> | undefined;
  const posts = new TextPostSchedule();
  let posting = false,
    retryAt = 0;
  let storedExpiry: ReturnType<typeof setTimeout> | undefined;
  let expiring = Infinity;
  function updateStoredExpiry(expires: number) {
    if (closed || expires <= Date.now() || expires >= expiring) return;
    clearTimeout(storedExpiry);
    expiring = expires;
    storedExpiry = setTimeout(() => {
      expiring = Infinity;
      changed();
      for (const job of outbox.values())
        for (const copy of job.copies?.values() ?? [])
          updateStoredExpiry(copy.expires);
    }, expires - Date.now());
  }
  function scheduleOffline() {
    if (
      !boards.length ||
      !storage ||
      closed ||
      leaveToken ||
      !view ||
      !retainsSeat(self)
    )
      return;
    offline ??= new OfflineTextKeys(storage, signer, view.anchor);
    if (offlineTimer !== undefined) return;
    offlineTimer = setTimeout(() => {
      offlineTimer = undefined;
      if (closed || leaveToken || !view || !offline || !retainsSeat(self))
        return;
      const reachable = view.members.map((m) => m.identity).filter(isReachable);
      const participants = view.members.length + (view.paused?.length ?? 0);
      const away = participants > reachable.length + 1;
      void cleanup?.flush().catch(() => {});
      void volunteer?.sync(boards).catch(() => {});
      if (away && offline.canRead) {
        for (const reader of readers)
          if (reader.due())
            void reader.scan((cell) => inbox.accept(cell)).catch(() => {});
      }
      if (localMember()) {
        for (const peer of reachable) {
          const path = sendPath(peer);
          const edge = path && edges.get(path);
          if (
            !edge ||
            !edge.supportsTextBoard ||
            (path !== peer && !boardPeers.has(peer))
          )
            continue;
          if (
            !offering.has(peer) &&
            (offered.get(peer)?.head !== view.head ||
              offered.get(peer)?.edge !== edge ||
              (offered.get(peer)?.until ?? 0) <= Date.now())
          ) {
            offering.add(peer);
            void offerTextKey(offline, peer, edge, view)
              .catch(() => {})
              .finally(() => offering.delete(peer));
          }
          if (volunteer && path === peer && !served.has(edge)) {
            served.add(edge);
            void volunteer
              .sync(boards, true)
              .then(() =>
                volunteer.share(async ({ cell }) => {
                  if (
                    edges.get(peer) !== edge ||
                    !member(peer) ||
                    !localMember()
                  )
                    throw Error("The member moved.");
                  await edge.send({
                    kind: "group-text-copy",
                    keep: false,
                    bytes: cell,
                  });
                }),
              )
              .catch(() => served.delete(edge));
          }
        }
        if (
          away &&
          !posting &&
          outbox.size &&
          !checkingReturnHead &&
          Date.now() >= retryAt
        ) {
          posting = true;
          void storeWaiting(offline)
            .catch(() => {
              retryAt = Date.now() + 15_000;
            })
            .finally(() => {
              posting = false;
            });
        }
      }
      if (!offlineRetry && participants > 1)
        offlineRetry = setTimeout(() => {
          offlineRetry = undefined;
          scheduleOffline();
        }, 5000);
    }, 40);
  }
  async function offerTextKey(
    keys: OfflineTextKeys,
    peer: string,
    edge: DynamicGroupLink,
    v: RollingView,
    readyTicket?: string,
  ) {
    // Never block the key exchange on a remote alert service. If a
    // ticket arrives after the first offer, refresh over a new envelope.
    if (closed || view !== v || !member(peer)) return;
    const session = await envelopes();
    if (!session) return;
    let ticket = readyTicket;
    const pending =
      readyTicket || !(await session.available(peer))
        ? undefined
        : options.textAlerts
            ?.ticket()
            .then((value) => {
              ticket = value;
            })
            .catch(() => {});
    if (closed || view !== v || !member(peer)) return;
    const one = await session.sealFor(peer, lifetime.signal);
    if (!one) {
      // A late ticket may have found the first offer using the last
      // prekey. Retry when the stock has been replenished.
      if (readyTicket) offered.delete(peer);
      return;
    }
    const included = ticket;
    try {
      const plain = await keys.offer(peer, v, included);
      let body: Uint8Array;
      try {
        body = await one.key.seal(0, plain);
      } finally {
        plain.fill(0);
      }
      if (closed || view !== v || !member(peer)) return;
      await sendContentPart(
        peer,
        { kind: "group-text-key", index: 0 },
        { to: one.digest, envelope: one.envelope, capsule: one.capsule, body },
      );
      offered.set(peer, {
        envelope: one.envelope,
        head: v.head,
        edge,
        until: Date.now() + OFFLINE_TEXT_MS,
      });
      if (!included && pending)
        void pending.then(() => {
          if (ticket && !closed && view === v && member(peer)) {
            void offerTextKey(keys, peer, edge, v, ticket).catch(() =>
              offered.delete(peer),
            );
          }
        });
    } finally {
      one.key.wipe();
    }
  }
  async function clearCopy(proof: Uint8Array<ArrayBuffer>, expires: number) {
    // Connected volunteers can forget the copy even if both stores are down.
    // The preimage is specific to this one recipient and this one copy.
    if (localMember())
      for (const [peer, edge] of edges)
        if (edge.ready && edge.volunteersTexts && member(peer))
          void edge
            .send({ kind: "group-text-clear", bytes: proof.slice() })
            .catch(() => {});
    await cleanup?.queue(proof, expires);
  }
  async function receiveOffline(cell: Uint8Array<ArrayBuffer>) {
    const current = view;
    if (!current || closed || leaveToken || !retainsSeat(self) || !offline)
      return;
    const receivedCopy = await offline.open(
      cell,
      current,
      messageView,
      lifetime.signal,
    );
    if (
      !receivedCopy ||
      closed ||
      leaveToken ||
      !retainsSeat(self) ||
      !retainsSeat(receivedCopy.signed.from)
    )
      return;
    if (current !== view) throw Error("Retry after the membership change.");
    // Only successful application and a matching durable deduplication
    // record authorize removal. Keep delivery receipts on the live link.
    const { signed, proof, expires } = receivedCopy;
    if ((await showText(signed)) !== signed.id) return;
    await clearCopy(proof, expires);
    await volunteer?.clear(cell.subarray(0, 32));
  }
  async function storeWaiting(keys: OfflineTextKeys) {
    const targets = new Set(keys.peers);
    for (const job of outbox.values()) {
      for (const id of job.waiting) {
        const eligible = () =>
          !closed &&
          !leaveToken &&
          !!view &&
          localMember() &&
          !checkingReturnHead &&
          retainsSeat(id) &&
          job.waiting.has(id) &&
          !isReachable(id);
        if (!targets.has(id) || !eligible()) continue;
        let copy = job.copies?.get(id);
        if (!copy) {
          const expires = Date.now() + OFFLINE_TEXT_MS;
          const cell = await keys.seal(
            id,
            job.signed,
            chain!.certificates,
            expires,
          );
          if (!eligible()) continue;
          copy = { cell, expires, confirmed: boards.map(() => false) };
          (job.copies ??= new Map()).set(id, copy);
          updateStoredExpiry(expires);
          // Keep the exact ciphertext across interrupted POSTs and reloads.
          await saveText(job);
          if (!eligible()) continue;
          for (const [peer, edge] of edges)
            if (
              edge.ready &&
              edge.volunteersTexts &&
              member(peer) &&
              job.audience.has(peer)
            )
              void edge
                .send({
                  kind: "group-text-copy",
                  keep: true,
                  expires,
                  bytes: cell,
                })
                .catch(() => {});
        }
        const record = copy;
        const firstStore = !record.confirmed.some(Boolean);
        if (
          record.expires <= Date.now() ||
          !boards.some((board, i) => !record.confirmed[i] && posts.due(board))
        )
          continue;
        await Promise.all(
          boards.map(async (board, i) => {
            if (record.confirmed[i]) return;
            record.confirmed[i] = await posts.post(
              board,
              record.cell,
              lifetime.signal,
            );
          }),
        );
        if (closed || !job.waiting.has(id)) continue;
        const ticket = keys.ticket(id);
        if (
          firstStore &&
          record.confirmed.some(Boolean) &&
          ticket &&
          eligible()
        )
          void options.textAlerts?.notify(ticket).catch(() => {});
        await saveText(job);
        changed();
      }
    }
  }
  if (saved && storage && view) {
    if (boards.length) {
      const keys = (offline = new OfflineTextKeys(
        storage,
        signer,
        view.anchor,
      ));
      for (const m of [...view.members, ...(view.paused ?? [])])
        if (m.identity !== self) await keys.restore(m.identity).catch(() => {});
    } else {
      await storage.drop("offline-key").catch(() => {});
      await storage.drop("text-cursor").catch(() => {});
    }
    if (volunteer) await volunteer.restore().catch(() => {});
    else await storage.drop("text-copy").catch(() => {});
    void cleanup?.flush().catch(() => {});
    for (const id of await storage.list<string>("text-unconfirmed"))
      if (isRollingDigest(id)) unconfirmedTexts.add(id);
    const last = BigInt(
      (await storage.get<string>(["sender-sequence"])) ?? "0",
    );
    if (last > sequence) sequence = last;
    for (const record of await storage.list<{
      signed: RollingText;
      waiting: string[];
      copies?: Map<string, StoredCopy>;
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
      if (record.waiting.some((id) => audience.has(id) && !waiting.has(id)))
        await markUnconfirmed(signed.id);
      if (waiting.size) {
        const job: QueuedText = { signed, audience, waiting };
        if (offline && record.copies instanceof Map) {
          for (const id of waiting) {
            const copy = record.copies.get(id);
            if (
              !copy ||
              !Array.isArray(copy.confirmed) ||
              copy.confirmed.length !== boards.length ||
              !copy.confirmed.every((value) => typeof value === "boolean")
            )
              continue;
            if (
              await offline
                .matches(id, signed, copy.cell, copy.expires)
                .catch(() => false)
            ) {
              (job.copies ??= new Map()).set(id, copy);
              updateStoredExpiry(copy.expires);
            }
          }
        }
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
    calls,
    verifyIntroducers: options.verifyIntroducers,
    async lookupAfterIntroduction(stores, signal) {
      if (options.confirmIntroducedLookup) {
        const urls = await options.confirmIntroducedLookup(stores, signal);
        signal.throwIfAborted();
        if (closed) throw Error("The group has closed.");
        lookupUrls.splice(0, lookupUrls.length, ...urls);
      }
      return iceUrls();
    },
    filterLookup: (urls) => iceUrls(urls),
    prepareHandoff,
    async waitForAdmission(invite, signal) {
      const active = AbortSignal.any([signal, lifetime.signal]);
      for (;;) {
        if (
          invite.groupId !== groupId ||
          (view && view.anchor !== invite.anchor)
        )
          throw new AdmissionEnded(
            "introduction-ended",
            Error("The admission belongs to another group."),
          );
        if (admittedInviteId === invite.id && localMember()) return;
        // This browser's own refusal of the room is the reason to report,
        // ahead of whatever ended the wait.
        if (admissionRefusal) throw admissionRefusal;
        active.throwIfAborted();
        if (joinFailed)
          throw (
            joinEnd ??
            new AdmissionEnded(
              "link",
              Error("The room did not admit this browser."),
            )
          );
        if (
          guestInvite?.id !== invite.id ||
          guestInvite.anchor !== invite.anchor
        )
          throw new AdmissionEnded(
            "introduction-ended",
            Error("This invitation has no verified membership."),
          );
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
      const proposal = await rollingInvitation(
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
        // A coordinator of two that is itself still checking whether its
        // standby took over (it was restored, and reloads again) hands the
        // same doubt on: the next document must check too.
        ...((standbyAcknowledged || checkingReturnHead) &&
          view.host === self &&
          view.members.length === 2 && { standby: view.head }),
      };
    },
    async resumeFile(signal, confirmed) {
      const job = await storage?.get<OutgoingFile>(["outgoing", "job"]);
      if (!storage || !job?.manifest) return;
      const file = await storage.readFile([
        "outgoing",
        "source",
        job.manifest.file,
      ]);
      await deliverFile(job, file, undefined, signal, confirmed);
      return file;
    },
    reconnect: () => reconnectRoom(),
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
      if (!allowDirect && !target && !roomReturn)
        throw new Error(
          "This browser keeps its address from other members, so it admits nobody while it coordinates the room.",
        );
      const acceptsReturn = !!(
        roomReturn &&
        (!checkingReturnHead || (answeringReturns && roomReturn !== "door")) &&
        (options.recovery || roomReturn === "door") &&
        view &&
        view.host === self &&
        (roomReturn === "members-only"
          ? recoveryContact?.coordinator === self &&
            recoveryContact.route === "members" &&
            !view.reusableInvitation
          : roomReturn === "door"
            ? door !== undefined
            : view.reusableInvitation &&
              view.invitation &&
              ticket === view.invitation) &&
        localMember() &&
        !leaveToken &&
        !sponsor &&
        !poll
      );
      const canAdd = snapshot().canInvite;
      // A room that cannot add anyone now still answers its own link and
      // its door: a guest that already holds a seat returns to it (see
      // acceptAnswer).
      const acceptsReseat = !!(
        view &&
        view.host === self &&
        (door !== undefined ||
          (ticket !== undefined && ticket === view.invitation)) &&
        localMember() &&
        !leaveToken &&
        !sponsor &&
        !poll
      );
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
          : !canAdd && !acceptsReturn && !acceptsReseat)
      )
        throw new Error("Only the room’s current host can invite someone.");
      const id = newDynamicGroupId(),
        expiresAt = deadline(),
        // A guest at this browser's own door reached the door's operator,
        // and so did this browser: their link may use that operator's relay.
        edge = make(true, view.anchor, undefined, {
          allowRelay: !!via?.relay && (door !== undefined || !!via.link),
        }),
        head = view.head;
      if (target) recoveryEdges.add(edge);
      const active: Sponsor = {
        target,
        acceptsReturn,
        returnOnly:
          roomReturn === "members-only" ||
          roomReturn === "door" ||
          (!canAdd && !target),
        id,
        expiresAt,
        edge,
        head,
        done: deferred<boolean>(),
        voted: false,
        accepting: false,
        ...(ticket !== undefined && { ticket }),
        // A returning seat's grant names no door: its seat is its authority.
        ...(door !== undefined && !target && roomReturn !== "door" && { door }),
        ...((door !== undefined || via?.link) && {
          throughDoor: true as const,
        }),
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
        const description = await edge.description(
          "offer",
          handCarried ? GATHER_MS : undefined,
        );
        if (sponsor !== active || view.head !== head)
          throw new Error("The invitation changed.");
        inviteEdges.set(id, edge);
        const served = doorOperators.origins().slice(0, 16);
        const invitation: DynamicGroupInvite = {
          version: ROLLING_VERSION,
          groupId,
          id,
          expiresAt,
          anchor: view.anchor,
          head,
          coordinator: contact,
          description,
          ...(served.length && { served }),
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
    trickle(id, found) {
      const edge = inviteEdges.get(id);
      if (!edge) return undefined;
      edge.onCandidate(found);
      return (candidate) => edge.addCandidate(candidate);
    },
    view: () => view,
    async advance(certificates) {
      live();
      for (const certificate of certificates)
        if (!(await apply(certificate)))
          throw Error("These changes do not extend this member's history.");
    },
    async answerInvite(invite, trusted, ticket, returning = false, via) {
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
      // R1 before the chain arrives: the operators that served the room's
      // door, as its coordinator names them, stay out of this first link
      // (and of every link until the signed directory names their hosts).
      if (!view)
        for (const origin of invite.served ?? [])
          if (doorOperators.servedAt(origin, doorDirectory?.value))
            doorDirectory?.ensure();
      // Only a link through a door may use its operator's relay, at
      // either end.
      const relay =
        via?.door && via.relay?.take(invite) ? via.relay : undefined;
      const expiresAt = deadline(invite.expiresAt),
        edge = make(
          false,
          invite.anchor,
          undefined,
          relay && { relay: relay.servers, allowRelay: true },
        );
      if (relay) holdRelay(edge, relay);
      if (via?.door) arrivalDoors.set(edge, via.door);
      if (ticket) admissionTickets.set(edge, ticket);
      admissionRefusal = undefined;
      if (returning) {
        recoveryEdges.add(edge);
        returnOffers.set(edge, invite);
      }
      if (!view) guestInvite = { ...invite };
      edges.set(issuer.identity, edge);
      changed();
      if (!view)
        admissionTimer = setTimeout(() => {
          if (!localMember()) {
            edge.close("The invitation expired.");
            error("expired");
          }
        }, expiresAt - Date.now());
      // A newcomer's invitation may be dropped while this waits (see
      // abandonInvite): then nothing more is done for it.
      const dropped = () => !returning && guestInvite?.id !== invite.id;
      try {
        await edge.accept(issuer, invite.description, "offer");
        const description = await edge.description(
          "answer",
          via?.handCarried === false ? undefined : GATHER_MS,
        );
        if (dropped()) throw Error("This invitation was dropped.");
        inviteEdges.set(invite.id, edge);
        edge.start();
        return {
          version: ROLLING_VERSION,
          groupId,
          id: invite.id,
          member: contact,
          description,
        };
      } catch (e) {
        if (!dropped()) {
          clearTimeout(admissionTimer);
          guestInvite = undefined;
        }
        edge.close();
        changed();
        throw e;
      }
    },
    abandonInvite() {
      if (closed || joinFailed || view) return false;
      const pending = guestInvite;
      if (pending) {
        const id = pending.coordinator.identity,
          edge = edges.get(id);
        guestInvite = undefined;
        admissionRefusal = undefined;
        clearTimeout(admissionTimer);
        inviteEdges.delete(pending.id);
        if (edge) {
          edges.delete(id);
          clearSync(edge);
          edge.close("This browser took another way into the room.");
        }
        changed();
      }
      return true;
    },
    enteredThrough(origin) {
      if (contactedOperator(origin)) changed();
    },
    scout() {
      if (
        options.useStun !== "auto" ||
        closed ||
        (scouted && performance.now() - scouted.at < SCOUT_FRESH_MS)
      )
        return;
      const mine: { at: number; lookup?: boolean } = { at: performance.now() };
      scouted = mine;
      scoutCandidates(certificate, lifetime.signal).then(
        (lookup) => {
          mine.at = performance.now();
          mine.lookup = lookup;
        },
        () => {
          if (scouted === mine) scouted = undefined;
        },
      );
    },
    async acceptAnswer(reply, trusted, returning = false) {
      live();
      const active = sponsor,
        m = rollingMember(trusted),
        paused = view?.paused?.find((seat) => same(seat, m));
      // A guest that answers as a newcomer and already holds this seat has
      // lost what it knew of the room: its first admission never reached it,
      // or its browser forgot. It returns to the seat; nothing new is
      // granted.
      const reseat =
        !returning &&
        !online(m.identity) &&
        [...(view?.members ?? []), ...(view?.arriving ?? [])].some((seat) =>
          same(seat, m),
        );
      // A link to this identity is being set up already: the room links
      // again to a member that went away (`repair`), and the member, back
      // from a reload, returns by the room's link at the same time. A reply
      // names a card anyone in the room knows, so it must not replace that
      // link before the handshake proves the key. A return runs its own
      // link beside it instead, which becomes the member's link only once
      // proven (`proven`); one in someone else's name never gets that far
      // and leaves the other link alone. Any other reply that names an
      // identity with a link is refused.
      const existing = edges.get(m.identity);
      const beside =
        returning &&
        !!existing &&
        !!active &&
        existing !== active.edge &&
        !existing.ready;
      // A coordinator still checking its head answers a seated member's
      // return, which grants nothing. Anything it would have to certify
      // waits until the head is confirmed.
      if (checkingReturnHead && (!returning || paused))
        throw new Error("The room is still checking its membership.");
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
        (!returning && !reseat && active.returnOnly) ||
        (active.target || returning
          ? (active.target !== undefined && active.target !== m.identity) ||
            (!paused &&
              (!member(m.identity) || !same(member(m.identity)!, m))) ||
            online(m.identity)
          : !reseat &&
            // A one-use link that has added its guest admits nobody else.
            ((active.ticket !== undefined && !!view.invitationGuest) ||
              [...view.members, ...(view.arriving ?? [])].some(
                (p) =>
                  p.identity === m.identity || p.fingerprint === m.fingerprint,
              ))) ||
        fingerprint(reply.description, "answer") !== m.fingerprint ||
        (!!existing && existing !== active.edge && !beside)
      )
        throw new Error(
          "This reply does not match the outstanding invitation and trusted contact.",
        );
      active.accepting = true;
      active.reseat = reseat;
      if (returning && !paused) active.target = m.identity;
      if (beside) besideLinks.add(active.edge);
      else edges.set(m.identity, active.edge);
      try {
        await active.edge.accept(m, reply.description, "answer");
        active.edge.start();
        const timer = setTimeout(() => {
          if (active === sponsor) {
            active.done.resolve(false);
            // Not voted on, or added and never seated: the guest is not
            // coming through this invitation.
            if (!active.voted || arriving(m.identity)) {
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
      const room = recipients(!!queued);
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
      const { manifest, levels } = await prepareFile(
        file,
        {
          anchor: room.view.anchor,
          head: room.view.head,
          epoch: room.view.epoch,
          author: self,
        },
        signer,
        signal,
      );
      const job: OutgoingFile = {
        manifest,
        audience: [...room.view.members, ...(room.view.paused ?? [])]
          .map((m) => m.identity)
          .filter((id) => id !== self),
        done: [],
      };
      if (storage)
        await storage.saveFile(
          ["outgoing", "source", manifest.file],
          file,
          [["outgoing", "job"], job],
          signal,
        );
      await deliverFile(job, file, levels, signal, confirmed);
    },
    async setDoor(on) {
      live();
      const v = view;
      if (!v || !localMember() || checkingReturnHead || doorChanging)
        throw Error("Wait until the room is connected to change its door.");
      if (!options.door)
        throw Error("This room was opened without a door service.");
      // Its coordinator is exposed to everyone who enters by the door, and
      // holds it: only the coordinator turns it on (rollingGroupMembership).
      if (on && v.host !== self)
        throw Error("Only the room's coordinator can turn its door on.");
      doorChanging = true;
      changed();
      try {
        if (!on) {
          if (v.door?.state !== "on") return null;
          await proposeDoor(v, { state: "off" });
          return null;
        }
        const fresh = await createOneRoomDoor({ wasmBinary });
        const key = await newDoorSigningKey();
        const fields = {
          state: "on" as const,
          locatorCommitment: fresh.locatorCommitment,
          doorKey: key.publicKey.toBase64(BASE64URL),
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
      calls.close();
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
          retireFiles();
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
  if (options.recovery && typeof window !== "undefined") {
    let hiddenAt =
      typeof document !== "undefined" && document.visibilityState === "hidden"
        ? Date.now()
        : undefined;
    const wake = () => {
      if (closed || leaveToken || !retainsSeat(self)) return;
      for (const [id, edge] of edges) checkPathAfterWake(id, edge);
      for (const id of peerRoutes.keys())
        if (!online(id) || interrupted.has(id)) searchPeerRoutes(id);
      reconnectRoom();
      if (outbox.size) scheduleTexts();
    };
    window.addEventListener("online", wake, { signal: lifetime.signal });
    if (typeof document !== "undefined")
      document.addEventListener(
        "visibilitychange",
        () => {
          if (document.visibilityState === "hidden") {
            hiddenAt = Date.now();
          } else if (document.visibilityState === "visible") {
            const slept =
              hiddenAt !== undefined && Date.now() - hiddenAt >= 3000;
            hiddenAt = undefined;
            if (slept) wake();
            else reconnectRoom();
          }
        },
        { signal: lifetime.signal },
      );
  }
  return api;
}
