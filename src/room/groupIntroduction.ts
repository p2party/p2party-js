import { isRollingDigest } from "./rollingGroupProtocol";
import {
  contactSuites,
  generateContactSigningKey,
  readSigningIdentityId,
  signingIdentityId,
} from "../session";
import { nativeContactProvider, requireSigningAlgorithm } from "./signing";
import { connectBlindPeer } from "./blindConnection";
import { connectionAttempt } from "./connectionTimeline";
import {
  connectionProblemWords,
  IntroductionError,
  type ConnectionProblem,
} from "./connectionProblems";
import {
  blindSecretBytes,
  validSecretEncoding,
  makeBlindInvite,
} from "./blindChatInvite";
import {
  checkoutKey,
  encodePass,
  finishGroupOpening,
  hostedStores,
  passPattern,
  reserveSponsored,
  waitingSeats,
  waitForService,
} from "./hostedBlindChat";
import {
  decodePrivateFields,
  encodePrivateFields,
} from "./privateInviteFields";
import {
  BLIND_GROUP_INVITE_PREFIX,
  MAX_BLIND_GROUP_CODE,
  privateGroupInviteFragment,
} from "./privateGroupInviteRoute";
import { roomPilot, roomPublicOrigin } from "./environment";
import {
  createRollingSigner,
  isGroupIdentity,
  rollingBytes,
  rollingHash,
  verifyRollingSignature,
} from "./rollingGroupKeys";
import { hex, unhex } from "./volunteerChannels";
import { validRollingRoomId } from "./rollingGroupRecords";
import { VOLUNTEER_INTRO_MS } from "./volunteerLimits";
import {
  readRollingInvite,
  readRollingReply,
  rollingInviteLink,
  rollingReplyText,
} from "./rollingGroupInvite";
import { type BlindService, type PrivateOptions } from "./roomOptions";
import type { SignedRoomLookup } from "./roomLookup";
import { readSignedLookup, signedLookupFields } from "./roomLookupAuthority";
import type { DynamicGroup, DynamicGroupInvite } from "./dynamicGroupTransport";

import type { GroupOpening } from "./groupOpenings";
import {
  operatorFields,
  operatorConsent,
  readOperators,
  type OperatorPair,
  type OperatorService,
} from "./introductionOperators";
import {
  bookOperators,
  finishOperatorBooking,
  operatorAccess,
  operatorSeats,
} from "./operatorBooking";

export function privateGroupServers(options: PrivateOptions): string[] {
  const servers = new Set<string>();
  const selected =
    options.service?.kind === "operators"
      ? options.service.operators
      : undefined;
  if (
    selected &&
    (options.discovery === "blind" || options.recovery === "blind")
  ) {
    for (const operator of selected) {
      servers.add(operator.origin);
      servers.add(operator.store);
    }
  } else if (options.discovery === "blind") {
    const origins =
      options.service?.kind === "custom"
        ? options.service.origins
        : hostedStores();
    for (const origin of origins) servers.add(origin);
  }
  if (!selected && options.recovery === "blind")
    for (const origin of hostedStores()) servers.add(origin);
  return [...servers];
}

export type GroupEntry = {
  groupId: string;
  coordinator: string;
  key: string;
  secret: string;
  expires: number;
  recovery: boolean;
  /** One-use inviter links can carry a signed policy without a transferable membership capability. */
  lookup?: SignedRoomLookup;
  authority?: {
    anchor: string;
    parent: string;
    verifier: string;
    seed?: string;
    hostSeatHash?: string;
    lookup?: SignedRoomLookup;
  };
  service?:
    | OperatorService
    | Extract<BlindService, { kind: "custom" }>
    | { kind: "reserved"; guest: string };
};
// Zero is the wire value for a revocable group link without a time expiry.
export const reusableGroupEntry = (entry: GroupEntry) =>
  entry.expires === 0 && !!entry.authority;
/** A certified room can rotate its public invite. Local recovery consent
 * still names the original introduction operators. */
export function recoveryOpeningAllowed(
  entry: GroupEntry,
  approved?: OperatorPair,
) {
  if (!reusableGroupEntry(entry)) return false;
  return approved
    ? entry.service?.kind === "operators" &&
        operatorConsent(entry.service.operators) === operatorConsent(approved)
    : !entry.service;
}
export const expiredGroupEntry = (entry: GroupEntry) =>
  !reusableGroupEntry(entry) && entry.expires <= Date.now();
export const newGroupEntry = (
  groupId: string,
  coordinator: string,
  recovery: boolean,
): GroupEntry => ({
  groupId,
  coordinator,
  key: checkoutKey(),
  secret: checkoutKey(),
  expires: Date.now() + VOLUNTEER_INTRO_MS,
  recovery,
});
export function groupEntryLink(e: GroupEntry) {
  return (
    roomPublicOrigin() +
    "/#" +
    encodePrivateFields(BLIND_GROUP_INVITE_PREFIX, [
      e.groupId,
      e.coordinator,
      e.key,
      e.secret,
      e.expires,
      e.recovery,
      ...(e.service
        ? [
            e.service.kind === "operators"
              ? ["operators", ...e.service.operators.map(operatorFields)]
              : e.service.kind === "custom"
                ? ["custom", ...e.service.origins, e.service.windowMs]
                : ["reserved", e.service.guest],
          ]
        : e.authority || e.lookup
          ? [null]
          : []),
      ...(e.authority
        ? [
            [
              e.authority.anchor,
              e.authority.parent,
              e.authority.verifier,
              e.authority.seed ?? null,
              e.authority.hostSeatHash ?? null,
              ...(e.authority.lookup
                ? [signedLookupFields(e.authority.lookup)]
                : []),
            ],
          ]
        : e.lookup
          ? [["lookup", signedLookupFields(e.lookup)]]
          : []),
    ])
  );
}
export function readGroupEntry(hash: string, hostCopy = false): GroupEntry {
  const [
    groupId,
    coordinator,
    key,
    secret,
    expires,
    recovery,
    service,
    authority,
    ...extra
  ] = decodePrivateFields(
    privateGroupInviteFragment(hash)?.slice(1) ?? "",
    BLIND_GROUP_INVITE_PREFIX,
    MAX_BLIND_GROUP_CODE,
  );
  if (
    !validRollingRoomId(groupId) ||
    !isGroupIdentity(coordinator) ||
    typeof key !== "string" ||
    !passPattern.test(key) ||
    typeof secret !== "string" ||
    !passPattern.test(secret) ||
    key === secret ||
    !Number.isSafeInteger(expires) ||
    typeof expires !== "number" ||
    expires < 0 ||
    (expires === 0 &&
      (!authority ||
        (service !== null &&
          !(Array.isArray(service) && service[0] === "operators")))) ||
    typeof recovery !== "boolean" ||
    extra.length
  )
    throw Error("Incomplete private group invitation.");
  const entry: GroupEntry = {
    groupId,
    coordinator,
    key,
    secret,
    expires,
    recovery,
  };
  if (
    Array.isArray(authority) &&
    authority.length === 2 &&
    authority[0] === "lookup"
  ) {
    if (expires === 0)
      throw Error("A reusable invitation requires a membership authority.");
    entry.lookup = readSignedLookup(authority[1]);
  } else if (authority !== undefined) {
    if (
      !Array.isArray(authority) ||
      (authority.length !== 5 && authority.length !== 6)
    )
      throw Error("Invalid invitation authority.");
    const [anchor, parent, verifier, seed, hostSeatHash, lookup] = authority;
    const credential = readSigningIdentityId(verifier)?.credential;
    if (
      !isRollingDigest(anchor) ||
      !isRollingDigest(parent) ||
      !isGroupIdentity(verifier) ||
      (hostCopy && expires !== 0
        ? seed !== null
        : !validSecretEncoding(
            seed,
            credential ? contactSuites[credential.suite].seed : 32,
          )) ||
      (hostSeatHash !== null && !isRollingDigest(hostSeatHash))
    )
      throw Error("Invalid invitation authority.");
    entry.authority = {
      anchor,
      parent,
      verifier,
      ...(seed ? { seed } : {}),
      ...(hostSeatHash ? { hostSeatHash } : {}),
      ...(lookup === undefined ? {} : { lookup: readSignedLookup(lookup) }),
    };
  }
  if (service === undefined || (authority && service === null)) return entry;
  if (!Array.isArray(service)) throw Error("Invalid introduction service.");
  if (
    service.length === 2 &&
    service[0] === "reserved" &&
    typeof service[1] === "string" &&
    passPattern.test(service[1])
  ) {
    entry.service = { kind: "reserved", guest: service[1] };
  } else if (
    service.length === 4 &&
    service[0] === "custom" &&
    typeof service[1] === "string" &&
    typeof service[2] === "string" &&
    typeof service[3] === "number"
  ) {
    const { origins, windowMs } = makeBlindInvite(
      service[1],
      service[2],
      service[3],
      blindSecretBytes(secret),
    );
    entry.service = { kind: "custom", origins, windowMs };
  } else if (service[0] === "operators" && service.length === 3) {
    entry.service = {
      kind: "operators",
      operators: readOperators(service.slice(1)),
    };
  } else throw Error("Invalid introduction service.");
  return entry;
}

/** Admitted members can pass on a reusable group link. For a one-person
 * introduction the backup receives only the guest verification key. */
export type GroupIntroductionContact = { link: string; hostSeat?: string };
/** Host checkpoint copies of one-use invitations omit the bearer signing seed. */
export function groupLookupBinding(entry: GroupEntry) {
  return [
    "member-kept",
    groupEntryLink({
      ...entry,
      lookup: undefined,
      authority: entry.authority && {
        ...entry.authority,
        seed: undefined,
        lookup: undefined,
      },
    }),
  ];
}
export async function protectGroupEntry(
  entry: GroupEntry,
  anchor: string,
  parent: string,
  hostSeat?: string,
  reusable = false,
) {
  if (!isRollingDigest(anchor) || !isRollingDigest(parent))
    throw Error("Invalid invitation authority.");
  const coordinator = readSigningIdentityId(entry.coordinator);
  if (!coordinator)
    throw Error("This invitation is damaged. Ask for a new link.");
  requireSigningAlgorithm(coordinator.credential?.suite ?? "Ed25519");
  let verifier: string, seed: string;
  if (coordinator.credential) {
    const key = await generateContactSigningKey(
      coordinator.credential.suite,
      await nativeContactProvider(),
    );
    try {
      verifier = signingIdentityId(key);
      seed = encodePass(key.seed);
    } finally {
      key.seed.fill(0);
    }
  } else {
    const keys = (await crypto.subtle.generateKey("Ed25519", true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const [jwk, raw] = await Promise.all([
      crypto.subtle.exportKey("jwk", keys.privateKey),
      crypto.subtle.exportKey("raw", keys.publicKey),
    ]);
    if (!jwk.d) throw Error("Could not create an invitation credential.");
    verifier = hex(new Uint8Array(raw));
    seed = jwk.d;
  }
  return {
    ...entry,
    expires: reusable ? 0 : entry.expires,
    authority: {
      anchor,
      parent,
      verifier,
      seed,
      ...(hostSeat
        ? {
            hostSeatHash: await rollingHash("invitation-host-seat", [hostSeat]),
          }
        : {}),
    },
  };
}
export function introductionContact(
  entry: GroupEntry,
  hostSeat?: string,
): GroupIntroductionContact {
  if (!entry.authority) throw Error("Missing group invitation authority.");
  if (reusableGroupEntry(entry)) return { link: groupEntryLink(entry) };
  const { anchor, parent, verifier, hostSeatHash, lookup } = entry.authority;
  return {
    link: groupEntryLink({
      ...entry,
      authority: { anchor, parent, verifier, hostSeatHash, lookup },
    }),
    ...(hostSeat ? { hostSeat } : {}),
  };
}
export const introductionCommitment = (contact: GroupIntroductionContact) =>
  rollingHash("blind-invitation", [contact.link]);
export async function readIntroductionContact(
  raw: unknown,
  roomId: string,
  anchor: string,
  ticket: string,
  parent: string,
) {
  if (
    !raw ||
    typeof raw !== "object" ||
    !("link" in raw) ||
    typeof raw.link !== "string" ||
    raw.link.length > MAX_BLIND_GROUP_CODE + 100
  )
    throw Error("Invalid group introduction contact.");
  const url = new URL(raw.link);
  const entry = readGroupEntry(url.hash, true);
  const hostSeat = "hostSeat" in raw ? raw.hostSeat : undefined;
  if (
    !entry.authority ||
    entry.groupId !== roomId ||
    entry.authority.anchor !== anchor ||
    entry.authority.parent !== parent ||
    expiredGroupEntry(entry) ||
    // Allow modest clock differences at issuance. The signed expiry still
    // governs every attempt, and each store visit has its own time limit.
    entry.expires - Date.now() > VOLUNTEER_INTRO_MS + 30_000 ||
    (entry.service?.kind === "reserved"
      ? typeof hostSeat !== "string" ||
        !passPattern.test(hostSeat) ||
        entry.authority.hostSeatHash !==
          (await rollingHash("invitation-host-seat", [hostSeat]))
      : hostSeat !== undefined || entry.authority.hostSeatHash !== undefined)
  )
    throw Error("Invalid group introduction contact.");
  const contact = introductionContact(
    entry,
    typeof hostSeat === "string" ? hostSeat : undefined,
  );
  if (
    contact.link !== raw.link ||
    (await introductionCommitment(contact)) !== ticket
  )
    throw Error("The contact does not match the certified invitation.");
  return { contact, entry };
}
const guestProofBytes = (ticket: string, reply: string) =>
  rollingBytes("blind-invitation-reply", [ticket, reply]);
export async function signGuestReply(
  entry: GroupEntry,
  ticket: string,
  reply: string,
) {
  const a = entry.authority;
  if (!a?.seed)
    throw Error("Open the full invitation from the person who shared it.");
  const parsed = readSigningIdentityId(a.verifier);
  if (!parsed) throw Error("Invalid invitation verifier.");
  const credential = parsed.credential;
  const seed = blindSecretBytes(
    a.seed,
    credential ? contactSuites[credential.suite].seed : 32,
  );
  try {
    let signer;
    if (credential) {
      signer = await createRollingSigner({ contact: { ...credential, seed } });
    } else {
      const pub = unhex(parsed.publicKey);
      const secret = new Uint8Array(64);
      try {
        secret.set(seed);
        secret.set(pub, 32);
        signer = await createRollingSigner({
          ed25519PublicKey: pub,
          ed25519SecretKey: secret,
        });
      } finally {
        secret.fill(0);
      }
    }
    return (await signer.sign(guestProofBytes(ticket, reply))) + "\n" + reply;
  } finally {
    seed.fill(0);
  }
}
export async function verifyGuestReply(
  entry: GroupEntry,
  ticket: string,
  message: string,
) {
  const separator = message.indexOf("\n");
  if (!entry.authority || separator < 0)
    throw Error("The guest did not prove ownership of this link.");
  const reply = message.slice(separator + 1);
  await verifyRollingSignature(
    entry.authority.verifier,
    guestProofBytes(ticket, reply),
    message.slice(0, separator),
  );
  return reply;
}
type Meet = {
  group: DynamicGroup;
  entry: GroupEntry;
  host: boolean;
  lookup: boolean;
  lookupUrls?: string[];
  signal: AbortSignal;
  hostSeat?: string;
  opening?: GroupOpening;
  onStep?: (message: string, problem?: ConnectionProblem) => void;
  reconnect?: string;
  /** Reuse one certified room opening to recover the existing member identity. */
  roomReturn?: boolean;
  membersOnly?: boolean;
  onAcceptingAnswer?: () => void;
  onAdmitted?: (anchor: string) => void;
  reserve?: boolean;
};
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
/** Blind discovery introduces exactly one pair. Carry the established group's
 * existing, certificate-pinned invitation and reply over that private channel. */
export async function listenForGuest(options: Meet) {
  const { entry, group, signal } = options;
  if (!entry.authority && !options.membersOnly) return meetGroup(options);
  if (reusableGroupEntry(entry) || options.membersOnly) {
    const { groupOpenings } = await import("./groupOpenings");
    if (entry.service?.kind === "operators")
      await group.verifyIntroducers?.(entry.service.operators, signal);
    const openings = await groupOpenings(entry, options.membersOnly);
    while (
      !signal.aborted &&
      (options.membersOnly ||
        group.activeIntroduction()?.entry.key === entry.key)
    ) {
      let opening: GroupOpening;
      try {
        opening = await openings.next(signal);
      } catch {
        signal.throwIfAborted();
        await waitForService(1500, signal);
        continue;
      }
      try {
        options.onStep?.(
          "A guest opened the link. Setting up the introduction…",
        );
        await meetGroup({ ...options, opening });
        options.onStep?.("");
      } catch (error) {
        signal.throwIfAborted();
        const cause =
          error instanceof Error && error.name === "TimeoutError"
            ? "The introduction timed out before the guest joined."
            : error instanceof Error && error.message
              ? error.message
              : "The introduction stopped before the guest joined.";
        options.onStep?.(
          `${cause} The same invitation is still open.`,
          error instanceof IntroductionError ? error.problem : undefined,
        );
      }
    }
    return;
  }
  const end = AbortSignal.any([
    signal,
    AbortSignal.timeout(Math.max(1, entry.expires - Date.now())),
  ]);
  while (!end.aborted && group.activeIntroduction()?.entry.key === entry.key) {
    try {
      return await meetGroup({ ...options, signal: end });
    } catch (error) {
      end.throwIfAborted();
      if (group.activeIntroduction()?.entry.key !== entry.key) return;
      if (
        error instanceof IntroductionError &&
        (error.problem === "direct" ||
          error.problem === "relay-busy" ||
          error.problem === "relay-unreachable")
      )
        throw error;
      await waitForService(1000, end);
    }
  }
  end.throwIfAborted();
}
export async function enterGroup(options: Meet) {
  if (!reusableGroupEntry(options.entry) && !options.membersOnly)
    return meetGroup(options);
  const { groupOpenings } = await import("./groupOpenings");
  if (options.entry.service?.kind === "operators")
    await options.group.verifyIntroducers?.(
      options.entry.service.operators,
      options.signal,
    );
  const openings = await groupOpenings(options.entry, options.membersOnly);
  options.onStep?.("Finding the room’s current host…");
  const { opening, claim } = await openings.claim(options.signal, (reset) =>
    options.onStep?.(
      reset === undefined
        ? "Waiting for a free introduction…"
        : `${connectionProblemWords.full} This tab will try again at ${new Date(reset).toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit", timeZoneName: "short" })}.`,
      reset === undefined ? undefined : "full",
    ),
  );
  options.onStep?.("Waiting for a member to come online…");
  try {
    await meetGroup({ ...options, opening });
  } finally {
    if (options.entry.service?.kind === "operators")
      await finishOperatorBooking(
        options.entry.service.operators,
        opening.key,
        claim,
      );
    else
      await finishGroupOpening(
        opening.key,
        claim,
        AbortSignal.timeout(3000),
      ).catch(() => {});
  }
}
export async function meetGroup({
  group,
  entry,
  host,
  lookup,
  lookupUrls = [],
  signal,
  onStep,
  reconnect,
  roomReturn = false,
  membersOnly = false,
  onAcceptingAnswer,
  onAdmitted,
  opening,
  hostSeat,
  reserve = !host,
}: Meet) {
  const report = connectionAttempt();
  const life =
    reusableGroupEntry(entry) || membersOnly
      ? VOLUNTEER_INTRO_MS
      : Math.min(VOLUNTEER_INTRO_MS, entry.expires - Date.now());
  if (life <= 0) throw Error("The invitation expired.");
  const active = AbortSignal.any([signal, AbortSignal.timeout(life)]);
  let seat: string | undefined;
  const service = entry.service;
  const pair = service?.kind === "operators" ? service.operators : undefined;
  if (pair) await group.verifyIntroducers?.(pair, active);
  const checkout = opening?.key ?? entry.key;
  const localClaim = pair && reserve && !opening ? checkoutKey() : undefined;
  let scopedSeats = opening?.operatorGuestSeats;
  if (pair && !scopedSeats) {
    const seats = localClaim
      ? await bookOperators(pair, checkout, localClaim, active)
      : await operatorSeats(pair, checkout, active);
    scopedSeats = host ? seats.host : seats.guest;
  }
  if (opening || service?.kind === "reserved") report.update("reservation", {});
  if (opening?.guestSeat && !host) seat = opening.guestSeat;
  else if (service?.kind === "reserved") {
    seat = host ? hostSeat : service.guest;
    if (!seat) throw Error("The reserved introduction has expired.");
  } else if (!service) {
    const reservation = reserve
      ? await reserveSponsored(checkout, active, () =>
          onStep?.(
            "Waiting for a free introduction. This tab will try again automatically…",
          ),
        )
      : await waitingSeats(checkout, active);
    seat = host ? reservation.host : reservation.guest;
    if (!seat) throw Error("A free introduction could not be reserved.");
  }
  const invite = makeBlindInvite(
    ...(pair
      ? ([pair[0].store, pair[1].store] as [string, string])
      : service?.kind === "custom"
        ? service.origins
        : hostedStores()),
    service?.kind === "custom" ? service.windowMs : roomPilot().windowMs,
    blindSecretBytes(opening?.secret ?? entry.secret),
  );
  let peer: Awaited<ReturnType<typeof connectBlindPeer>> | undefined;
  let pendingInvite: string | undefined;
  try {
    peer = await connectBlindPeer({
      invite,
      seat,
      access:
        pair && scopedSeats
          ? await operatorAccess(pair, scopedSeats, active)
          : undefined,
      lookup,
      lookupUrls,
      afterActivation: group.lookupAfterIntroduction,
      // R1: every ICE configuration of the room passes its filter.
      filterLookup: (urls) => group.filterLookup(urls),
      signal: active,
      onProgress: onStep,
    });
    onStep?.("Secure connection ready. The room is confirming you…");
    const ticket = entry.authority
      ? await introductionCommitment(introductionContact(entry))
      : undefined;
    if (host) {
      // The certified outer invitation already supplied the room's lookup policy.
      const request = await group.createInvite(
        reconnect,
        ticket,
        false,
        membersOnly
          ? "members-only"
          : reusableGroupEntry(entry)
            ? "member-link"
            : undefined,
      );
      pendingInvite = request.id;
      await peer.send(encoder.encode(rollingInviteLink(request)));
      const message = decoder.decode(await peer.receive(45_000));
      const verified = ticket
        ? await verifyGuestReply(entry, ticket, message)
        : message;
      const returning = verified.startsWith("p2party-room-return/v1\n");
      const answer = readRollingReply(
        returning
          ? verified.slice("p2party-room-return/v1\n".length)
          : verified,
        request,
      );
      onAcceptingAnswer?.();
      await group.acceptAnswer(answer, answer.member, returning);
      if (!returning && reusableGroupEntry(entry))
        await group.prepareHandoff(active);
      await peer.send(encoder.encode("joined"));
    } else {
      const request: DynamicGroupInvite = readRollingInvite(
        decoder.decode(await peer.receive(45_000)),
      );
      if (
        request.groupId !== entry.groupId ||
        (entry.authority
          ? request.anchor !== entry.authority.anchor
          : request.coordinator.identity !== entry.coordinator)
      )
        throw Error("The invitation belongs to another group or host.");
      const answer = await group.answerInvite(
        request,
        request.coordinator,
        ticket && entry.authority
          ? { ticket, parent: entry.authority.parent }
          : undefined,
        roomReturn || !!reconnect,
      );
      const reply =
        (roomReturn ? "p2party-room-return/v1\n" : "") +
        rollingReplyText(answer, request);
      await peer.send(
        encoder.encode(
          ticket ? await signGuestReply(entry, ticket, reply) : reply,
        ),
      );
      let receipt: Uint8Array | undefined;
      try {
        receipt = await peer.receive(45_000);
      } catch (error) {
        signal.throwIfAborted();
        // Group signatures and the invitation were checked before the reply.
        // A broken introduction may lose the final receipt while the separate
        // group edge is still installing the quorum-signed membership.
        const reason = (error as { reason?: unknown } | null)?.reason;
        if (
          reconnect ||
          !(error instanceof Error) ||
          !(
            error.name === "PrototypeRunTimeoutError" ||
            (error.name === "WebRtcProviderError" && reason === "closed") ||
            (error.name === "PrototypeSessionEndedError" &&
              reason === "receive-deadline")
          )
        )
          throw error;
      }
      if (receipt !== undefined && decoder.decode(receipt) !== "joined")
        throw Error("Unconfirmed group admission.");
      if (!reconnect && !roomReturn) {
        await group.waitForAdmission(request, active);
        signal.throwIfAborted();
        onAdmitted?.(request.anchor);
      } else signal.throwIfAborted();
    }
  } finally {
    if (pendingInvite)
      try {
        group.cancelInvite(pendingInvite);
      } catch {
        /* A signed admission ballot must finish. */
      }
    invite.secret.fill(0);
    await peer?.stop();
    if (pair && localClaim)
      await finishOperatorBooking(pair, checkout, localClaim);
  }
}
