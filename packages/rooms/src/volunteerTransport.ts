import { WIRE_CHUNK_FRAME_LEN } from "@p2party/protocol";
import { createSession } from "@p2party/session";
import { newLinkCertificate } from "./joinSeat";
import { readSigningIdentityId } from "@p2party/session";
import type { SigningAlgorithm } from "./signing";
import {
  freshGroupIdentity,
  groupIdentityId,
  groupPeerAuthentication,
  wipeGroupIdentity,
} from "./groupSigningIdentity";
import type { P2PartySession } from "@p2party/session";
import { sendSdkMessage, readSdkMessage } from "./volunteerChannels";
import { roomWasmBinary } from "./services";
import { roomCryptoEnabled } from "./cryptoPolicy";
import { MAX_GROUP_CODE } from "./privateGroupInviteRoute";
import {
  START,
  READY,
  HELLO,
  MAX_HANDSHAKE_RECORD,
  ROOT,
  CHUNK,
  DONE,
  Inbox,
  VolunteerLink,
  assertRole,
  opposite,
  deadline,
  limitBytes,
  validateContact,
  deferred,
  fingerprint,
  GATHER_MS,
  packet,
  until,
  type VolunteerOptions,
  type VolunteerProblem,
  type VolunteerRole,
  type VolunteerStatus,
  type VolunteerEndpointStatus,
  type VolunteerDescription,
  type VolunteerContact,
} from "./volunteerChannels";
export * from "./volunteerLimits";
export type {
  VolunteerRole,
  VolunteerDescription,
  VolunteerContact,
  VolunteerProblem,
  VolunteerStatus,
} from "./volunteerChannels";

export const PRIVATE_SESSION_POLICY = {
  wireVersion: 4,
  authMode: "nopin",
  pqMode: "hybrid-mlkem768",
} as const;
const NEGOTIATION_MS = 30_000;
const VOLUNTEER_LINK_MS = 20_000;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

const EXPIRED = "This introduction expired.";
const LIMIT = "The volunteer's introduction limit was reached.";
/** The code of a failure a volunteer link reports: the one it names (a full
 * buffer), or by its message, a record that broke the limit or arrived
 * after the introduction expired, or anything else. */
const linkFailure = (
  message: string,
  problem?: VolunteerProblem,
): VolunteerProblem =>
  problem ??
  (message === LIMIT ? "limit" : message === EXPIRED ? "expired" : "failed");

export function introductionLifecycle(
  options: VolunteerOptions,
  end: () => void,
) {
  const expires = deadline(options.expiresAt);
  const controller = new AbortController();
  let bound = true;
  const timer = setTimeout(
    () => stop("expired", "expired", EXPIRED),
    expires - Date.now(),
  );
  /** End the introduction. `problem` is what the page is told; `reason`
   * stays in the abort error, for developers. */
  function stop(
    status: VolunteerStatus,
    problem?: VolunteerProblem,
    reason?: string,
  ) {
    if (controller.signal.aborted) return;
    clearTimeout(timer);
    controller.abort(new Error(reason ?? "The connection is closed."));
    end();
    options.onStatus?.(status);
    if (problem) options.onError?.(problem);
  }
  function check() {
    if (bound && Date.now() >= expires) stop("expired", "expired", EXPIRED);
    controller.signal.throwIfAborted();
  }
  return {
    signal: controller.signal,
    check,
    stop,
    direct() {
      check();
      clearTimeout(timer);
      bound = false;
    },
    get closed() {
      return controller.signal.aborted;
    },
  };
}

export type VolunteerRelay = {
  createOffer(role: VolunteerRole): Promise<VolunteerDescription>;
  acceptAnswer(
    role: VolunteerRole,
    description: VolunteerDescription,
  ): Promise<void>;
  close(): void;
};
type Leg = {
  link: VolunteerLink;
  start: boolean;
  done: boolean;
  application: number;
  answered: boolean;
};
export function createVolunteerRelay(
  options: VolunteerOptions & {
    maxBytes?: number;
    onStats?: (stats: { bytes: number; frames: number }) => void;
  } = {},
): VolunteerRelay {
  const budget = limitBytes(options.maxBytes);
  const legs = new Map<VolunteerRole, Leg>();
  const life = introductionLifecycle(options, () => {
    for (const leg of legs.values()) leg.link.close();
    legs.clear();
  });
  let bytes = 0,
    frames = 0,
    forwarding = false;
  const fail = (problem: VolunteerProblem, why: string) =>
    life.stop("failed", problem, why);
  function record(role: VolunteerRole, data: Uint8Array<ArrayBuffer>) {
    life.check();
    const own = legs.get(role)!,
      peer = legs.get(opposite(role));
    if (
      data[0] === START &&
      data.length === 2 &&
      data[1] === (role === "initiator" ? 0 : 1) &&
      !own.start
    ) {
      own.start = true;
      if (peer?.start) {
        forwarding = true;
        own.link.send(packet(READY));
        peer.link.send(packet(READY));
        options.onStatus?.("forwarding");
      }
      return;
    }
    if (!forwarding || !peer || own.done)
      throw new Error("Unexpected introduction record.");
    if (
      data[0] === DONE &&
      data.length === 1 &&
      own.application === 2 &&
      peer.application === 2
    ) {
      own.done = true;
      if (peer.done) life.stop("complete");
      return;
    }
    // One encrypted SDP description per endpoint. After that this route
    // cannot carry chat messages, even while the direct connection is opening.
    if (
      data[0] === HELLO &&
      data.length >= 2 &&
      data.length <= MAX_HANDSHAKE_RECORD &&
      own.application === 0
    ) {
      // SDK handshake records are bounded by the aggregate byte and frame caps below.
    } else if (data[0] === ROOT && data.length === 65 && own.application === 0)
      own.application = 1;
    else if (data[0] === CHUNK && data.length > 65 && own.application === 1)
      own.application = 2;
    else throw new Error("Unexpected introduction record.");
    if (frames >= 32 || bytes + data.length > budget) throw new Error(LIMIT);
    peer.link.send(data);
    bytes += data.length;
    frames++;
    options.onStats?.({ frames, bytes });
  }
  options.onStatus?.("waiting");
  return {
    async createOffer(role) {
      life.check();
      assertRole(role);
      if (legs.has(role))
        throw new Error("An offer already exists for this endpoint.");
      const link = new VolunteerLink({
        initiator: true,
        onRecord: (data) => record(role, data),
        onFailure: (message, problem) =>
          fail(linkFailure(message, problem), message),
      });
      legs.set(role, {
        link,
        start: false,
        done: false,
        application: 0,
        answered: false,
      });
      try {
        return await link.local("offer", life.signal, GATHER_MS);
      } catch (error) {
        fail("failed", "Could not gather a volunteer link.");
        throw error;
      }
    },
    async acceptAnswer(role, description) {
      life.check();
      assertRole(role);
      const leg = legs.get(role);
      if (!leg || leg.answered)
        throw new Error("No unanswered offer for this endpoint.");
      fingerprint(description, "answer");
      leg.answered = true;
      try {
        await leg.link.remote(description, "answer", life.signal);
        const timer = setTimeout(
          () =>
            fail(
              "unreachable",
              "The endpoint could not reach the volunteer within 20 seconds.",
            ),
          VOLUNTEER_LINK_MS,
        );
        void until(leg.link.opened.promise, life.signal).then(
          () => clearTimeout(timer),
          () => clearTimeout(timer),
        );
      } catch (error) {
        fail("failed", "The browser could not apply this endpoint's answer.");
        throw error;
      }
    },
    close() {
      life.stop("closed");
    },
  };
}

export type VolunteerEndpoint = {
  readonly contact: VolunteerContact;
  pinPeer(contact: VolunteerContact): void;
  answerOffer(offer: VolunteerDescription): Promise<VolunteerDescription>;
  connect(): Promise<VolunteerExchange>;
  close(): void;
};

/** One authenticated group invitation in one direction and its answer in the other. */
export interface VolunteerExchange {
  send(value: string): Promise<void>;
  receive(): Promise<string>;
  close(): void;
}

export async function certificatePin(
  certificate: RTCCertificate,
): Promise<string> {
  // createOffer exposes the certificate fingerprint locally. ICE gathering
  // starts only at setLocalDescription, which this temporary peer never calls.
  const pc = new RTCPeerConnection({
    iceServers: [],
    certificates: [certificate],
  });
  try {
    pc.createDataChannel("certificate");
    const offer = await pc.createOffer();
    return fingerprint({ type: "offer", sdp: offer.sdp ?? "" }, "offer");
  } finally {
    pc.close();
  }
}

export async function createVolunteerEndpoint(
  options: VolunteerOptions<VolunteerEndpointStatus> & {
    role: VolunteerRole;
    signingSuite?: SigningAlgorithm;
  },
): Promise<VolunteerEndpoint> {
  const role = options.role;
  assertRole(role);
  const expires = deadline(options.expiresAt);
  if (!roomCryptoEnabled(PRIVATE_SESSION_POLICY))
    throw new Error("This introduction's cryptographic suite was retired.");
  const [wasmBinary, certificate] = await Promise.all([
    roomWasmBinary(),
    newLinkCertificate(),
  ]);
  const [ownPin, identity] = await Promise.all([
    certificatePin(certificate),
    freshGroupIdentity(wasmBinary, options.signingSuite),
  ]);
  function forgetIdentity() {
    wipeGroupIdentity(identity);
  }
  if (expires <= Date.now()) {
    forgetIdentity();
    throw new Error("This introduction expired.");
  }
  const contact: VolunteerContact = Object.freeze({
    version: 1,
    role,
    identity: groupIdentityId(identity),
    fingerprint: ownPin,
  });
  let peer: VolunteerContact | undefined, hop: VolunteerLink | undefined;
  let session: P2PartySession | undefined,
    connecting: Promise<VolunteerExchange> | undefined;
  let started = false,
    sawReady = false,
    sent = false,
    received = false,
    finished = false;
  const ready = deferred<void>(),
    routed = new Inbox();
  const life = introductionLifecycle({ ...options, expiresAt: expires }, () => {
    hop?.close();
    routed.clear();
    forgetIdentity();
    if (session) void session.destroy().catch(() => {});
  });
  const fail = (problem: VolunteerProblem, message: string) =>
    life.stop("failed", problem, message);

  async function negotiate(contactPin: VolunteerContact, relay: VolunteerLink) {
    options.onStatus?.("contacting-volunteer");
    // Only the volunteer knows when they pasted this answer. Give the guest
    // a recovery hint while keeping a late answer usable until offer expiry.
    const waiting = setTimeout(
      () => options.onStatus?.("volunteer-unconfirmed"),
      VOLUNTEER_LINK_MS,
    );
    try {
      await until(relay.opened.promise, life.signal);
    } finally {
      clearTimeout(waiting);
    }
    life.check();
    started = true;
    relay.send(packet(START, Uint8Array.of(role === "initiator" ? 0 : 1)));
    options.onStatus?.("waiting-for-person");
    await until(ready.promise, life.signal);
    const timer = setTimeout(
      () =>
        fail(
          "failed",
          "The two people could not authenticate their introduction within 30 seconds.",
        ),
      NEGOTIATION_MS,
    );
    try {
      options.onStatus?.("authenticating");
      // The pinned, fresh public keys in a fixed role order name this one
      // session. The SDK binds both signing keys, DTLS pins and suite again.
      const orderedKeys =
        role === "initiator"
          ? [contact.identity, contactPin.identity]
          : [contactPin.identity, contact.identity];
      const established = await createSession({
        role,
        identity,
        ...(await groupPeerAuthentication(identity, contactPin.identity)),
        channel: {
          // Both 32-byte pins in role order; the SDK binds each suite in its transcript.
          channelId: Uint8Array.fromHex(
            orderedKeys
              .map((id) => readSigningIdentityId(id)!.publicKey)
              .join(""),
          ),
          localFingerprint: Uint8Array.fromHex(ownPin),
          remoteFingerprint: Uint8Array.fromHex(contactPin.fingerprint),
        },
        transport: {
          send: (bytes) => {
            life.check();
            relay.send(packet(HELLO, bytes));
          },
          recv: () => routed.read(HELLO, life.signal),
        },
        mode: PRIVATE_SESSION_POLICY.authMode,
        pqMode: PRIVATE_SESSION_POLICY.pqMode,
        crypto: { wasmBinary },
      });
      if (life.closed) {
        await established.destroy();
        life.check();
      }
      session = established;
      forgetIdentity();
      life.check();
      options.onStatus?.("connecting");
      const complete = () => {
        if (sent && received && !finished) {
          finished = true;
          relay.send(packet(DONE));
        }
      };
      let reading = false,
        writing = false;
      return {
        async send(value: string) {
          life.check();
          if (writing || !value || value.length > MAX_GROUP_CODE + 100)
            throw Error("Invalid introduction message.");
          writing = true;
          await sendSdkMessage(
            established,
            relay,
            encoder.encode(value),
            life.check,
          );
          sent = true;
          complete();
        },
        async receive() {
          life.check();
          if (reading) throw Error("This invitation has already been read.");
          reading = true;
          const bytes = await readSdkMessage(
            established,
            routed,
            life.signal,
            WIRE_CHUNK_FRAME_LEN,
          );
          if (!bytes.length || bytes.length > MAX_GROUP_CODE + 100)
            throw Error("Invalid introduction message.");
          received = true;
          complete();
          return decoder.decode(bytes);
        },
        close() {
          life.stop("closed");
        },
      };
    } finally {
      clearTimeout(timer);
    }
  }

  options.onStatus?.("waiting");
  return {
    contact,
    pinPeer(value) {
      life.check();
      validateContact(value, opposite(role));
      if (value.identity === contact.identity || value.fingerprint === ownPin)
        throw new Error("Paste the other person's contact card.");
      if (
        peer &&
        (peer.identity !== value.identity ||
          peer.fingerprint !== value.fingerprint)
      )
        throw new Error("This introduction already has a pinned contact.");
      peer = { ...value };
    },
    async answerOffer(offer) {
      life.check();
      fingerprint(offer, "offer");
      if (hop)
        throw new Error("This endpoint already answered a volunteer link.");
      hop = new VolunteerLink({
        certificate,
        initiator: false,
        onRecord(data) {
          life.check();
          if (data.length === 1 && data[0] === READY && started && !sawReady) {
            sawReady = true;
            ready.resolve();
            return;
          }
          if (
            !sawReady ||
            finished ||
            (data[0] !== HELLO && data[0] !== ROOT && data[0] !== CHUNK)
          )
            throw new Error("Unexpected volunteer record.");
          routed.push(data);
        },
        onFailure(reason, problem) {
          if (!started)
            fail("link", "The direct connection to the volunteer closed.");
          else if (!finished) fail(linkFailure(reason, problem), reason);
          else life.stop("complete");
        },
      });
      try {
        await hop.remote(offer, "offer", life.signal);
        return await hop.local("answer", life.signal, GATHER_MS);
      } catch (error) {
        fail("failed", "The volunteer offer could not be answered.");
        throw error;
      }
    },
    connect() {
      life.check();
      if (!hop || !peer)
        throw new Error(
          "Answer a volunteer offer and pin the other person's contact first.",
        );
      connecting ??= negotiate(peer, hop).catch((error: unknown) => {
        if (!life.closed)
          fail(
            "failed",
            "The peers could not authenticate their introduction.",
          );
        throw error;
      });
      return connecting;
    },
    close() {
      life.stop("closed");
    },
  };
}
