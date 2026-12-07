/**
 * A room in memory for door tests: a real certified chain with the door on,
 * a coordinator that admits through the door, and arrivals whose groups
 * join it. No WebRTC: descriptions are fixed SDP with the members' pins, and
 * an arrival's first link is {@link admitOverLink}, the steps the transport
 * runs over it with the same functions: the chain in pages from the anchor,
 * the one check at its head, then the arrival's own proof.
 */
import { wasmBinary } from "./environment";
import * as envelopes from "../../src/groupEnvelopes";
import { createOneRoomDoor } from "../../src/oneRoomKeys";
import {
  authorizeRollingJoin,
  certifyRollingChange,
  applyRollingCertificate,
  createRollingGenesis,
  doorHolders,
  foundingDoor,
  proveRollingJoin,
  proveRollingSeat,
  verifyRollingChain,
  verifyRollingGenesis,
  type RollingCertificate,
  type RollingChain,
  type RollingGrant,
  type RollingMember,
  type RollingProposal,
  type RollingView,
} from "../../src/rollingGroupMembership";
import { HistorySuffix, historyPage } from "../../src/dynamicGroupHistory";
import type { DynamicFrame } from "../../src/dynamicGroupWire";
import {
  packSuccessorProof,
  verifyAdmissionHead,
  type AdmissionDoor,
} from "../../src/linkAdmission";
import { DoorNotCurrent } from "../../src/connectionProblems";
import { ROLLING_VERSION } from "../../src/rollingGroupProtocol";
import {
  admitThroughCarrier,
  enterThroughDoor,
  joinThroughCarrier,
  type DoorInstance,
  type DoorRequest,
} from "../../src/doorAdmission";
import {
  memoryCarriers,
  type IntroductionCarrier,
  type KnownRoom,
} from "../../src/linkExchange";
import {
  DoorKeeper,
  type DoorKeeperHost,
  type DoorSecrets,
} from "../../src/doorKeeper";
import {
  exportDoorKey,
  newDoorSigningKey,
  type DoorSignaling,
  type DoorSigningKey,
} from "../../src/doorSignaling";
import type {
  DynamicGroupAnswer,
  DynamicGroupInvite,
} from "../../src/dynamicGroupTransport";
import { member, randomHex, type Device } from "./rollingGroup";
import type { JoinSeat } from "../../src/joinSeat";
import { signDoorFreshness, type DoorFreshness } from "../../src/doorFreshness";
import { BASE64URL } from "@p2party/protocol";

/** For entries whose fake room is its own identity already: nothing here
 * makes a browser certificate, and the fake never reads what it is given. */
export const noSeat: JoinSeat = {
  own: () => Promise.resolve({} as Awaited<ReturnType<JoinSeat["own"]>>),
};

/** What a coordinator sends when a newcomer's link opens. */
export type Welcome = {
  genesis: unknown;
  epoch: number;
  head: string;
  grant: RollingGrant;
  fresh?: unknown;
};
/**
 * A newcomer's end of its first link, as the transport runs it
 * (dynamicGroupTransport.ts, `welcome` and `endPage`): the chain in pages
 * from the room's anchor, or from the view a returning member stored; the
 * one check at the head it reached; then its own proof.
 */
export async function admitOverLink(link: {
  guest: Device;
  invite: Pick<
    DynamicGroupInvite,
    "anchor" | "head" | "groupId" | "coordinator"
  >;
  welcome: Welcome;
  /** The coordinator's answer to a history request. */
  page(request: DynamicFrame): DynamicFrame | undefined;
  door?: AdmissionDoor;
  /** A returning member's stored view. */
  base?: RollingView;
  ticket?: { ticket: string; parent: string };
  holdDoor?: boolean;
  now?: number;
}): Promise<{ view: RollingView; proof: RollingProposal }> {
  const { welcome, invite } = link;
  if (welcome.head !== invite.head)
    throw Error("The private invitation head changed.");
  const suffix = new HistorySuffix(
    link.base ?? (await verifyRollingGenesis(welcome.genesis, invite.anchor)),
    invite.head,
    welcome.epoch,
  );
  while (!suffix.complete) {
    const page = link.page(suffix.request());
    if (!page) throw Error("The room’s host stopped sending its history.");
    await suffix.accept(page);
  }
  await verifyAdmissionHead({
    verified: suffix.view,
    roomId: invite.groupId,
    head: invite.head,
    peer: invite.coordinator,
    ticket: link.ticket,
    grant: welcome.grant,
    door: link.door,
    returning: !!link.base,
    fresh: welcome.fresh,
    now: link.now,
  });
  return {
    view: suffix.view,
    proof: await proveRollingJoin(
      suffix.view,
      welcome.grant,
      link.guest.signer,
      link.holdDoor === true && welcome.grant.door !== undefined,
    ),
  };
}

export type Connect = (
  url: string,
  authority?: string,
) => Promise<DoorSignaling>;
export const fakeSdp = (fingerprint: string, setup: string) =>
  [
    "v=0",
    "o=- 4611731400430051336 2 IN IP4 127.0.0.1",
    "s=-",
    "t=0 0",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
    "c=IN IP4 0.0.0.0",
    `a=fingerprint:sha-256 ${fingerprint.toUpperCase().match(/../g)!.join(":")}`,
    `a=setup:${setup}`,
    "a=candidate:1 1 udp 2122260223 192.0.2.10 50000 typ host",
    "",
  ].join("\r\n");

/**
 * A room in memory: a real certified chain with the door on, a coordinator
 * that admits through the door, and arrivals whose groups join it.
 */
export class Room {
  connect: Connect = () => Promise.reject(Error("No signaling in this test."));
  view!: RollingView;
  chain!: RollingChain;
  founder!: Device;
  words!: Awaited<ReturnType<typeof createOneRoomDoor>>;
  doorKey!: DoorSigningKey;
  seed!: string;
  readonly devices = new Map<string, Device>();
  private sponsor?: {
    invite: DynamicGroupInvite;
    door?: number;
    throughDoor: boolean;
  };
  /** Arrivals' ends of their first links, by identity. */
  readonly links = new Map<
    string,
    (
      welcome: Welcome,
      page: (request: DynamicFrame) => DynamicFrame | undefined,
    ) => Promise<RollingProposal>
  >();
  /** A test may hold an arrival's link back, as a real one takes time to
   * open: until then the door keeps carrying candidates. */
  linkOpens?: () => Promise<void>;
  /** The coordinator this room's invitations name; a test replaces it to
   * play a holder that substitutes the coordinator. */
  coordinator?: RollingMember;
  static async create(founder?: Device) {
    const room = new Room();
    room.founder = founder ?? (await member("Founder"));
    room.words = await createOneRoomDoor();
    room.doorKey = await newDoorSigningKey();
    room.seed = await exportDoorKey(room.doorKey);
    room.chain = await createRollingGenesis(
      randomHex(16),
      room.founder.card,
      room.founder.signer,
      true,
      foundingDoor(
        room.founder.card.identity,
        room.words.locatorCommitment,
        room.doorKey.publicKey.toBase64(BASE64URL),
      ),
    );
    room.view = await verifyRollingChain(room.chain);
    room.devices.set(room.founder.card.identity, room.founder);
    return room;
  }
  /** Certify a change with the votes of every member this room holds. */
  async certify(
    p: RollingProposal,
    evidence?: (id: string) => Record<string, unknown> | undefined,
    abstaining: string[] = [],
  ) {
    const view = this.view;
    const voters = [...this.devices.values()].filter(
      (d) =>
        !abstaining.includes(d.card.identity) &&
        view.members.some((m) => m.identity === d.card.identity),
    );
    const votes = await Promise.all(
      voters.map((d) =>
        d.voter.vote(view, p, evidence?.(d.card.identity) as never),
      ),
    );
    const cert = await certifyRollingChange(view, p, votes);
    this.chain.certificates.push(cert);
    this.view = await applyRollingCertificate(view, cert);
    // A newcomer the room added learns it and takes its seat, as the
    // transport does on the commit: only then is it a member.
    const added =
      p.type === "add" &&
      this.view.arriving?.find((m) => m.identity === p.grant.member.identity);
    if (added && !this.unseated.has(added.identity))
      await this.certify(
        await proveRollingSeat(
          this.view,
          this.devices.get(added.identity)!.signer,
        ),
      );
    else this.wake();
  }
  /** Arrivals that never learn they were added: their seats stay untaken. */
  readonly unseated = new Set<string>();
  // Arrivals waiting for their admission or its refusal.
  private readonly waiting = new Set<() => void>();
  private wake() {
    for (const resolve of this.waiting) resolve();
    this.waiting.clear();
  }
  /** Admit a member by link, with no door. */
  async join(name: string, guest?: Device) {
    const extra = guest ?? (await member(name));
    this.devices.set(extra.card.identity, extra);
    const coordinator = this.devices.get(this.view.host)!;
    const grant = await authorizeRollingJoin(
      this.view,
      extra.card,
      coordinator.signer,
    );
    await this.certify(await proveRollingJoin(this.view, grant, extra.signer));
    return extra;
  }
  /** A room of `size` members with the door on. */
  static async sized(size: number) {
    const room = await Room.create();
    for (let i = 1; i < size; i++) await room.join("Extra " + i);
    return room;
  }
  /**
   * One door session over carriers in memory: the coordinator's exchange
   * and the arrival's, as the holder and the PIN session would carry them.
   */
  async admit(
    arrival: Awaited<ReturnType<Room["arrival"]>>,
    options: {
      request?: DoorRequest;
      room?: KnownRoom;
      door?: AdmissionDoor;
      /** Someone that plays the coordinator without being it. */
      impostor?: Device;
      /** Change what the coordinator's first message carries. */
      tamper?: (offer: Record<string, unknown>) => Record<string, unknown>;
      /** Stand between the two ends, as a holder that forwards does: see,
       * change, drop or add to what one end sends the other. */
      relay?: (
        message: Uint8Array,
        to: "arrival" | "coordinator",
      ) => Uint8Array | Uint8Array[] | undefined;
    } = {},
  ) {
    const coordinator = options.impostor ?? this.devices.get(this.view.host)!;
    if (options.impostor) this.coordinator = options.impostor.card;
    const [plainHost, plainGuest] = memoryCarriers();
    const { tamper, relay } = options;
    let first = true;
    // What each end receives, as a holder in between could change it: the
    // offer's fields, or any message either way.
    const between = (
      end: IntroductionCarrier,
      to: "arrival" | "coordinator",
    ): IntroductionCarrier =>
      !relay && !(tamper && to === "arrival")
        ? end
        : {
            ...end,
            async *receive(signal) {
              for await (const message of end.receive(signal)) {
                let passed: Uint8Array = message;
                if (to === "arrival" && first && tamper) {
                  first = false;
                  passed = new TextEncoder().encode(
                    JSON.stringify(
                      tamper(
                        JSON.parse(new TextDecoder().decode(message)) as Record<
                          string,
                          unknown
                        >,
                      ),
                    ),
                  );
                }
                const out = relay ? relay(passed, to) : passed;
                if (out instanceof Uint8Array) yield out;
                else if (out) yield* out;
              }
            },
          };
    const host = between(plainHost, "coordinator");
    const guest = between(plainGuest, "arrival");
    const knockId = crypto
      .getRandomValues(new Uint8Array(16))
      .toBase64(BASE64URL);
    const request = options.request ?? { t: "request", kind: "join" };
    const [admitted, joined] = await Promise.allSettled([
      admitThroughCarrier(host, request, {
        group: this.group,
        module: envelopes,
        anchor: this.view.anchor,
        coordinator: coordinator.card.identity,
        signer: coordinator.signer,
        knockId,
        door: this.view.door!.epoch,
        proof: this.proof,
        wasmBinary,
        signal: AbortSignal.timeout(30_000),
        answerMs: 3000,
      }),
      joinThroughCarrier(guest, {
        group: async () => arrival.group,
        module: envelopes,
        room: options.room ?? { anchor: this.view.anchor },
        knockId,
        returning: request.kind === "return",
        door: options.door ?? this.door(),
        wasmBinary,
        signal: AbortSignal.timeout(30_000),
        // An arrival that stops closes its end, as its knock would.
      }).finally(() => guest.close()),
    ]);
    if (joined.status === "rejected") throw joined.reason;
    if (admitted.status === "rejected") throw admitted.reason;
    return joined.value;
  }
  /** Every member's signature that the head is current, at `at`: none for
   * a head whose door is stale, which members do not sign. */
  async fresh(at = Date.now()): Promise<DoorFreshness[] | undefined> {
    const view = this.view;
    const signers = [...this.devices.values()].filter((d) =>
      view.members.some((m) => m.identity === d.card.identity),
    );
    try {
      return await Promise.all(
        signers.map((d) => signDoorFreshness(view, d.signer, at)),
      );
    } catch (error) {
      if (error instanceof DoorNotCurrent) return undefined;
      throw error;
    }
  }
  /** The room's certified coordinator. */
  host() {
    return this.view.members.find((m) => m.identity === this.view.host)!;
  }
  /** What an arrival's completed door session established. */
  door(): AdmissionDoor {
    return {
      locatorCommitment: this.words.locatorCommitment,
      doorKey: this.view.door!.doorKey!,
    };
  }
  secrets(): DoorSecrets {
    return {
      epoch: this.view.door!.epoch,
      name: this.words.name,
      words: this.words.words,
      keys: this.words,
      doorKey: this.doorKey,
      seed: this.seed,
    };
  }
  // The coordinator's side, as the transport offers it.
  /** A successor's proof, as the transport makes it for an arrival that
   * names an earlier coordinator: from the head that arrival holds. */
  proof = async (known: {
    head: string;
    stored: boolean;
  }): Promise<Uint8Array | undefined> =>
    packSuccessorProof(this.chain, await this.fresh(), known);
  /** Candidates each end finds for an arrival's link, and what each end
   * applied of the other's. No WebRTC here: tests name them. */
  readonly ice = {
    coordinator: [] as string[],
    arrival: [] as string[],
    appliedByCoordinator: [] as (string | null)[],
    appliedByArrival: [] as (string | null)[],
  };
  readonly group = {
    trickle: (_id: string, found: (candidate: string | null) => void) => {
      for (const candidate of [...this.ice.coordinator, null])
        queueMicrotask(() => found(candidate));
      return async (candidate: string | null) => {
        this.ice.appliedByCoordinator.push(candidate);
      };
    },
    createInvite: async (
      _target?: string,
      _ticket?: string,
      _hand?: boolean,
      back?: unknown,
      via?: { door: number },
    ): Promise<DynamicGroupInvite> => {
      const invite: DynamicGroupInvite = {
        version: ROLLING_VERSION,
        groupId: this.view.roomId,
        id: randomHex(16),
        expiresAt: Date.now() + 60_000,
        anchor: this.view.anchor,
        head: this.view.head,
        coordinator: this.coordinator ?? this.host(),
        description: {
          type: "offer",
          sdp: fakeSdp(
            (this.coordinator ?? this.host()).fingerprint,
            "actpass",
          ),
        },
      };
      this.sponsor = {
        invite,
        // A returning seat's grant names no door.
        door: back === "door" ? undefined : via?.door,
        throughDoor: via !== undefined,
      };
      return invite;
    },
    acceptAnswer: async (
      answer: DynamicGroupAnswer,
      m: RollingMember,
      returning = false,
    ) => {
      const sponsor = this.sponsor;
      if (answer.id !== sponsor?.invite.id) throw Error("No invitation.");
      const link = this.links.get(m.identity);
      if (!link) throw Error("The arrival's link never opened.");
      await this.linkOpens?.();
      // The transport authenticates an existing, connected seat without
      // issuing another membership change.
      if (
        returning &&
        this.view.members.some(
          (member) =>
            member.identity === m.identity &&
            member.fingerprint === m.fingerprint,
        )
      )
        return;
      // The link opened: welcome, the chain in pages, the arrival's proof.
      const grant = await authorizeRollingJoin(
        this.view,
        m,
        this.devices.get(this.view.host)!.signer,
        sponsor.door,
      );
      const chain = this.chain;
      const p = await link(
        {
          genesis: chain.genesis,
          epoch: this.view.epoch,
          head: this.view.head,
          grant,
          ...(sponsor.throughDoor && { fresh: await this.fresh() }),
        },
        (request) => historyPage(chain, request),
      );
      await this.certify(p);
    },
    cancelInvite: () => {},
  };
  /** An arrival's group: it answers the invitation, runs its end of the
   * first link and joins this room. `stored`: a returning member's view. */
  async arrival(name: string, known?: { guest: Device; stored: RollingView }) {
    const guest = known?.guest ?? (await member(name));
    this.devices.set(guest.card.identity, guest);
    const admitted = () =>
      this.view.members.some((m) => m.identity === guest.card.identity);
    const seen = { answered: 0, refusal: undefined as unknown };
    // A returning member's verified view: a successor's proof advances it.
    let stored = known?.stored;
    return {
      guest,
      seen,
      group: {
        contact: guest.card,
        trickle: (_id: string, found: (candidate: string | null) => void) => {
          for (const candidate of [...this.ice.arrival, null])
            queueMicrotask(() => found(candidate));
          return async (candidate: string | null) => {
            this.ice.appliedByArrival.push(candidate);
          };
        },
        advance: async (certificates: readonly RollingCertificate[]) => {
          for (const certificate of certificates)
            stored = await applyRollingCertificate(stored!, certificate);
        },
        answerInvite: async (
          invite: DynamicGroupInvite,
          _coordinator?: RollingMember,
          ticket?: { ticket: string; parent: string },
          _returning?: boolean,
          via?: { door?: AdmissionDoor },
        ): Promise<DynamicGroupAnswer> => {
          seen.answered++;
          this.links.set(guest.card.identity, async (welcome, page) => {
            try {
              return (
                await admitOverLink({
                  guest,
                  invite,
                  welcome,
                  page,
                  door: via?.door,
                  ticket,
                  base: stored,
                  holdDoor: true,
                })
              ).proof;
            } catch (error) {
              seen.refusal = error;
              this.wake();
              throw error;
            }
          });
          return {
            version: ROLLING_VERSION,
            groupId: invite.groupId,
            id: invite.id,
            member: guest.card,
            description: {
              type: "answer",
              sdp: fakeSdp(guest.card.fingerprint, "active"),
            },
          };
        },
        // As the transport's: admitted, or this browser's own refusal,
        // ahead of whatever ended the wait.
        waitForAdmission: async (_invite: unknown, signal?: AbortSignal) => {
          for (;;) {
            if (admitted()) return;
            if (seen.refusal) throw seen.refusal;
            signal?.throwIfAborted();
            await new Promise<void>((resolve) => {
              this.waiting.add(resolve);
              signal?.addEventListener("abort", () => resolve(), {
                once: true,
              });
            });
          }
        },
      },
    };
  }
  /** A door keeper for one member of this room. */
  keeper(
    self: string,
    instances: DoorInstance[],
    options: {
      secrets?: () => DoorSecrets | undefined;
      reachable?: (id: string) => boolean;
      authority?: string;
      pass?: (to: string, epoch: number) => void;
      notices?: string[];
    } = {},
  ) {
    const host: DoorKeeperHost = {
      self,
      module: envelopes,
      wasmBinary,
      view: () => this.view,
      door: () =>
        this.view.door && {
          record: this.view.door,
          holders: doorHolders(this.view),
          stale: this.view.doorStale,
        },
      reachable: options.reachable ?? (() => true),
      secrets: options.secrets ?? (() => this.secrets()),
      instances: async () => instances,
      connect: (url) => this.connect(url, options.authority),
      admit: (request, carrier, knockId, signal) =>
        admitThroughCarrier(carrier, request, {
          group: this.group,
          module: envelopes,
          anchor: this.view.anchor,
          coordinator: this.founder.card.identity,
          signer: this.founder.signer,
          knockId,
          door: this.view.door!.epoch,
          proof: this.proof,
          wasmBinary,
          signal,
        }),
      announce: () => {},
      pass: options.pass ?? (() => {}),
      contacted: () => {},
      notice: (n) => options.notices?.push(n),
      changed: () => {},
    };
    return new DoorKeeper(host);
  }
  enter(
    arrival: Awaited<ReturnType<Room["arrival"]>>,
    instances: DoorInstance[],
    pin = this.words.words,
    authority?: string,
  ) {
    return enterThroughDoor({
      wasmBinary,
      name: this.words.name,
      pin,
      instances,
      group: async () => arrival.group,
      // The fake arrival is its own identity already.
      seatFor: noSeat,
      connect: (url) => this.connect(url, authority),
      signal: AbortSignal.timeout(60_000),
      patienceMs: 0,
      retryMs: 1,
    });
  }
}
