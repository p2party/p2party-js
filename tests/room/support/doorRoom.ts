/**
 * A room in memory for door tests: a real certified chain with the door on,
 * a coordinator that admits through the door, and arrivals whose groups
 * join it. No WebRTC: descriptions are fixed SDP with the members' pins.
 */
import { wasmBinary } from "./environment";
import * as sdk from "../../../src/session";
import {
  authorizeRollingJoin,
  certifyRollingChange,
  applyRollingCertificate,
  createRollingGenesis,
  foundingDoor,
  proveRollingJoin,
  verifyRollingChain,
  type RollingChain,
  type RollingMember,
  type RollingView,
} from "../../../src/room/rollingGroupMembership";
import { ROLLING_VERSION } from "../../../src/room/rollingGroupProtocol";
import {
  admitThroughCarrier,
  enterThroughDoor,
  type DoorInstance,
} from "../../../src/room/doorAdmission";
import {
  DoorKeeper,
  type DoorKeeperHost,
  type DoorSecrets,
} from "../../../src/room/doorKeeper";
import {
  exportDoorKey,
  newDoorSigningKey,
  BASE64URL,
  type DoorSignaling,
  type DoorSigningKey,
} from "../../../src/room/doorSignaling";
import type {
  DynamicGroupAnswer,
  DynamicGroupInvite,
} from "../../../src/room/dynamicGroupTransport";
import { member, randomHex, type Device } from "./rollingGroup";
import {
  headOf,
  signDoorFreshness,
  statementDigest,
  type DoorHeadStatement,
} from "../../../src/room/doorFreshness";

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
  words!: Awaited<ReturnType<typeof sdk.createOneRoomDoor>>;
  doorKey!: DoorSigningKey;
  seed!: string;
  readonly devices = new Map<string, Device>();
  private sponsor?: { invite: DynamicGroupInvite; door?: number };
  static async create() {
    const room = new Room();
    room.founder = await member("Founder");
    room.words = await sdk.createOneRoomDoor();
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
  /** The current head's statement, signed by every member at `at`. */
  async attest(at = Date.now()): Promise<DoorHeadStatement> {
    const view = this.view;
    const signers = [...this.devices.values()].filter((d) =>
      view.members.some((m) => m.identity === d.card.identity),
    );
    return {
      ...headOf(view),
      signatures: await Promise.all(
        signers.map((d) => signDoorFreshness(view, d.signer, at)),
      ),
    };
  }
  /** A statement the coordinator will deliver, and what the arrival's
   * completed door session establishes about it. */
  async sessionProof() {
    const statement = await this.attest();
    return {
      statement,
      proof: {
        locatorCommitment: this.words.locatorCommitment,
        doorKey: this.view.door!.doorKey!,
        epoch: this.view.door!.epoch,
        statement: await statementDigest(statement),
      },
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
  readonly group = {
    createInvite: async (
      _target?: string,
      _ticket?: string,
      _hand?: boolean,
      _back?: unknown,
      via?: { door: number },
    ): Promise<DynamicGroupInvite> => {
      const invite: DynamicGroupInvite = {
        version: ROLLING_VERSION,
        groupId: this.view.roomId,
        id: randomHex(16),
        expiresAt: Date.now() + 60_000,
        anchor: this.view.anchor,
        head: this.view.head,
        coordinator: this.founder.card,
        description: {
          type: "offer",
          sdp: fakeSdp(this.founder.card.fingerprint, "actpass"),
        },
      };
      this.sponsor = { invite, door: via?.door };
      return invite;
    },
    acceptAnswer: async (answer: DynamicGroupAnswer, m: RollingMember) => {
      if (answer.id !== this.sponsor?.invite.id) throw Error("No invitation.");
      const guest = this.devices.get(m.identity)!;
      const grant = await authorizeRollingJoin(
        this.view,
        m,
        this.founder.signer,
        this.sponsor.door,
      );
      // The candidate's own proof, with its consent to hold the door.
      const p = await proveRollingJoin(this.view, grant, guest.signer, true);
      const voters = [...this.devices.values()].filter((d) =>
        this.view.members.some((x) => x.identity === d.card.identity),
      );
      const votes = await Promise.all(
        voters.map((d) => d.voter.vote(this.view, p)),
      );
      const cert = await certifyRollingChange(this.view, p, votes);
      this.chain.certificates.push(cert);
      this.view = await applyRollingCertificate(this.view, cert);
    },
    cancelInvite: () => {},
  };
  /** An arrival's group: it answers the invitation and joins this room. */
  async arrival(name: string) {
    const guest = await member(name);
    this.devices.set(guest.card.identity, guest);
    const admitted = () =>
      this.view.members.some((m) => m.identity === guest.card.identity);
    const chain = () => this.chain;
    return {
      guest,
      group: {
        contact: guest.card,
        answerInvite: async (
          invite: DynamicGroupInvite,
        ): Promise<DynamicGroupAnswer> => ({
          version: ROLLING_VERSION,
          groupId: invite.groupId,
          id: invite.id,
          member: guest.card,
          description: {
            type: "answer",
            sdp: fakeSdp(guest.card.fingerprint, "active"),
          },
        }),
        waitForAdmission: async () => {
          if (!admitted()) throw Error("Not admitted.");
        },
        checkpoint: () => ({ chain: chain() }) as never,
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
      sdk,
      module: sdk,
      wasmBinary,
      view: () => this.view,
      reachable: options.reachable ?? (() => true),
      secrets: options.secrets ?? (() => this.secrets()),
      instances: async () => instances,
      connect: (url) => this.connect(url, options.authority),
      admit: (request, carrier, knockId, signal) =>
        admitThroughCarrier(carrier, request, {
          group: this.group,
          module: sdk,
          anchor: this.view.anchor,
          coordinator: this.founder.card.identity,
          signer: this.founder.signer,
          knockId,
          door: this.view.door!.epoch,
          statement: () => this.attest(),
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
      sdk,
      module: sdk,
      wasmBinary,
      name: this.words.name,
      pin,
      instances,
      group: async () => arrival.group,
      connect: (url) => this.connect(url, authority),
      signal: AbortSignal.timeout(60_000),
      patienceMs: 0,
      retryMs: 1,
    });
  }
}
