import { selectedIcePair } from "@p2party/net";
import {
  DOOR_BYTES_PER_DIRECTION,
  DOOR_FRAME_BYTES,
  DOOR_FRAMES_PER_DIRECTION,
} from "./doorSignaling";
import type { DoorFrames } from "./doorSession";
import { waitForService } from "./hostedBlindChat";
import {
  fingerprint,
  Inbox,
  until,
  VolunteerLink,
  type VolunteerDescription,
} from "./volunteerChannels";

/** A separate, short-lived WebRTC connection for the authenticated door
 * exchange. Its only consumer is DoorPipe. A room data link has its own PC,
 * DTLS certificate, session and candidate policy. */
export class DoorIceSignal implements DoorFrames {
  private readonly link: VolunteerLink;
  private readonly stop = new AbortController();
  private readonly inbox = new Inbox(
    DOOR_FRAMES_PER_DIRECTION,
    DOOR_BYTES_PER_DIRECTION,
  );
  private sent = 0;
  private sentBytes = 0;
  private received = 0;
  private receivedBytes = 0;
  constructor(
    private readonly signal: AbortSignal,
    servers?: RTCIceServer[],
    lookupUrls: string[] = [],
  ) {
    this.link = new VolunteerLink({
      initiator: !!servers,
      label: "p2party-room-ice-v1",
      allowRelay: true,
      relayOnly: !!servers,
      useStun: lookupUrls.length > 0,
      lookupUrls,
      relayServers: servers,
      onRecord: (frame) => {
        this.receivedBytes += frame.length;
        if (
          ++this.received > DOOR_FRAMES_PER_DIRECTION ||
          this.receivedBytes > DOOR_BYTES_PER_DIRECTION ||
          frame.length > DOOR_FRAME_BYTES
        )
          throw Error("The ICE signaling exchange exceeded its budget.");
        this.inbox.push(frame);
      },
      onFailure: (message) => this.close(Error(message)),
    });
  }
  get budget() {
    return {
      frames: DOOR_FRAMES_PER_DIRECTION - this.sent,
      bytes: DOOR_BYTES_PER_DIRECTION - this.sentBytes,
    };
  }
  async local(type: "offer" | "answer") {
    const description = await this.link.local(type, this.signal, 3500);
    if (type === "offer") this.requireRelayOffer(description);
    return description;
  }
  private requireRelayOffer(description: VolunteerDescription) {
    const candidates = description.sdp
      .split(/\r?\n/u)
      .filter((line) => line.startsWith("a=candidate:"));
    if (
      !candidates.length ||
      candidates.some((line) => !/ typ relay(?: |$)/u.test(line))
    )
      throw Error("The ICE signaling offer requires relay candidates.");
  }
  async remote(value: unknown, type: "offer" | "answer") {
    const description = value as VolunteerDescription;
    // Both descriptions, including their certificate fingerprints, were
    // exchanged inside this knock's authenticated PIN session.
    const pin = fingerprint(description, type);
    if (type === "offer") this.requireRelayOffer(description);
    await this.link.remote(description, type, this.signal, pin);
  }
  async connected(checkLocalRelay: boolean) {
    await until(
      this.link.opened.promise,
      AbortSignal.any([
        this.stop.signal,
        this.signal,
        AbortSignal.timeout(6000),
      ]),
    );
    if (checkLocalRelay) {
      const observed = AbortSignal.any([
        this.stop.signal,
        this.signal,
        AbortSignal.timeout(1500),
      ]);
      let pair = selectedIcePair(await this.link.pc.getStats());
      while (!pair && !observed.aborted) {
        await waitForService(100, observed);
        pair = selectedIcePair(await this.link.pc.getStats());
      }
      if (pair?.localType !== "relay")
        throw Error("The signaling path has no selected local TURN candidate.");
    }
  }
  send(bytes: Uint8Array) {
    if (
      !bytes.length ||
      bytes.length > DOOR_FRAME_BYTES ||
      this.budget.frames < 1 ||
      this.budget.bytes < bytes.length
    )
      throw Error("The ICE signaling exchange exceeded its budget.");
    this.link.send(Uint8Array.from(bytes));
    this.sent++;
    this.sentBytes += bytes.length;
  }
  recv(signal?: AbortSignal) {
    return this.inbox.next(
      AbortSignal.any([
        this.signal,
        this.stop.signal,
        ...(signal ? [signal] : []),
      ]),
    );
  }
  close(reason?: Error) {
    if (this.stop.signal.aborted) return;
    this.stop.abort(reason);
    this.link.close();
    this.inbox.clear();
  }
}
