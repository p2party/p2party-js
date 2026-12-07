import type { P2PartySession } from "@p2party/session";
import { ControlLane } from "./controlLane";
import {
  fingerprint,
  type VolunteerDescription,
  type VolunteerLink,
} from "./volunteerChannels";

type Signal =
  { request: true } | { seq: number; description: VolunteerDescription };
const encode = new TextEncoder();
const decode = new TextDecoder("utf-8", { fatal: true });

/** Once a room is using its permitted TURN delivery fallback, keep the ICE
 * exchange on a distinct reliable SCTP stream. Each room and peer derives
 * a separate encryption key from the authenticated session for this stream.
 * The door's ICE channel bootstraps recovery if the entire PC has gone. */
export class RoomIceRestart {
  private readonly channel: RTCDataChannel;
  private seq = 0;
  private seen = 0;
  private pending?: number;
  private after = 0;
  private acceptAfter = 0;
  private timer?: ReturnType<typeof setTimeout>;
  private constructor(
    private readonly link: VolunteerLink,
    private readonly lane: ControlLane,
    private readonly offerer: boolean,
    private readonly pin: string,
    private readonly signal: AbortSignal,
  ) {
    // Both endpoints advertised this capability. The room PC's sole
    // automatically negotiated data stream already has ID 0 or 1.
    const channel = (this.channel = link.pc.createDataChannel(
      "p2party-room-ice-restart-v1",
      { negotiated: true, id: 4, ordered: true },
    ));
    channel.binaryType = "arraybuffer";
    let handling = false;
    channel.onmessage = ({ data }) => {
      if (
        handling ||
        !(data instanceof ArrayBuffer) ||
        !data.byteLength ||
        data.byteLength > 64 * 1024
      )
        return channel.close();
      handling = true;
      void this.receive(new Uint8Array(data))
        .catch(() => channel.close())
        .finally(() => {
          handling = false;
        });
    };
    signal.addEventListener(
      "abort",
      () => {
        clearTimeout(this.timer);
        channel.close();
      },
      { once: true },
    );
  }
  static async open(
    link: VolunteerLink,
    session: P2PartySession,
    offerer: boolean,
    pin: string,
    signal: AbortSignal,
  ) {
    const lane = await ControlLane.create(
      session,
      "p2party/room/ice-restart/v1/",
      ["offerer", "answerer"],
      offerer,
      1,
    );
    signal.throwIfAborted();
    return new RoomIceRestart(link, lane, offerer, pin, signal);
  }
  private async send(value: Signal) {
    const record = await this.lane.seal(encode.encode(JSON.stringify(value)));
    if (
      this.channel.readyState !== "open" ||
      this.channel.bufferedAmount > 64 * 1024
    )
      throw Error("ICE signaling is unavailable.");
    this.channel.send(record);
  }
  retry() {
    if (
      this.signal.aborted ||
      this.channel.readyState !== "open" ||
      this.pending !== undefined ||
      this.link.pc.signalingState !== "stable" ||
      performance.now() < this.after
    )
      return;
    this.after = performance.now() + 12_000;
    if (!this.offerer) {
      void this.send({ request: true }).catch(() => {});
      return;
    }
    const seq = (this.pending = ++this.seq);
    this.link.onCandidate(() => {});
    this.timer = setTimeout(() => void this.rollback(seq), 10_000);
    void this.link
      .local("offer", this.signal, 2500, true)
      .then((description) => {
        if (this.pending === seq) return this.send({ seq, description });
        return undefined;
      })
      .catch(() => this.rollback(seq));
  }
  private async rollback(seq: number) {
    if (this.pending !== seq) return;
    clearTimeout(this.timer);
    if (
      !this.signal.aborted &&
      this.link.pc.signalingState === "have-local-offer"
    )
      await this.link.pc
        .setLocalDescription({ type: "rollback" })
        .catch(() => {});
    this.pending = undefined;
  }
  private async receive(bytes: Uint8Array<ArrayBuffer>) {
    const frame = JSON.parse(
      decode.decode(await this.lane.open(bytes)),
    ) as Signal;
    if ("request" in frame) {
      if (frame.request === true && this.offerer) this.retry();
      return;
    }
    const { seq, description } = frame;
    if (!Number.isSafeInteger(seq) || seq < 1) return;
    if (this.offerer) {
      if (
        this.pending !== seq ||
        this.link.pc.signalingState !== "have-local-offer"
      )
        return;
      if (fingerprint(description, "answer") !== this.pin)
        throw Error("The ICE answer changed the certified peer.");
      clearTimeout(this.timer);
      try {
        await this.link.remote(description, "answer", this.signal, this.pin);
        this.pending = undefined;
      } catch {
        await this.rollback(seq);
      }
      return;
    }
    if (
      seq <= this.seen ||
      performance.now() < this.acceptAfter ||
      this.link.pc.signalingState !== "stable"
    )
      return;
    if (fingerprint(description, "offer") !== this.pin)
      throw Error("The ICE offer changed the certified peer.");
    this.seen = seq;
    this.acceptAfter = performance.now() + 8_000;
    this.link.onCandidate(() => {});
    await this.link.remote(description, "offer", this.signal, this.pin);
    try {
      await this.send({
        seq,
        description: await this.link.local("answer", this.signal, 2500),
      });
    } catch {
      if (this.link.pc.pendingRemoteDescription)
        await this.link.pc
          .setRemoteDescription({ type: "rollback" })
          .catch(() => {});
    }
  }
}
