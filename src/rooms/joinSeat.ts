/**
 * The identity a browser joins a room as.
 *
 * A room cannot know that a guest received its admission, so a join that
 * breaks at the last step may have been certified already. Every attempt of
 * one entry therefore joins as the same identity, with the same connection
 * certificate: the automatic retries, a person's "try again", and a reload.
 * A room that had already added that identity gives it the same seat
 * instead of a second one (dynamicGroupTransport.ts, `reseat`).
 *
 * A room wipes its copy of the identity when it closes, so each attempt
 * takes a fresh copy from where the entry keeps it: a {@link JoinSeat}.
 * `GroupReload` is one, and keeps it across a reload; {@link memorySeat}
 * keeps it for as long as the page lives.
 */
import {
  freshGroupIdentity,
  wipeGroupIdentity,
  type GroupIdentity,
} from "./groupSigningIdentity";
import { roomWasmBinary } from "./services";

export type JoinSeat = {
  /** A copy of the identity and its connection certificate, to pass to
   * `createDynamicGroup` as `restored`. */
  own(): Promise<{ identity: GroupIdentity; certificate: RTCCertificate }>;
};

/** The certificate of a member's links: its pin is part of the member's
 * card, so it lives as long as the identity. */
export const newLinkCertificate = () =>
  RTCPeerConnection.generateCertificate({
    name: "ECDSA",
    namedCurve: "P-256",
  } as EcKeyGenParams);

/** A seat kept in memory, made at its first use. */
export function memorySeat(
  wasmBinary?: ArrayBuffer | Uint8Array,
): JoinSeat & { wipe(): void } {
  let kept: ReturnType<JoinSeat["own"]> | undefined;
  return {
    async own() {
      kept ??= (async () => {
        const [identity, certificate] = await Promise.all([
          freshGroupIdentity(wasmBinary ?? (await roomWasmBinary())),
          newLinkCertificate(),
        ]);
        return { identity, certificate };
      })();
      const { identity, certificate } = await kept;
      return { identity: structuredClone(identity), certificate };
    },
    wipe() {
      void kept?.then(
        ({ identity }) => wipeGroupIdentity(identity),
        () => {},
      );
      kept = undefined;
    },
  };
}
