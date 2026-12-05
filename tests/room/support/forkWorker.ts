/**
 * Another process that holds a room's member keys: it certifies one more
 * change on the chain it is given. A member's voting journal refuses a
 * second vote at one height within a process, so a second certified history
 * of a room can only come from keys used somewhere else, as here.
 */
import { wasmBinary } from "./environment";
import { generateSessionIdentity } from "../../../src/session";
import {
  authorizeRollingJoin,
  certifyRollingChange,
  createRollingSigner,
  createRollingVoter,
  proveRollingJoin,
  verifyRollingChain,
  type RollingChain,
  type RollingMember,
} from "../../../src/room/rollingGroupMembership";

export type ForkRequest = {
  chain: RollingChain;
  members: {
    card: RollingMember;
    keys: { ed25519PublicKey: Uint8Array; ed25519SecretKey: Uint8Array };
  }[];
};

declare const self: {
  onmessage: (event: { data: ForkRequest }) => void;
  postMessage(value: unknown): void;
};

self.onmessage = ({ data }) => {
  void (async () => {
    const devices = await Promise.all(
      data.members.map(async ({ card, keys }) => {
        const signer = await createRollingSigner(keys);
        return { card, signer, voter: createRollingVoter(signer) };
      }),
    );
    const view = await verifyRollingChain(data.chain);
    const host = devices.find((d) => d.card.identity === view.host)!;
    const keys = await generateSessionIdentity({ wasmBinary });
    const guest = await createRollingSigner(keys);
    const grant = await authorizeRollingJoin(
      view,
      {
        identity: guest.identity,
        fingerprint: crypto.getRandomValues(new Uint8Array(32)).toHex(),
        name: "In the fork",
      },
      host.signer,
    );
    const proposal = await proveRollingJoin(view, grant, guest);
    const votes = await Promise.all(
      devices.map((d) => d.voter.vote(view, proposal)),
    );
    self.postMessage(await certifyRollingChange(view, proposal, votes));
  })().catch((error: unknown) =>
    self.postMessage({ error: error instanceof Error ? error.message : "" }),
  );
};
