/**
 * Another process that holds a room's member keys: a newcomer joins the
 * chain it is given, added and then seated. A member's voting journal
 * refuses a second vote at one height within a process, so a second
 * certified history of a room can only come from keys used somewhere else,
 * as here.
 */
import { wasmBinary } from "./environment";
import { generateSessionIdentity } from "../../../src/entries/session";
import {
  createRollingSigner,
  createRollingVoter,
  verifyRollingChain,
  type RollingChain,
} from "../../../src/rooms/rollingGroupMembership";
import { register, type Device } from "./rollingGroup";

type Keys = Parameters<typeof createRollingSigner>[0];
export type ForkRequest = {
  chain: RollingChain;
  members: { card: Device["card"]; keys: Keys }[];
};

declare const self: {
  onmessage: (event: { data: ForkRequest }) => void;
  postMessage(value: unknown): void;
};

async function device(keys: Keys, card?: Device["card"]): Promise<Device> {
  const signer = await createRollingSigner(keys);
  return {
    signer,
    voter: createRollingVoter(signer),
    card: card ?? {
      identity: signer.identity,
      fingerprint: crypto.getRandomValues(new Uint8Array(32)).toHex(),
      name: "In the fork",
    },
  };
}

self.onmessage = ({ data: { chain, members } }) => {
  void (async () => {
    const devices = await Promise.all(
      members.map(({ card, keys }) => device(keys, card)),
    );
    const shared = chain.certificates.length;
    await register(
      chain,
      await verifyRollingChain(chain),
      devices,
      await device(await generateSessionIdentity({ wasmBinary })),
    );
    // What the fork holds past the shared chain: the add and the seat.
    self.postMessage(chain.certificates.slice(shared));
  })().catch((error: unknown) =>
    self.postMessage({ error: error instanceof Error ? error.message : "" }),
  );
};
