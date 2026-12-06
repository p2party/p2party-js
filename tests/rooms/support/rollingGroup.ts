import { expect } from "bun:test";
import { readFileSync } from "node:fs";
import { generateSessionIdentity } from "../../../src/entries/session";
import {
  applyRollingCertificate,
  authorizeRollingJoin,
  certifyRollingChange,
  createRollingGenesis,
  createRollingSigner,
  createRollingVoter,
  proveRollingJoin,
  proveRollingSeat,
  verifyRollingChain,
  type RollingChain,
  type RollingProposal,
  type RollingView,
} from "../../../src/rooms/rollingGroupMembership";

const wasmBinary = readFileSync(
  new URL("../../../src/crypto/libcrypto.wasm", import.meta.url),
);
export const randomHex = (n: number) =>
  Buffer.from(crypto.getRandomValues(new Uint8Array(n))).toString("hex");
export async function member(name: string) {
  const keys = await generateSessionIdentity({ wasmBinary });
  const signer = await createRollingSigner(keys);
  expect(await createRollingSigner(keys)).toBe(signer);
  keys.ed25519SecretKey.fill(0);
  keys.x25519SecretKey.fill(0);
  return {
    signer,
    voter: createRollingVoter(signer),
    card: { identity: signer.identity, fingerprint: randomHex(32), name },
  };
}
export type Device = Awaited<ReturnType<typeof member>>;
export async function admission(
  view: RollingView,
  host: Device,
  guest: Device,
) {
  const g = await authorizeRollingJoin(view, guest.card, host.signer);
  const p = await proveRollingJoin(view, g, guest.signer);
  if (p.type !== "add") throw Error();
  return p;
}
/** Certify `p` with the votes of `devices`, each given `evidence`, and
 * extend `chain` with it. */
export async function certify(
  chain: RollingChain,
  view: RollingView,
  devices: Device[],
  p: RollingProposal,
  evidence?: Parameters<Device["voter"]["vote"]>[2],
) {
  const votes = await Promise.all(
    devices.map((d) => d.voter.vote(view, p, evidence)),
  );
  const cert = await certifyRollingChange(view, p, votes);
  chain.certificates.push(cert);
  return applyRollingCertificate(view, cert);
}
/** The room certifies the add of `guest`. A newcomer is then arriving, with
 * no vote until its {@link seat}; a paused member is back in the seat it
 * kept. */
export async function admit(
  chain: RollingChain,
  view: RollingView,
  devices: Device[],
  guest: Device,
) {
  const host = devices.find((d) => d.card.identity === view.host)!;
  return certify(chain, view, devices, await admission(view, host, guest));
}
/** A newcomer joins: the room adds it, then seats it. */
export async function register(
  chain: RollingChain,
  view: RollingView,
  devices: Device[],
  guest: Device,
) {
  return seat(chain, await admit(chain, view, devices, guest), devices, guest);
}
/** An added member proves it learned of its admission, and the room seats
 * it: only then is it a member. */
export async function seat(
  chain: RollingChain,
  view: RollingView,
  devices: Device[],
  guest: Device,
) {
  const p = await proveRollingSeat(view, guest.signer);
  return certify(chain, view, devices, p);
}
export async function group(count: number, retainSeats = false) {
  const devices = await Promise.all(
    Array.from({ length: count }, (_, i) => member("Member " + (i + 1))),
  );
  const host = devices[0];
  const chain = await createRollingGenesis(
    randomHex(16),
    host.card,
    host.signer,
    retainSeats,
  );
  let view = await verifyRollingChain(chain);
  for (let i = 1; i < count; i++)
    view = await register(chain, view, devices.slice(0, i), devices[i]);
  return { devices, host, view, chain };
}
