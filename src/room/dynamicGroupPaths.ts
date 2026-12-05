import {
  isGroupIdentity,
  isSignature,
  rollingBytes,
  verifyRollingSignature,
  type RollingSigner,
} from "./rollingGroupKeys";
import type { RollingView } from "./rollingGroupRecords";
export type DirectConsent = { from: string; head: string; signature: string };
const input = (view: RollingView, from: string) =>
  rollingBytes("extra-direct-consent", [
    view.roomId,
    view.anchor,
    view.epoch,
    view.head,
    from,
  ]);
export async function offerDirect(
  view: RollingView,
  signer: RollingSigner,
): Promise<DirectConsent> {
  if (!view.members.some((m) => m.identity === signer.identity))
    throw new Error("Unadmitted direct consent.");
  return {
    from: signer.identity,
    head: view.head,
    signature: await signer.sign(input(view, signer.identity)),
  };
}
export async function checkDirect(
  view: RollingView,
  value: unknown,
): Promise<DirectConsent> {
  const c = value as Partial<DirectConsent> | undefined;
  if (
    c?.head !== view.head ||
    !isGroupIdentity(c.from) ||
    !isSignature(c.signature) ||
    !view.members.some((m) => m.identity === c.from)
  )
    throw new Error("Invalid direct consent.");
  await verifyRollingSignature(c.from, input(view, c.from), c.signature);
  return { from: c.from, head: c.head, signature: c.signature };
}
