import { beforeAll, expect, test } from "bun:test";
import { loadTestModule } from "../../src/cryptography/testModule";
import {
  openConfirmedMessageChannel,
  type ConfirmedMessagePolicy,
} from "../../src/cryptography/confirmedMessageChannel";
import type { LibCrypto } from "../../src/cryptography/libcrypto";

let module: LibCrypto;
beforeAll(async () => {
  module = await loadTestModule();
});
const digest = (byte: number) => new Uint8Array(64).fill(byte);
const policy = (initiator: boolean): ConfirmedMessagePolicy => ({
  roomAnchor: digest(1),
  epoch: 12n,
  policyDigest: digest(31),
  localMember: digest(initiator ? 41 : 42),
  remoteMember: digest(initiator ? 42 : 41),
  suite: "mlkem768-v1",
});

test("rooms with the same two members isolate reservations, receipts and data even when given the same test exporter", async () => {
  const exporter = digest(8);
  const a = await openConfirmedMessageChannel(
    module,
    exporter,
    true,
    policy(true),
  );
  const b = await openConfirmedMessageChannel(
    module,
    exporter,
    false,
    policy(false),
  );
  const offer = await b.prepare();
  const advance = await a.acceptControl(offer);
  const receipt = await a.sealRoomControl("receipt", digest(99));
  await a.acceptControl((await b.acceptControl(advance!))!);
  const data = await a.seal(digest(6), new Uint8Array([5]));
  for (const change of [
    { roomAnchor: digest(2) },
    { epoch: 13n },
    { policyDigest: digest(55) },
    { localMember: digest(14) },
    { suite: "mlkem768-hqc3-v510-v1" as const },
  ]) {
    const different = await openConfirmedMessageChannel(
      module,
      exporter,
      false,
      { ...policy(false), ...change },
    );
    await different.prepare();
    await expect(different.acceptControl(advance!)).rejects.toThrow();
    await expect(different.openRoomControl(receipt)).rejects.toThrow();
    await expect(different.open(data)).rejects.toThrow();
    await different.destroy();
  }
  await expect(b.open(receipt)).rejects.toThrow();
  await expect(b.openRoomControl(data)).rejects.toThrow();
  expect(await b.openRoomControl(receipt)).toEqual({
    kind: "receipt",
    bytes: digest(99),
  });
  await expect(b.openRoomControl(receipt)).rejects.toThrow(/replayed/);
  expect((await b.open(data)).plaintext).toEqual(new Uint8Array([5]));
  await Promise.all([a.destroy(), b.destroy()]);
});

test("opposite directions can prepare simultaneously and a new pair cannot replay an old flight", async () => {
  const a = await openConfirmedMessageChannel(
    module,
    digest(81),
    true,
    policy(true),
  );
  const b = await openConfirmedMessageChannel(
    module,
    digest(81),
    false,
    policy(false),
  );
  const [offerA, offerB] = await Promise.all([a.prepare(), b.prepare()]);
  const [advanceB, advanceA] = await Promise.all([
    b.acceptControl(offerA),
    a.acceptControl(offerB),
  ]);
  const [confirmA, confirmB] = await Promise.all([
    a.acceptControl(advanceB!),
    b.acceptControl(advanceA!),
  ]);
  await Promise.all([b.acceptControl(confirmA!), a.acceptControl(confirmB!)]);
  const [dataA, dataB] = await Promise.all([
    a.seal(digest(1), digest(20)),
    b.seal(digest(1), digest(21)),
  ]);
  const broken = dataA.slice();
  broken[31] ^= 4;
  await expect(b.open(broken)).rejects.toThrow();
  expect((await b.open(dataA)).plaintext).toEqual(digest(20));
  expect((await a.open(dataB)).plaintext).toEqual(digest(21));
  const pending = a.seal(digest(2), digest(5));
  const rejected = pending.catch((error: Error) => error.message);
  await a.destroy();
  expect(await rejected).toMatch(/closed/);
  const newA = await openConfirmedMessageChannel(
    module,
    digest(82),
    true,
    policy(true),
  );
  await expect(newA.acceptControl(offerB)).rejects.toThrow();
  await Promise.all([newA.destroy(), b.destroy()]);
});
