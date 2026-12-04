import { beforeAll, expect, test } from "bun:test";
import { loadTestModule } from "../../src/cryptography/testModule";
import {
  openConfirmedMessageChannel,
  createConfirmedFileSender,
  openConfirmedFileReceiver,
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
  suite: "mlkem1024-hqc5-v510-v1",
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

test("one confirmed exchange protects all file writes, rejects other payload types and invalidates outstanding handles on teardown", async () => {
  const a = await openConfirmedMessageChannel(
    module,
    digest(8),
    true,
    policy(true),
  );
  const b = await openConfirmedMessageChannel(
    module,
    digest(8),
    false,
    policy(false),
  );
  const offer = await b.prepare();
  await a.acceptControl(
    (await b.acceptControl((await a.acceptControl(offer))!))!,
  );
  const originalId = digest(90);
  const sender = await createConfirmedFileSender(a, originalId);
  await expect(b.open(sender.header)).rejects.toThrow();
  await expect(b.openRoomControl(sender.header)).rejects.toThrow();
  const receiver = await openConfirmedFileReceiver(b, sender.header);
  expect(receiver.messageId).toEqual(originalId);
  await expect(openConfirmedFileReceiver(b, sender.header)).rejects.toThrow();
  receiver.messageId.fill(1);
  const [first, second] = await Promise.all([
    sender.sealWrite(0, digest(2)),
    sender.sealWrite(1, digest(3)),
  ]);
  expect(first).toHaveLength(92);
  await expect(sender.sealWrite(1, digest(5))).rejects.toThrow();
  await expect(receiver.openWrite(0, second)).rejects.toThrow();
  const damaged = first.slice();
  damaged[32] ^= 1;
  await expect(receiver.openWrite(0, damaged)).rejects.toThrow();
  expect(await receiver.openWrite(0, first)).toEqual(digest(2));
  expect(await receiver.openWrite(1, second)).toEqual(digest(3));
  const next = await b.prepare();
  await a.acceptControl(
    (await b.acceptControl((await a.acceptControl(next))!))!,
  );
  const chat = await a.seal(digest(71), digest(9));
  await expect(openConfirmedFileReceiver(b, chat)).rejects.toThrow();
  expect((await b.open(chat)).plaintext).toEqual(digest(9));
  sender.destroy();
  await expect(sender.sealWrite(2, digest(4))).rejects.toThrow("closed");
  await b.destroy();
  await expect(receiver.openWrite(1, second)).rejects.toThrow("closed");
  receiver.destroy();
  await a.destroy();
}, 30000);

test("named transport reserves a fresh key per message and recipient; aborts and replayed fragments cannot spend a second slot", async () => {
  const { createNamedMessageExchanges } =
    await import("../../src/cryptography/confirmedMessageChannel");
  const a = await createNamedMessageExchanges(
    module,
    digest(8),
    true,
    policy(true),
  );
  const b = await createNamedMessageExchanges(
    module,
    digest(8),
    false,
    policy(false),
  );
  const aFrames: Uint8Array[] = [],
    bFrames: Uint8Array[] = [];
  async function drive() {
    for (let i = 0; i < 32 && (aFrames.length || bFrames.length); i++) {
      const av = aFrames.shift(),
        bv = bFrames.shift();
      if (av) await b.accept(av);
      if (bv) await a.accept(bv);
    }
  }
  await Promise.all([
    a.start((p) => aFrames.push(p)),
    b.start((p) => bFrames.push(p)),
  ]);
  const cancelled = new AbortController();
  const waiting = a.takeSend(cancelled.signal);
  cancelled.abort();
  await expect(waiting).rejects.toThrow();
  await drive();
  const first = await a.takeSend();
  expect(b.resolve(first.epoch, "file-a", digest(4), false)!.rootKey).toEqual(
    first.rootKey,
  );
  b.commit(first.epoch, "file-a", digest(4));
  expect(b.resolve(first.epoch, "file-a", digest(4), true)).not.toBeNull();
  expect(b.resolve(first.epoch, "file-b", digest(4), true)).toBeNull();
  expect(b.resolve(first.epoch, "file-a", digest(5), true)).toBeNull();
  expect(b.resolve(first.epoch, "file-a", digest(4), false)).toBeNull();
  const waitFrames = async () => {
    for (let i = 0; !aFrames.length && !bFrames.length && i < 200; i++)
      await new Promise((resolve) => setTimeout(resolve, 2));
  };
  await waitFrames();
  await drive();
  const second = await a.takeSend();
  expect(second.epoch).toBe(first.epoch + 1n);
  expect(second.rootKey).not.toEqual(first.rootKey);
  second.abandon();
  second.abandon();
  await waitFrames();
  await drive();
  const third = await a.takeSend();
  expect(third.epoch).toBe(second.epoch + 1n);
  b.forget("file-a");
  expect(b.resolve(first.epoch, "file-a", digest(4), true)).toBeNull();
  for (const key of [first, second, third]) key.rootKey.fill(0);
  a.destroy();
  b.destroy();
  await expect(a.takeSend()).rejects.toThrow();
}, 20000);
