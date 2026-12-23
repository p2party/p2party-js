import "./support/environment";
import { describe, expect, test } from "bun:test";
import type { GroupReload } from "../src/groupReload";
import { OfflineTextKeys, OFFLINE_TEXT_MS } from "../src/offlineText";
import {
  signRollingText,
  ROLLING_TEXT_BYTES,
} from "../src/rollingGroupDelivery";
import { TextInbox, TextReader, VolunteerTexts } from "../src/textCopies";
import { group, member, register } from "./support/rollingGroup";

function vault() {
  const keys = new Map<string, Uint8Array>();
  return {
    async saveTextKey(path: string[], bytes: Uint8Array) {
      keys.set(JSON.stringify(path), bytes.slice());
    },
    async loadTextKey(path: string[]) {
      return keys.get(JSON.stringify(path))?.slice();
    },
    async drop(_: string, ...path: string[]) {
      keys.delete(JSON.stringify(path));
    },
  } as unknown as GroupReload;
}

const signal = new AbortController().signal;
async function setup() {
  const { devices, view, chain } = await group(2, true);
  const [a, b] = devices;
  const author = vault(),
    recipient = vault();
  const writer = new OfflineTextKeys(author, a.signer, view.anchor);
  const reader = new OfflineTextKeys(recipient, b.signer, view.anchor);
  const from = a.signer.identity,
    to = b.signer.identity;
  const offer = await reader.offer(from, view, "generic_push_ticket");
  await writer.accept(to, view, offer);
  const expires = Date.now() + OFFLINE_TEXT_MS;
  const open = (cell: Uint8Array<ArrayBuffer>) =>
    reader
      .open(
        cell,
        view,
        (epoch, head) =>
          epoch === view.epoch && head === view.head ? view : undefined,
        signal,
      )
      .then((copy) => copy?.signed);
  return {
    devices,
    view,
    chain,
    a,
    b,
    author,
    recipient,
    writer,
    reader,
    from,
    to,
    offer,
    expires,
    open,
  };
}

describe("offline text", () => {
  test("returning members independently clear only their verified copy without the author", async () => {
    const {
      devices: [author, b, c],
      view,
    } = await group(3, true);
    const writer = new OfflineTextKeys(vault(), author.signer, view.anchor);
    const signed = await signRollingText(view, author.signer, "1", "two away");
    const recipients = [];
    for (const device of [b, c]) {
      const reader = new OfflineTextKeys(vault(), device.signer, view.anchor);
      const offer = await reader.offer(author.signer.identity, view);
      await writer.accept(device.signer.identity, view, offer);
      const cell = await writer.seal(
        device.signer.identity,
        signed,
        [],
        Date.now() + OFFLINE_TEXT_MS,
      );
      recipients.push({ reader, cell });
    }
    const cells = new Set(
      recipients.map(({ cell }) => cell.slice(0, 32).toHex()),
    );
    expect(cells.size).toBe(2);
    for (const [i, { reader, cell }] of recipients.entries()) {
      expect(
        await reader.open(recipients[1 - i].cell, view, () => view, signal),
      ).toBeUndefined();
      const copy = await reader.open(cell, view, () => view, signal);
      expect(copy?.signed.id).toBe(signed.id);
      const commitment = new Uint8Array(
        await crypto.subtle.digest("SHA-256", copy!.proof),
      );
      expect(cells.delete(commitment.toHex())).toBe(true);
      expect(cells.size).toBe(1 - i);
    }
  });
  test("the record grows by exactly the UTF-8 bytes, including the largest allowed text", async () => {
    const { view, a, writer, to, expires, open } = await setup();
    const seal = async (text: string) =>
      writer.seal(
        to,
        await signRollingText(view, a.signer, "1", text),
        [],
        expires,
      );
    const first = await seal("A");
    expect(first.length).toBeLessThan(320);
    const text = "\ufeffこんにちは🌞";
    const second = await seal(text);
    expect(second.length - first.length).toBe(
      new TextEncoder().encode(text).length - 1,
    );
    expect((await open(second))?.text).toBe(text);
    const large = await seal("\0".repeat(ROLLING_TEXT_BYTES));
    expect(large.length - first.length).toBe(ROLLING_TEXT_BYTES - 1);
    expect((await open(large))?.text.length).toBe(ROLLING_TEXT_BYTES);
  });
  test("keys and tickets resume only in their intended direction, altered messages and expired copies fail closed", async () => {
    const {
      view,
      a,
      b,
      author,
      recipient,
      writer,
      reader,
      from,
      to,
      expires,
      open,
      offer,
    } = await setup();
    const restored = new OfflineTextKeys(author, a.signer, view.anchor);
    const returning = new OfflineTextKeys(recipient, b.signer, view.anchor);
    await restored.restore(to);
    await returning.restore(from);
    expect(restored.ticket(to)).toBe("generic_push_ticket");
    expect(returning.ticket(from)).toBeUndefined();
    const changed = new TextEncoder().encode(
      new TextDecoder().decode(offer).replace("generic_push_ticket", "other"),
    );
    await expect(writer.accept(to, view, changed)).rejects.toThrow();
    const signed = await signRollingText(view, a.signer, "1", "hello");
    const cell = await restored.seal(to, signed, [], expires);
    expect(await restored.matches(to, signed, cell, expires)).toBe(true);
    expect(await restored.matches(to, signed, cell, expires - 1)).toBe(false);
    expect(
      await restored.matches(to, { ...signed, text: "other" }, cell, expires),
    ).toBe(false);
    expect(await restored.matches(from, signed, cell, expires)).toBe(false);
    const pickedUp = await returning.open(cell, view, () => view, signal);
    expect(pickedUp?.signed.id).toBe(signed.id);
    expect(pickedUp?.expires).toBe(expires);
    expect(pickedUp?.proof.byteLength).toBe(32);
    expect(
      new Uint8Array(await crypto.subtle.digest("SHA-256", pickedUp!.proof)),
    ).toEqual(cell.slice(0, 32));
    expect(await restored.sentProof(to, signed, cell)).toEqual(pickedUp?.proof);
    expect(await restored.sentProof(from, signed, cell)).toBeUndefined();
    const anotherCopy = await writer.seal(to, signed, [], expires);
    expect(await restored.sentProof(to, signed, anotherCopy)).not.toEqual(
      pickedUp?.proof,
    );
    expect(
      await restored.sentProof(to, { ...signed, id: "00".repeat(64) }, cell),
    ).toBeUndefined();
    expect(await restored.open(cell, view, () => view, signal)).toBeUndefined();
    expect((await writer.seal(to, signed, [], expires)).toHex()).not.toBe(
      cell.toHex(),
    );
    expect(
      await open(await writer.seal(to, signed, [], Date.now() - 1)),
    ).toBeUndefined();
    for (const offset of [0, 32, 44, cell.length - 1]) {
      const altered = cell.slice();
      altered[offset] ^= 1;
      expect(await open(altered)).toBeUndefined();
    }
    await reader.forget(from);
    expect(await open(cell)).toBeUndefined();
  });
  test("an intervening certified admission can be checked without modifying local membership", async () => {
    const { devices, view, chain, a, writer, to, expires, open } =
      await setup();
    const next = await register(chain, view, devices, await member("Later"));
    const signed = await signRollingText(next, a.signer, "1", "after");
    const cell = await writer.seal(to, signed, chain.certificates, expires);
    expect((await open(cell))?.id).toBe(signed.id);
    expect(view.members.length).toBe(2);
  });
  test("two feeds share local verification work and resume their own public positions", async () => {
    const cursors = new Map<string, bigint>();
    const local = {
      async get(path: string[]) {
        return cursors.get(path[1]);
      },
      async put(path: string[], position: bigint) {
        cursors.set(path[1], position);
      },
    } as unknown as GroupReload;
    let verified = 0;
    const inbox = new TextInbox(async () => {
      verified++;
    });
    const requests: bigint[] = [];
    const board = (origin: string, cursor: bigint) =>
      new TextReader(
        {
          origin,
          async post() {
            throw Error();
          },
          async read(after) {
            requests.push(after);
            return cursor > after ? [{ cursor, cell: new Uint8Array(80) }] : [];
          },
        },
        signal,
        local,
      );
    const scan = () =>
      Promise.all(
        [board("one", 9n), board("two", 11n)].map((reader) =>
          reader.scan((cell) => inbox.accept(cell)),
        ),
      );
    await scan();
    expect(verified).toBe(1);
    requests.length = 0;
    await scan();
    expect(requests).toEqual([9n, 11n]);
    expect(verified).toBe(1);
  });
  test("volunteers expire their own copies, skip duplicates and stop sharing when closed", async () => {
    const db = new Map<string, unknown>();
    const storage = {
      async put(path: string[], value: unknown) {
        db.set(path[1], value);
      },
      async drop(_: string, key: string) {
        db.delete(key);
      },
    } as unknown as GroupReload;
    const controller = new AbortController();
    const cache = new VolunteerTexts(storage, controller.signal);
    const cell = new Uint8Array(300);
    const copy = { cell, expires: Date.now() + OFFLINE_TEXT_MS };
    await cache.keep({ ...copy, expires: Date.now() - 1 });
    await cache.keep({ ...copy, expires: Date.now() + 2 * OFFLINE_TEXT_MS });
    expect(db.size).toBe(0);
    await cache.keep(copy);
    await cache.keep(copy);
    expect(db.size).toBe(1);
    let count = 0;
    await cache.share(async () => {
      count++;
    });
    controller.abort();
    await cache.share(async () => {
      count++;
    });
    expect(count).toBe(1);
  });
  test("an unavailable record cannot block later records or change public page requests", async () => {
    const requests: bigint[] = [];
    const reader = new TextReader(
      {
        async post() {
          throw Error();
        },
        async read(after) {
          requests.push(after);
          return after < 3n
            ? [{ cursor: after + 1n, cell: Uint8Array.of(Number(after)) }]
            : [];
        },
      },
      signal,
    );
    const received: number[] = [];
    const receive = async (cell: Uint8Array) => {
      if (cell[0] === 1) throw Error("not ready");
      received.push(cell[0]);
    };
    await reader.scan(receive);
    expect(received).toEqual([0, 2]);
    await reader.scan(receive);
    expect(requests).toEqual([0n, 1n, 2n, 3n, 3n]);
  });
});
