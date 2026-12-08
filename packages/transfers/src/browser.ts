import {
  VolunteerLink,
  deferred,
  until,
  type LinkOptions,
} from "@p2party/rooms";
import {
  direct,
  fetchPiece,
  loadIndex,
  reserveHelperPieces,
  type PieceSource,
  type Sink,
  type Transport,
} from "./client";
import {
  PIECE_BYTES,
  decode,
  digest,
  encode,
  pieceDigest,
  placement,
  type Helper,
  type Label,
  type MemberLimits,
  type Pickup,
} from "./wire";

import { ByteRate } from "./limits";
function checkLimits(limits: MemberLimits) {
  if (
    !Number.isSafeInteger(limits.storageBytes) ||
    limits.storageBytes < 0 ||
    !Number.isSafeInteger(limits.slots) ||
    limits.slots < 1 ||
    limits.slots > 32
  )
    throw Error("Check volunteer storage and slots");
}
export interface PieceCache {
  name: string;
  count: number;
  inventory: Uint8Array<ArrayBuffer>;
  read: (
    stripe: number,
    label: Label,
    signal: AbortSignal,
  ) => Promise<Uint8Array<ArrayBuffer>>;
  close: () => Promise<void>;
}
async function removeExpiredFiles(parent: FileSystemDirectoryHandle) {
  for await (const name of (
    parent as FileSystemDirectoryHandle & { keys(): AsyncIterable<string> }
  ).keys()) {
    const match = /^p2party-(help|export|pickup)-(\d{13})-[\w-]+$/.exec(name);
    if (!match || Number(match[2]) > Date.now()) continue;
    const remove = () =>
      parent
        .removeEntry(name, { recursive: match[1] !== "export" })
        .catch(() => {});
    if (match[1] === "pickup" && navigator.locks)
      await navigator.locks.request(
        name,
        { mode: "exclusive", ifAvailable: true },
        (lock) => (lock ? remove() : undefined),
      );
    else await remove();
  }
}
export async function cachePieces(
  inv: Helper,
  limits: MemberLimits,
  options: {
    send?: Transport;
    signal?: AbortSignal;
    progress?: (bytes: number) => void;
  } = {},
): Promise<PieceCache> {
  checkLimits(limits);
  const signal = options.signal ?? new AbortController().signal;
  const incoming = new ByteRate(limits.downloadBytesPerSecond),
    outgoing = new ByteRate(limits.uploadBytesPerSecond);
  const send = options.send ?? direct,
    { index, layout, leaves } = await loadIndex(inv, send, signal);
  const inventory = new Uint8Array(index.count);
  const { sessions, release } = await reserveHelperPieces(
    inv,
    index,
    Math.floor(limits.storageBytes / PIECE_BYTES),
    send,
    signal,
  );
  const name = "p2party-help-" + inv.expires + "-" + crypto.randomUUID();
  let parent: FileSystemDirectoryHandle | undefined;
  let dir: FileSystemDirectoryHandle | undefined;
  let cleanup: Promise<void> | undefined;
  const close = () =>
    (cleanup ??= (async () => {
      inventory.fill(0);
      if (dir && parent) await parent.removeEntry(name, { recursive: true });
      await release();
    })());
  let bytes = 0,
    active = 0,
    closed = false;
  try {
    if (!sessions.some((s) => s.stripes.length)) {
      await close();
      return {
        name: "browser",
        count: index.count,
        inventory,
        close,
        read: async () => {
          throw Error("No volunteer pieces requested");
        },
      };
    }
    parent = await navigator.storage.getDirectory();
    await removeExpiredFiles(parent);
    dir = await parent.getDirectoryHandle(name, { create: true });
    for (const { host, stripes } of sessions)
      for (const stripe of stripes) {
        signal.throwIfAborted();
        if (Date.now() >= inv.expires) throw Error("Helper assignment expired");
        const slot = (stripe % 2) as 0 | 1,
          label = placement(layout, stripe, slot);
        await incoming.take(PIECE_BYTES, signal);
        const data = await fetchPiece(
          host,
          inv.id,
          stripe,
          label,
          send,
          signal,
        );
        if (encode(await digest(data)) !== pieceDigest(leaves, stripe, label))
          throw Error("Invalid volunteer piece");
        const handle = await dir.getFileHandle(String(stripe), {
            create: true,
          }),
          writer = await handle.createWritable();
        try {
          await writer.write(data);
          await writer.close();
        } catch (e) {
          await writer.abort().catch(() => {});
          throw e;
        }
        inventory[stripe] = 1 << label;
        bytes += data.length;
        options.progress?.(bytes);
      }
    const timer = setTimeout(
      () => {
        closed = true;
        void close().catch(() => {});
      },
      Math.max(0, inv.expires - Date.now()),
    );
    return {
      name: "browser",
      count: index.count,
      inventory,
      close: async () => {
        closed = true;
        clearTimeout(timer);
        await close();
      },
      async read(stripe, label, s) {
        if (
          closed ||
          Date.now() >= inv.expires ||
          active >= limits.slots ||
          !(inventory[stripe] & (1 << label))
        )
          throw Error("Volunteer piece unavailable");
        active++;
        try {
          await outgoing.take(PIECE_BYTES, s);
          return new Uint8Array(
            await (
              await (await dir!.getFileHandle(String(stripe))).getFile()
            ).arrayBuffer(),
          );
        } finally {
          active--;
        }
      },
    };
  } catch (e) {
    await close();
    throw e;
  }
}
/** Each close atomically publishes one stripe in OPFS. The SDK verifies it again on restart. */
export async function browserSink(inv: Pickup) {
  decode(inv.pin, 64);
  const parent = await navigator.storage.getDirectory();
  await removeExpiredFiles(parent);
  let name = "p2party-pickup-" + inv.receipts[0].expires + "-" + inv.pin;
  // The first pilot used the pin alone. Its verified stripes are still resumable.
  const legacy = "p2party-pickup-" + inv.pin;
  try {
    await parent.getDirectoryHandle(legacy);
    name = legacy;
  } catch (e) {
    if (!(e instanceof DOMException && e.name === "NotFoundError")) throw e;
  }
  const ready = deferred<void>(),
    done = deferred<void>();
  const locks = navigator.locks;
  const held = locks?.request(name, { mode: "shared" }, async () => {
    ready.resolve();
    await done.promise;
  });
  if (held) await Promise.race([ready.promise, held]);
  const release = () => done.resolve();
  let directory: FileSystemDirectoryHandle;
  try {
    directory = await parent.getDirectoryHandle(name, { create: true });
  } catch (e) {
    release();
    throw e;
  }
  const sink: Sink = {
    async read(stripe) {
      try {
        return new Uint8Array(
          await (
            await (await directory.getFileHandle(String(stripe))).getFile()
          ).arrayBuffer(),
        );
      } catch (e) {
        if (e instanceof DOMException && e.name === "NotFoundError") return;
        throw e;
      }
    },
    async write(stripe, _offset, data) {
      const writer = await (
        await directory.getFileHandle(String(stripe), { create: true })
      ).createWritable();
      try {
        await writer.write(data);
        await writer.close();
      } catch (e) {
        await writer.abort().catch(() => {});
        throw e;
      }
    },
  };
  async function copyTo(
    count: number,
    destination: WritableStream<Uint8Array>,
  ) {
    const writer = destination.getWriter();
    try {
      for (let stripe = 0; stripe < count; stripe++) {
        const file = await (
          await directory.getFileHandle(String(stripe))
        ).getFile();
        await writer.write(new Uint8Array(await file.arrayBuffer()));
      }
      await writer.close();
    } catch (e) {
      await writer.abort(e).catch(() => {});
      throw e;
    }
  }
  return {
    sink,
    release,
    copyTo,
    async exportFile(count: number, download: (file: File) => Promise<void>) {
      const handle = await parent.getFileHandle(
        "p2party-export-" + inv.receipts[0].expires + "-" + crypto.randomUUID(),
        { create: true },
      );
      const cleanup = () => parent.removeEntry(handle.name).catch(() => {});
      try {
        await copyTo(count, await handle.createWritable());
        await download(await handle.getFile());
      } catch (e) {
        await cleanup();
        throw e;
      }
      setTimeout(() => void cleanup(), 60000);
    },
    async clear() {
      release();
      await held;
      const remove = async () => {
        try {
          await parent.removeEntry(name, { recursive: true });
        } catch (e) {
          if (!(e instanceof DOMException && e.name === "NotFoundError"))
            throw e;
        }
      };
      // Another tab may still be verifying or exporting from this same on-disk copy.
      if (locks)
        await locks.request(
          name,
          { mode: "exclusive", ifAvailable: true },
          (lock) => (lock ? remove() : undefined),
        );
      else await remove();
    },
  };
}
const FRAME = 48 * 1024;
type ConnectionOptions = Pick<
  LinkOptions,
  "lookupUrls" | "relayServers" | "relayOnly" | "useStun" | "allowRelay"
>;
function frame(tag: number, id: number, offset: number, data?: Uint8Array) {
  const value = new Uint8Array(9 + (data?.length ?? 0));
  value[0] = tag;
  const view = new DataView(value.buffer);
  view.setUint32(1, id);
  view.setUint32(5, offset);
  if (data) value.set(data, 9);
  return value;
}
/** Helper and reader exchange inventory and pieces only on their authenticated DTLS channel. */
export function swarmPeer(
  count: number,
  cache?: PieceCache,
  options: ConnectionOptions = {},
) {
  const controller = new AbortController(),
    signal = controller.signal;
  const advertised = deferred<void>(),
    inventory = new Uint8Array(count);
  const pending = new Map<
    number,
    {
      bytes: Uint8Array<ArrayBuffer>;
      at: number;
      done: PromiseWithResolvers<Uint8Array<ArrayBuffer>>;
    }
  >();
  let seq = 0,
    serving = 0,
    servedBytes = 0;
  const stop = () => {
    controller.abort();
    link.close();
  };
  const link = new VolunteerLink({
    ...options,
    label: "p2party-swarm-1",
    initiator: !cache,
    onFailure: () => controller.abort(),
    onRecord(data) {
      if (signal.aborted || data.length < 9) return;
      const view = new DataView(data.buffer, data.byteOffset, data.byteLength),
        tag = data[0],
        id = view.getUint32(1),
        off = view.getUint32(5);
      if (!cache && tag === 1 && data.length === count + 9) {
        inventory.set(data.subarray(9));
        advertised.resolve();
        return;
      }
      if (
        cache &&
        tag === 2 &&
        data.length === 10 &&
        off < count &&
        data[9] < 3 &&
        serving < 32
      ) {
        serving++;
        void (async () => {
          try {
            const piece = await cache.read(off, data[9] as Label, signal);
            for (let pos = 0; pos < piece.length; pos += FRAME) {
              const record = frame(
                3,
                id,
                pos,
                piece.subarray(pos, pos + FRAME),
              );
              await link.writable(record.length, signal);
              link.send(record);
            }
            servedBytes += piece.length;
          } catch {
            if (!signal.aborted) {
              const error = frame(4, id, 0);
              await link.writable(error.length, signal);
              link.send(error);
            }
          } finally {
            serving--;
          }
        })().catch(stop);
        return;
      }
      const state = pending.get(id);
      if (cache || !state) return;
      if (
        tag === 4 ||
        tag !== 3 ||
        state.at !== off ||
        data.length === 9 ||
        data.length > FRAME + 9 ||
        state.at + data.length - 9 > PIECE_BYTES
      ) {
        state.done.reject(Error("Interrupted peer piece"));
        return;
      }
      state.bytes.set(data.subarray(9), off);
      state.at += data.length - 9;
      if (state.at === PIECE_BYTES) state.done.resolve(state.bytes);
    },
  });
  const ready = (async () => {
    await until(link.opened.promise, signal);
    if (cache) {
      const message = frame(1, 0, 0, cache.inventory);
      await link.writable(message.length, signal);
      link.send(message);
    } else await until(advertised.promise, signal);
  })();
  void ready.catch(() => {});
  const source: PieceSource = {
    name: "browser",
    has: (s, l) => !signal.aborted && !!(inventory[s] & (1 << l)),
    async get(stripe, label, requestSignal) {
      if (pending.size >= 32) throw Error("Browser request limit");
      const id = ++seq,
        combined = AbortSignal.any([signal, requestSignal]),
        done = Promise.withResolvers<Uint8Array<ArrayBuffer>>();
      pending.set(id, { bytes: new Uint8Array(PIECE_BYTES), at: 0, done });
      try {
        const req = frame(2, id, stripe, Uint8Array.of(label));
        await link.writable(req.length, combined);
        link.send(req);
        return await until(done.promise, combined);
      } finally {
        pending.delete(id);
      }
    },
  };
  return {
    link,
    source,
    ready,
    signal,
    close: stop,
    servedBytes: () => servedBytes,
  };
}
