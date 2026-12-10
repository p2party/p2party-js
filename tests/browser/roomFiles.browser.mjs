/**
 * A room's received files in the origin-private file system, after the
 * second door review (M2):
 *
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/roomFiles.browser.mjs
 *
 * One Chromium page and no signaling server: a FileReceiver over OPFS, with
 * the SDK's real envelopes, fed sealed records by the page itself.
 *
 * - `farChunk`: an author signs a manifest for a 1 GiB file and seals one
 *   valid chunk at its last index. It is refused, and the file in OPFS stays
 *   within two windows of chunks.
 * - `resume`: 12 MiB received in part, past one commit at 8 MiB. The page
 *   goes away without committing the rest, and junk lies past the file's
 *   end. A new receiver over the same reload store asks for exactly the
 *   chunks not committed and delivers the file whole: its SHA-512 is the
 *   source's.
 * - `stale`: of two incomplete files, the one last written 25 hours ago is
 *   removed from OPFS and the reload store at start; the other is kept.
 * - `closed`: 3 MiB received, short of the first commit, and the room closes
 *   (its close flushes the receiver) while the page stays. A new receiver
 *   over the same store asks only for the chunks after those.
 */
import assert from "node:assert/strict";
import { openHarness } from "./roomHarness.mjs";

const harness = await openHarness();
const report = {};
try {
  const context = await harness.browser.newContext();
  const page = await context.newPage();
  page.on("pageerror", (error) => console.error(error));
  await page.goto(harness.origin);
  await page.evaluate(install);
  for (const [name, run] of Object.entries({
    farChunk,
    resume,
    stale,
    closed,
    keyed,
  })) {
    let timeout;
    try {
      report[name] = await Promise.race([
        page.evaluate(run),
        new Promise((_, reject) => {
          timeout = setTimeout(
            () => reject(Error(`${name} timed out`)),
            30_000,
          );
        }),
      ]);
    } finally {
      clearTimeout(timeout);
    }
  }
  console.log(JSON.stringify(report, null, 2));

  const far = report.farChunk;
  assert.match(String(far.refused), /too far ahead/u);
  assert.ok(far.opfsBytes <= far.bound, `${String(far.opfsBytes)} bytes`);

  const back = report.resume;
  assert.ok(back.committed > 0 && back.committed < back.received);
  assert.deepEqual(back.missing, [[back.committed, back.chunks]]);
  assert.deepEqual(back.delivered, [back.source]);
  assert.equal(back.left, null);

  const old = report.stale;
  assert.deepEqual(old.kept, [old.fresh.id]);
  assert.deepEqual(old.stale, { id: old.stale.id, record: false, opfs: null });
  assert.equal(old.fresh.record, true);
  assert.ok(old.fresh.opfs > 0);

  const kept = report.closed;
  assert.ok(kept.received > 0 && kept.received < kept.chunks);
  assert.deepEqual(kept.missing, [[kept.received, kept.chunks]]);
  assert.deepEqual(report.keyed, {
    missing: [[1, 2]],
    verified: true,
    chunksLeft: [],
  });
} finally {
  await harness.close();
}

/** Runs in the page: an author, a recipient, envelopes and a reload store. */
async function install() {
  const api = await import("/room.js");
  api.setup();
  const wasm = new Uint8Array(
    await (await fetch("/libcrypto.wasm")).arrayBuffer(),
  );
  const anchor = "a".repeat(128);
  const utf8 = new TextEncoder();
  const random = (n) => {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i += 65_536)
      crypto.getRandomValues(out.subarray(i, i + 65_536));
    return out;
  };
  const signer = async () =>
    api.createRollingSigner(
      await api.session.generateSessionIdentity({ wasmBinary: wasm.slice() }),
    );
  const author = await signer();
  const recipient = await signer();
  // The author seals content keys for the recipient alone.
  const policyDigest = random(64);
  const endpoint = async () => {
    const self = random(64);
    const envelopes = await api.createGroupEnvelopes(
      {
        groupAnchor: Uint8Array.fromHex(anchor),
        policyDigest,
        self,
        sign: async () => Uint8Array.of(0),
      },
      { wasmBinary: wasm.slice() },
    );
    return { self, envelopes };
  };
  const from = await endpoint();
  const to = await endpoint();
  const sha512 = async (data) =>
    new Uint8Array(await crypto.subtle.digest("SHA-512", data)).toHex();
  /** A file in this page's directory of `room`, or null. */
  const opfsBytes = async (room, id) => {
    try {
      const root = await navigator.storage.getDirectory();
      const top = await root.getDirectoryHandle(api.ROOM_FILES_DIRECTORY);
      const dir = await top.getDirectoryHandle(room);
      return (await (await dir.getFileHandle(id)).getFile()).size;
    } catch {
      return null;
    }
  };
  window.t = {
    api,
    author,
    random,
    sha512,
    opfsBytes,
    context: {
      anchor,
      head: "b".repeat(128),
      epoch: 1,
      author: author.identity,
    },
    /** A content key the author sealed and the recipient opened. */
    async seal() {
      const advert = await to.envelopes.advertise(from.self, 1);
      if (advert)
        await from.envelopes.acceptAdvert(to.self, advert, async () => true);
      const id = random(64);
      const { key, capsules } = await from.envelopes.sealKey(id, [to.self]);
      const opener = await to.envelopes.openKey(
        from.self,
        id,
        capsules.get(to.self.toHex()),
      );
      return { sealer: key, opener, envelope: id.toHex() };
    },
    /** The room's reload store, in memory: `store` by JSON path. */
    memoryStorage() {
      const store = new Map();
      const key = (path) => JSON.stringify(path);
      const under = (path) => (k) => k.startsWith(key(path).slice(0, -1));
      return {
        store,
        key,
        putAll: async (entries) => {
          for (const [path, value] of structuredClone(entries))
            store.set(key(path), value);
        },
        fileChunkIds: async () => [
          ...new Set(
            [...store.keys()]
              .filter(under(["file-chunk"]))
              .map((k) => JSON.parse(k)[1]),
          ),
        ],
        put: async (path, value) => {
          store.set(key(path), structuredClone(value));
        },
        get: async (path) => structuredClone(store.get(key(path))),
        list: async (...path) =>
          [...store].filter(([k]) => under(path)(k)).map(([, v]) => v),
        drop: async (...path) => {
          for (const k of [...store.keys()].filter(under(path)))
            store.delete(k);
        },
      };
    },
    /** A receiver of `room`'s files over OPFS and `storage`, as the room
     * makes one, from the bundle `module` loaded: what it sends goes to
     * `frames`, the SHA-512 of each file it delivers to `delivered`;
     * `cleaned` settles with what its start kept. */
    receiver(room, storage, module = api) {
      const out = { frames: [], delivered: [] };
      out.cleaned = new Promise((resolve) => {
        out.receiver = new module.FileReceiver({
          self: recipient.identity,
          anchor: () => anchor,
          signer: recipient,
          storage,
          send: async (_to, frame) => {
            out.frames.push(frame);
          },
          authorOf: async () => true,
          deliver: async (_author, progress) => {
            if (progress.file)
              out.delivered.push(
                await sha512(await progress.file.arrayBuffer()),
              );
          },
          opfs: room,
          clean: async (keep) => {
            if (room) await api.cleanRoomFiles(room, keep);
            resolve([...keep]);
          },
        });
      });
      return out;
    },
    /** The manifest, sealed under `one` and opened by `receiver`. */
    async manifest(receiver, one, manifest) {
      await receiver.manifest(
        author.identity,
        one.envelope,
        one.opener,
        await one.opener.open(
          0,
          await one.sealer.seal(0, utf8.encode(JSON.stringify(manifest))),
        ),
      );
    },
    /** Chunk `i` of `bytes`, sealed under `one`, to `receiver`. */
    async chunk(receiver, one, levels, i, bytes) {
      await receiver.chunk(
        author.identity,
        one.envelope,
        i,
        await one.sealer.seal(
          i + 1,
          api.packChunk(api.merkleProof(levels, i), bytes),
        ),
      );
    },
  };
}

/** A real IndexedDB vault, reopened without flushing the file receiver. */
async function keyed() {
  const { api, context, author, sha512, random } = window.t;
  const { identity, certificate } = await api.memorySeat().own();
  const lifetime = { lifetimeMs: 60_000 };
  const vault = await api.GroupReload.create(identity, certificate, lifetime);
  const data = random(70_000);
  const { manifest, levels } = await api.prepareFile(
    new File([data], "keyed.bin"),
    context,
    author,
  );
  const before = window.t.receiver(undefined, vault),
    one = await window.t.seal();
  await window.t.manifest(before.receiver, one, manifest);
  await window.t.chunk(
    before.receiver,
    one,
    levels,
    0,
    data.subarray(0, manifest.chunk),
  );
  await vault.put(["file-chunk", "orphan", 0], data);
  const claim = vault.snapshot({});
  vault.close(true);
  const { vault: reopened } = await api.GroupReload.restore(claim, lifetime);
  try {
    const after = window.t.receiver(undefined, reopened),
      two = await window.t.seal();
    await window.t.manifest(after.receiver, two, manifest);
    await window.t.chunk(
      after.receiver,
      two,
      levels,
      1,
      data.subarray(manifest.chunk),
    );
    return {
      missing: after.frames.find((f) => f.kind === "group-file-have").missing,
      verified:
        after.delivered.length === 1 &&
        after.delivered[0] === (await sha512(data)),
      chunksLeft: await reopened.fileChunkIds(),
    };
  } finally {
    reopened.close();
  }
}

/** Runs in the page: one sealed chunk at the end of a signed 1 GiB file. */
async function farChunk() {
  const { api, author, context, opfsBytes } = window.t;
  const room = crypto.randomUUID();
  const size = 2 ** 30;
  // The author never holds the file: its chunks read as zeros.
  const zeros = {
    size,
    name: "big.bin",
    type: "",
    slice: (start, end) => ({
      arrayBuffer: async () =>
        new ArrayBuffer(Math.max(0, Math.min(end, size) - start)),
    }),
  };
  const started = performance.now();
  const { manifest, levels } = await api.prepareFile(zeros, context, author);
  const signedMs = Math.round(performance.now() - started);
  const bytesOf = (i) =>
    new Uint8Array(Math.min(manifest.chunk, size - i * manifest.chunk));
  const { receiver } = window.t.receiver(room, window.t.memoryStorage());
  const one = await window.t.seal();
  await window.t.manifest(receiver, one, manifest);
  const last = manifest.chunks - 1;
  const refused = await window.t
    .chunk(receiver, one, levels, last, bytesOf(last))
    .then(
      () => null,
      (error) => String(error.message),
    );
  // The last chunk within reach is taken.
  const near = 2 * api.FILE_WINDOW - 1;
  await window.t.chunk(receiver, one, levels, near, bytesOf(near));
  await receiver.flush();
  return {
    chunks: manifest.chunks,
    signedMs,
    refused,
    opfsBytes: await opfsBytes(
      room,
      await api.fileStoreId(author.identity, manifest.file),
    ),
    bound: 2 * api.FILE_WINDOW * manifest.chunk,
  };
}

/** Runs in the page: 12 MiB received across a reload, from OPFS. */
async function resume() {
  const { api, author, context, random, sha512 } = window.t;
  const room = crypto.randomUUID();
  const bytes = random(12 * 2 ** 20);
  const { manifest, levels } = await api.prepareFile(
    new File([bytes], "resume.bin"),
    context,
    author,
  );
  const of = (i) =>
    bytes.subarray(i * manifest.chunk, (i + 1) * manifest.chunk);
  const id = await api.fileStoreId(author.identity, manifest.file);
  const storage = window.t.memoryStorage();
  // Before the reload, in a document of its own: 9 MiB written, committed
  // at 8 MiB.
  const frame = document.createElement("iframe");
  await new Promise((resolve) => {
    frame.onload = resolve;
    frame.src = "/";
    document.body.append(frame);
  });
  const inner = await frame.contentWindow.eval('import("/room.js")');
  inner.setup();
  const received = 160;
  const first = await window.t.seal();
  // The actual decryptor lives in the receiving document. Our fixture's
  // key lives in the parent, so copy its output into the receiver's realm.
  const bytesInFrame = frame.contentWindow.Uint8Array;
  const opener = first.opener;
  first.opener = {
    open: async (...args) => bytesInFrame.from(await opener.open(...args)),
    receipt: (bytes) => opener.receipt(Uint8Array.from(bytes)),
  };
  const before = window.t.receiver(room, storage, inner).receiver;
  await window.t.manifest(before, first, manifest);
  for (let i = 0; i < received; i++)
    await window.t.chunk(before, first, levels, i, of(i));
  const saved = await storage.get(["file-in", id]);
  let committed = 0;
  for (let i = 0; i < manifest.chunks; i++)
    if (saved?.have?.[i >> 3] & (1 << (i & 7))) committed++;
  // That document goes away, with what it wrote and did not commit. Junk
  // lies past the file's end, as a page that wrote past what it recorded
  // could leave.
  frame.remove();
  await new Promise((resolve) => setTimeout(resolve, 200));
  const dir = await (
    await (
      await navigator.storage.getDirectory()
    ).getDirectoryHandle(api.ROOM_FILES_DIRECTORY)
  ).getDirectoryHandle(room);
  const junk = await (
    await dir.getFileHandle(id)
  ).createWritable({ keepExistingData: true });
  await junk.write({
    type: "write",
    position: manifest.size + 2 ** 20,
    data: random(4096),
  });
  await junk.close();
  // After the reload: a new receiver over the same store, a fresh key.
  const second = await window.t.seal();
  const after = window.t.receiver(room, storage);
  await window.t.manifest(after.receiver, second, manifest);
  const missing = after.frames.find(
    (f) => f.kind === "group-file-have",
  )?.missing;
  for (const [start, end] of missing ?? [])
    for (let i = start; i < end; i++)
      await window.t.chunk(after.receiver, second, levels, i, of(i));
  return {
    chunks: manifest.chunks,
    received,
    committed,
    missing,
    source: await sha512(bytes),
    delivered: after.delivered,
    left: await window.t.opfsBytes(room, id),
  };
}

/** Runs in the page: part of a file, kept when its room closes. */
async function closed() {
  const { api, author, context, random } = window.t;
  const room = crypto.randomUUID();
  const bytes = random(6 * 2 ** 20);
  const { manifest, levels } = await api.prepareFile(
    new File([bytes], "closed.bin"),
    context,
    author,
  );
  const of = (i) =>
    bytes.subarray(i * manifest.chunk, (i + 1) * manifest.chunk);
  const storage = window.t.memoryStorage();
  const received = Math.floor((3 * 2 ** 20) / manifest.chunk);
  const first = await window.t.seal();
  const before = window.t.receiver(room, storage).receiver;
  await window.t.manifest(before, first, manifest);
  for (let i = 0; i < received; i++)
    await window.t.chunk(before, first, levels, i, of(i));
  // What dynamicGroupTransport.ts close() does.
  await before.flush();
  const second = await window.t.seal();
  const after = window.t.receiver(room, storage);
  await window.t.manifest(after.receiver, second, manifest);
  return {
    chunks: manifest.chunks,
    received,
    missing: after.frames.find((f) => f.kind === "group-file-have")?.missing,
  };
}

/** Runs in the page: a stale and a fresh incomplete file at start. */
async function stale() {
  const { api, author, context, random, opfsBytes } = window.t;
  const room = crypto.randomUUID();
  const storage = window.t.memoryStorage();
  const before = window.t.receiver(room, storage).receiver;
  const ids = [];
  for (let n = 0; n < 2; n++) {
    const bytes = random(3 * 59_392);
    const { manifest, levels } = await api.prepareFile(
      new File([bytes], "part.bin"),
      context,
      author,
    );
    const one = await window.t.seal();
    await window.t.manifest(before, one, manifest);
    await window.t.chunk(before, one, levels, 0, bytes.subarray(0, 59_392));
    ids.push(await api.fileStoreId(author.identity, manifest.file));
  }
  await before.flush();
  // The first was last written to 25 hours ago.
  storage.store.get(storage.key(["file-in", ids[0]])).at =
    Date.now() - 25 * 60 * 60_000;
  const kept = await window.t.receiver(room, storage).cleaned;
  const state = async (id) => ({
    id,
    record: !!(await storage.get(["file-in", id])),
    opfs: await opfsBytes(room, id),
  });
  return { kept, stale: await state(ids[0]), fresh: await state(ids[1]) };
}
