/* global Bun */
/**
 * The identity entry's storage in Chromium, through its real database worker:
 *
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/storage.browser.mjs
 *
 * - `versioned`: a database as 0.14.5 to 0.24.0-room.6 leave it (schema 26:
 *   the named rooms' stores, and in `meta` the wrap key, the identity, its
 *   revision and derivation, an X25519 identity and a PIN counter). This
 *   release reads the same public key and derivation, and the upgrade kept
 *   the identity's four rows and nothing else.
 * - `unversioned`: the identity record of releases before 0.14.5 (schema
 *   20, no version or revision) is read as revision 1.
 * - `previous` (only with P2PARTY_PREVIOUS_LIB, the `lib` directory of an
 *   unpacked earlier package): that release's browser bundle
 *   (`index.min.js`) creates a recoverable identity, and this release reads
 *   it.
 * - `purge`: received files in the origin-private file system (the rooms'
 *   and an earlier release's), the rooms' reload database, the room rows in
 *   localStorage and the reload handoffs in sessionStorage are all gone
 *   after purge(); the page's own rows stay, among them two under names
 *   earlier releases used (`peerId`, `signature`) that hold no value those
 *   releases wrote.
 *
 * Each case runs in its own browser context, so each starts with empty
 * storage. Playwright is not an SDK dependency: PLAYWRIGHT_MODULE names an
 * installed copy.
 */
import assert from "node:assert/strict";
import { resolve } from "node:path";
import process from "node:process";

const root = resolve(import.meta.dir, "../..");
const previousLib = process.env.P2PARTY_PREVIOUS_LIB;

const build = async (entry, define = {}) => {
  const bundle = await Bun.build({
    entrypoints: [resolve(root, entry)],
    target: "browser",
    format: "esm",
    conditions: ["p2party-source"],
    define: { "process.env": '{"NODE_ENV":"production"}', ...define },
  });
  if (!bundle.success)
    throw new Error(bundle.logs.map((log) => log.message).join(", "));
  return bundle.outputs[0].text();
};
// As the package inlines it: the database worker's source in the entry.
const sdk = await build("tests/browser/storage.fixture.ts", {
  "process.env.INDEXEDDB_WORKER_JS": JSON.stringify(
    await build("packages/session/src/db/db.worker.ts"),
  ),
});
const wasm = Bun.file(resolve(root, "packages/crypto/src/libcrypto.wasm"));
if (!(await wasm.exists()))
  throw new Error("Build packages/crypto/src/libcrypto.wasm first.");

const served = {
  "/p2party.mjs": [sdk, "text/javascript"],
  "/libcrypto.wasm": [wasm, "application/wasm"],
  ...(previousLib && {
    "/previous/index.min.js": [
      Bun.file(resolve(previousLib, "index.min.js")),
      "text/javascript",
    ],
    "/previous/libcrypto.wasm": [
      Bun.file(resolve(previousLib, "libcrypto.wasm")),
      "application/wasm",
    ],
  }),
};
const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(request) {
    const path = new URL(request.url).pathname;
    if (path === "/")
      return new Response("<!doctype html><title>Storage</title>", {
        headers: { "content-type": "text/html" },
      });
    const [body, type] = served[path] ?? [];
    return body
      ? new Response(body, { headers: { "content-type": type } })
      : new Response(null, { status: 404 });
  },
});
if (server.port <= 5000) {
  await server.stop(true);
  throw new Error("The storage harness must listen above port 5000.");
}
const origin = server.url.origin;

// RFC 8032 test 1.
const PUB = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

/** In the page: write the database an older release left, by hand. */
const writeOlderDatabase = ({ version, versioned, pub, seed }) =>
  (async () => {
    const bytes = (hex) => Uint8Array.from(hex.match(/../g), (h) => +`0x${h}`);
    const wrapKey = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const sealed = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        wrapKey,
        bytes(seed + pub),
      ),
    );
    const wrappedSecret = new Uint8Array(12 + sealed.length);
    wrappedSecret.set(iv);
    wrappedSecret.set(sealed, 12);
    const publicKey = () => bytes(pub).buffer;
    const db = await new Promise((done, fail) => {
      const req = indexedDB.open("p2party", version);
      req.onupgradeneeded = () => {
        const d = req.result;
        d.createObjectStore("outbox", { keyPath: "transferId" }).put({
          transferId: "t",
        });
        d.createObjectStore("messageData", { keyPath: "merkleRoot" });
        const meta = d.createObjectStore("meta");
        meta.put(wrapKey, "ratchetWrapKey");
        meta.put({ pub: new ArrayBuffer(32) }, "identityX25519");
        meta.put({ failures: 2 }, "pinAttempts:v3:room");
        if (versioned) {
          meta.put(
            {
              version: 1,
              pub: publicKey(),
              wrappedSecret: wrappedSecret.buffer,
              recordRevision: 4n,
            },
            "identityEd25519",
          );
          meta.put({ version: 1, lastRevision: 4n }, "identityEd25519Revision");
          meta.put(
            { version: 1, derivation: "mnemonic", boundPub: publicKey() },
            "identityDerivation",
          );
        } else
          meta.put(
            { pub: publicKey(), wrappedSecret: wrappedSecret.buffer },
            "identityEd25519",
          );
      };
      req.onsuccess = () => done(req.result);
      req.onerror = () => fail(req.error);
    });
    db.close();
  })();

/** In the page: the database as it is now, without upgrading it. */
const readDatabase = () =>
  (async () => {
    const db = await new Promise((done, fail) => {
      const req = indexedDB.open("p2party");
      req.onsuccess = () => done(req.result);
      req.onerror = () => fail(req.error);
    });
    const keys = await new Promise((done, fail) => {
      const req = db.transaction("meta").objectStore("meta").getAllKeys();
      req.onsuccess = () => done(req.result);
      req.onerror = () => fail(req.error);
    });
    const result = {
      version: db.version,
      stores: [...db.objectStoreNames],
      meta: keys.map(String).sort(),
    };
    db.close();
    return result;
  })();

/** A page of the origin with this release's main entry loaded, or with
 * the earlier release's browser bundle. */
async function openSdk(context, previous = false) {
  const page = await context.newPage();
  await page.goto(origin + "/");
  if (previous) await page.addScriptTag({ url: "/previous/index.min.js" });
  await page.evaluate(
    async ({ previous, origin }) => {
      const p2party = previous
        ? (window.p2party.default ?? window.p2party)
        : (await import("/p2party.mjs")).default;
      p2party.setWasmSourceUrl(
        origin + (previous ? "/previous" : "") + "/libcrypto.wasm",
      );
      window.p2party = p2party;
    },
    { previous, origin },
  );
  return page;
}

async function upgradeCase(browser, versioned) {
  const context = await browser.newContext();
  try {
    const writer = await context.newPage();
    await writer.goto(origin + "/");
    await writer.evaluate(writeOlderDatabase, {
      version: versioned ? 26 : 20,
      versioned,
      pub: PUB,
      seed: SEED,
    });
    await writer.close();
    const page = await openSdk(context);
    const status = await page.evaluate(() =>
      window.p2party.getIdentityBackupStatus(),
    );
    return { status, database: await page.evaluate(readDatabase) };
  } finally {
    await context.close();
  }
}

async function previousCase(browser) {
  const context = await browser.newContext();
  try {
    const before = await openSdk(context, true);
    const created = await before.evaluate(async () => {
      const { publicKey } = await window.p2party.createRecoverableIdentity();
      return { publicKey, version: window.p2party.VERSION };
    });
    await before.close();
    const page = await openSdk(context);
    return {
      created,
      status: await page.evaluate(() =>
        window.p2party.getIdentityBackupStatus(),
      ),
      database: await page.evaluate(readDatabase),
    };
  } finally {
    await context.close();
  }
}

async function purgeCase(browser) {
  const context = await browser.newContext();
  try {
    const page = await openSdk(context);
    return await page.evaluate(async () => {
      const p2party = window.p2party;
      await p2party.restoreIdentityFromMnemonic(
        "adapt patrol eternal modify make run common noble salute lecture detail air",
      );
      const files = await navigator.storage.getDirectory();
      const write = async (path) => {
        let dir = files;
        const parts = path.split("/");
        for (const part of parts.slice(0, -1))
          dir = await dir.getDirectoryHandle(part, { create: true });
        const file = await dir.getFileHandle(parts.at(-1), { create: true });
        const writable = await file.createWritable();
        await writable.write(new Uint8Array([1, 2, 3]));
        await writable.close();
      };
      await write("p2party-room-files/a-room/a-file");
      await write("p2party-room-files/left-at-the-top");
      await write("p2party-reassembled-v26/a-file");
      await write("the-page's-own/a-file");
      // As GroupReload opens it: closed when another context asks.
      await new Promise((done, fail) => {
        const req = indexedDB.open("p2party-private-group-reload", 1);
        req.onupgradeneeded = () => {
          req.result.createObjectStore("vault", { keyPath: "id" });
          req.result.createObjectStore("data");
        };
        req.onsuccess = () => {
          req.result.onversionchange = () => req.result.close();
          done();
        };
        req.onerror = () => fail(req.error);
      });
      for (const key of [
        "p2party.lookup-directory.v1",
        "p2party.introduction-operators.v1",
        "ab".repeat(32) + "-onlyConnectWithKnownPeers",
        "the-page's-own",
      ])
        localStorage.setItem(key, "1");
      // Rows as earlier releases wrote them, and the page's own rows under
      // two of the same generic names.
      localStorage.setItem("publicKey", "d7".repeat(32));
      localStorage.setItem("secretKey", "9d".repeat(64));
      localStorage.setItem("challenge", "c4".repeat(32));
      localStorage.setItem("peerId", "alice");
      localStorage.setItem("signature", "c2lnbmF0dXJl");
      for (const key of ["p2party.groupReload.v4", "p2party.groupReload.v3"])
        sessionStorage.setItem(key, "1");
      sessionStorage.setItem("the-page's-own", "1");
      const before = (await indexedDB.databases()).map((d) => d.name).sort();

      const purged = await p2party.purge().then(
        () => "done",
        (error) => String(error?.message ?? error),
      );

      const left = [];
      for await (const name of files.keys()) left.push(name);
      return {
        purged,
        before,
        databases: (await indexedDB.databases()).map((d) => d.name).sort(),
        files: left.sort(),
        local: Object.keys(localStorage).sort(),
        session: Object.keys(sessionStorage).sort(),
        status: await p2party.getIdentityBackupStatus(),
      };
    });
  } finally {
    await context.close();
  }
}

const { chromium } = await import(
  process.env.PLAYWRIGHT_MODULE ?? "playwright"
);
const browser = await chromium.launch();
try {
  const versioned = await upgradeCase(browser, true);
  console.error("versioned", JSON.stringify(versioned));
  assert.deepEqual(versioned.status, {
    publicKey: PUB,
    derivation: "mnemonic",
  });
  assert.deepEqual(versioned.database, {
    version: 27,
    stores: ["meta"],
    meta: [
      "identityDerivation",
      "identityEd25519",
      "identityEd25519Revision",
      "ratchetWrapKey",
    ],
  });

  const unversioned = await upgradeCase(browser, false);
  console.error("unversioned", JSON.stringify(unversioned));
  assert.deepEqual(unversioned.status, { publicKey: PUB, derivation: null });
  assert.deepEqual(unversioned.database.meta, [
    "identityEd25519",
    "identityEd25519Revision",
    "ratchetWrapKey",
  ]);

  if (previousLib) {
    const previous = await previousCase(browser);
    console.error("previous", JSON.stringify(previous));
    assert.match(previous.created.publicKey, /^[0-9a-f]{64}$/);
    assert.deepEqual(previous.status, {
      publicKey: previous.created.publicKey,
      derivation: "mnemonic",
    });
    assert.equal(previous.database.version, 27);
  } else
    console.error("previous: not run (set P2PARTY_PREVIOUS_LIB to run it)");

  const purge = await purgeCase(browser);
  console.error("purge", JSON.stringify(purge));
  assert.equal(purge.purged, "done");
  assert.deepEqual(purge.before, ["p2party", "p2party-private-group-reload"]);
  assert.deepEqual(purge.databases, []);
  assert.deepEqual(purge.files, ["the-page's-own"]);
  assert.deepEqual(purge.local, ["peerId", "signature", "the-page's-own"]);
  assert.deepEqual(purge.session, ["the-page's-own"]);
  assert.deepEqual(purge.status, { publicKey: "", derivation: null });
  console.log("storage: every case passed");
} finally {
  await browser.close();
  await server.stop(true);
}
