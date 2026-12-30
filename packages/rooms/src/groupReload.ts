/**
 * What a room keeps across a reload of its page: its member's identity and
 * connection certificate, sealed in IndexedDB (ROOM_RELOAD_DATABASE), and
 * the room's own records beside them (`put`, `get`, `list`, the chat
 * history and its attachments).
 *
 * The page decides how long a reload may take (`lifetimeMs`), where it keeps
 * what opens the vault again, and when to use it. `snapshot` hands it a
 * {@link VaultClaim} and the page's own state in one object, which it keeps
 * where it likes (p2party.com keeps it in sessionStorage under
 * GROUP_HANDOFF_KEY, which `purge()` removes); `GroupReload.restore` opens
 * the vault from that claim once. The room names no storage key and keeps
 * no timing of its own.
 */
import { contactSuites, isContactPqSuite } from "@p2party/session";
import type { GroupIdentity } from "./groupSigningIdentity";
import type { GeneratedSessionIdentity } from "@p2party/session";
import type { GroupChatMessage } from "./privateGroupChatHistory";
import { ROOM_RELOAD_DATABASE } from "./browserStorage";
import { randomBytes } from "@p2party/crypto";

const fields = [
  "ed25519PublicKey",
  "ed25519SecretKey",
  "x25519PublicKey",
  "x25519SecretKey",
  "x25519CrossSignature",
] as const;
type VaultRow = {
  id: string;
  claim: string;
  expires: number;
  certificate: RTCCertificate;
  iv: Uint8Array<ArrayBuffer>;
  keys: ArrayBuffer;
};
type DataPath = (string | number)[];
type DataEntry = [DataPath, unknown];
type StoredFile = Pick<File, "name" | "size" | "type" | "lastModified">;
export type SavedChatMessage = Omit<GroupChatMessage, "attachment"> & {
  attachment?: { file?: File; mimeType: string };
};
const filePartBytes = 256 * 1024;

/**
 * What opens a vault again, once: its row, the row's current claim, the key
 * that unseals its identity (hex), and until when (milliseconds since 1970).
 * A page keeps it only where a reload of the same tab finds it.
 */
export type VaultClaim = {
  id: string;
  claim: string;
  key: string;
  expires: number;
};

/** How long a page lets a reload take: the vault's rows live this long,
 * from their creation and from each `renew`. */
export type VaultLifetime = { lifetimeMs: number };

const lifetimeOf = (lifetime: VaultLifetime) => {
  const lifetimeMs = (lifetime as Partial<VaultLifetime> | undefined)
    ?.lifetimeMs;
  if (
    typeof lifetimeMs !== "number" ||
    !Number.isSafeInteger(lifetimeMs) ||
    lifetimeMs <= 0
  )
    throw RangeError("A vault's lifetime is a positive number of ms.");
  return lifetimeMs;
};

/** Whether `expires` is still ahead, and no later than a vault of this
 * lifetime made now could last: a claim from further ahead was not made by
 * this page. */
const fresh = (expires: number, lifetimeMs: number) =>
  Number.isSafeInteger(expires) &&
  expires > Date.now() &&
  expires <= Date.now() + lifetimeMs;

/**
 * The vault claim in a value a page kept, when it is one and still fresh;
 * otherwise undefined. Read it before {@link GroupReload.restore}: a value
 * from storage may be anything.
 */
export function readVaultClaim(
  value: unknown,
  lifetime: VaultLifetime,
): VaultClaim | undefined {
  const v = value as Partial<VaultClaim> | null;
  return typeof v === "object" &&
    v !== null &&
    typeof v.id === "string" &&
    typeof v.claim === "string" &&
    typeof v.key === "string" &&
    /^[0-9a-f]{64}$/u.test(v.key) &&
    typeof v.expires === "number" &&
    fresh(v.expires, lifetimeOf(lifetime))
    ? (v as VaultClaim)
    : undefined;
}
let database: Promise<IDBDatabase> | undefined;
const request = <T>(r: IDBRequest<T>) =>
  new Promise<T>((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
function open() {
  return (database ??= (async () => {
    const r = indexedDB.open(ROOM_RELOAD_DATABASE, 1);
    r.onupgradeneeded = () => {
      r.result
        .createObjectStore("vault", { keyPath: "id" })
        .createIndex("expires", "expires");
      r.result.createObjectStore("data");
    };
    const db = await request(r);
    db.onversionchange = () => {
      db.close();
      database = undefined;
    };
    const tx = db.transaction(["vault", "data"], "readwrite");
    const expired = tx
      .objectStore("vault")
      .index("expires")
      .openCursor(IDBKeyRange.upperBound(Date.now()));
    expired.onsuccess = () => {
      const cursor = expired.result;
      if (!cursor) return;
      tx.objectStore("data").delete(keys(String(cursor.primaryKey)));
      cursor.delete();
      cursor.continue();
    };
    return db;
  })().catch((cause) => {
    database = undefined;
    throw cause;
  }));
}
const keys = (...prefix: DataPath) =>
  IDBKeyRange.bound(prefix, [...prefix, []]);
const done = (tx: IDBTransaction) =>
  new Promise<void>((resolve, reject) => {
    let requestError: DOMException | null = null;
    tx.onerror = (event) => {
      if (event.target instanceof IDBRequest)
        requestError ??= event.target.error;
    };
    tx.oncomplete = () => resolve();
    tx.onabort = () =>
      reject(requestError ?? tx.error ?? Error("Browser storage unavailable."));
  });
export class GroupReload {
  private closed = false;
  private fileCloning = true;
  private constructor(
    private db: IDBDatabase,
    private row: VaultRow,
    private secret: Uint8Array<ArrayBuffer>,
    private lifetimeMs: number,
  ) {}
  /** A new vault for this identity and certificate, which lives
   * `lifetimeMs` from now and from each `renew`. */
  static async create(
    identity: GroupIdentity,
    certificate: RTCCertificate,
    lifetime: VaultLifetime,
  ) {
    const lifetimeMs = lifetimeOf(lifetime);
    const db = await open(),
      secret = randomBytes(32),
      iv = randomBytes(12);
    const key = await crypto.subtle.importKey("raw", secret, "AES-GCM", false, [
      "encrypt",
    ]);
    const plain = new TextEncoder().encode(
      JSON.stringify(
        "contact" in identity
          ? {
              suite: identity.contact.suite,
              fingerprint: identity.contact.fingerprint,
              seed: identity.contact.seed.toHex(),
              agreementPublic: identity.x25519PublicKey.toHex(),
              agreementSecret: identity.x25519SecretKey.toHex(),
            }
          : fields.map((f) => identity[f].toHex()),
      ),
    );
    try {
      const sealed = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        key,
        plain,
      );
      const row = {
        id: crypto.randomUUID(),
        claim: crypto.randomUUID(),
        expires: Date.now() + lifetimeMs,
        certificate,
        iv,
        keys: sealed,
      };
      const tx = db.transaction("vault", "readwrite");
      tx.objectStore("vault").add(row);
      await done(tx);
      return new GroupReload(db, row, secret, lifetimeMs);
    } finally {
      plain.fill(0);
    }
  }
  /**
   * Open the vault a claim names, once: the claim is spent, so a copy of
   * the tab cannot open it a second time. `lifetime` is the one the vault
   * was made with. A change of storage preference applies to the next
   * claim, without making an expired or spent one valid. */
  static async restore(
    h: VaultClaim,
    lifetime: VaultLifetime,
    nextLifetime = lifetime,
  ) {
    const lifetimeMs = lifetimeOf(nextLifetime);
    if (!readVaultClaim(h, lifetime))
      throw Error("The time to return to this group expired.");
    const db = await open(),
      tx = db.transaction("vault", "readwrite"),
      store = tx.objectStore("vault");
    const completion = done(tx),
      row = (await request(store.get(h.id))) as VaultRow | undefined;
    if (!row || row.claim !== h.claim || row.expires < Date.now())
      throw Error("This return to the group expired or was already used.");
    // Atomically consume the prior document's claim. A copied tab cannot become a second voter.
    row.claim = crypto.randomUUID();
    if (lifetimeMs !== lifetime.lifetimeMs)
      row.expires = Date.now() + lifetimeMs;
    store.put(row);
    await completion;
    const vault = new GroupReload(
      db,
      row,
      Uint8Array.fromHex(h.key),
      lifetimeMs,
    );
    return { vault, ...(await vault.own()) };
  }
  /** The identity this vault holds, read again. A room session wipes its
   * copy when it closes, so each new session takes one from here. */
  async own(): Promise<{
    identity: GroupIdentity;
    certificate: RTCCertificate;
  }> {
    const key = await crypto.subtle.importKey(
      "raw",
      this.secret,
      "AES-GCM",
      false,
      ["decrypt"],
    );
    const plain = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: this.row.iv },
        key,
        this.row.keys,
      ),
    );
    try {
      const values = JSON.parse(new TextDecoder().decode(plain)) as unknown;
      let identity: GroupIdentity;
      if (Array.isArray(values)) {
        const bytes = [32, 64, 32, 32, 64];
        if (
          values.length !== fields.length ||
          !values.every(
            (x, i) =>
              typeof x === "string" &&
              x.length === 2 * bytes[i] &&
              /^[0-9a-f]+$/.test(x),
          )
        )
          throw Error("Invalid saved group signing identity.");
        identity = Object.fromEntries(
          fields.map((f, i) => [f, Uint8Array.fromHex(values[i] as string)]),
        ) as unknown as GeneratedSessionIdentity;
      } else {
        const v = values as Record<string, unknown> | null;
        if (
          !v ||
          !isContactPqSuite(v.suite) ||
          typeof v.fingerprint !== "string" ||
          !/^[0-9a-f]{128}$/.test(v.fingerprint) ||
          typeof v.agreementPublic !== "string" ||
          !/^[0-9a-f]{64}$/.test(v.agreementPublic) ||
          typeof v.agreementSecret !== "string" ||
          !/^[0-9a-f]{64}$/.test(v.agreementSecret) ||
          typeof v.seed !== "string" ||
          v.seed.length !== 2 * contactSuites[v.suite].seed ||
          !/^[0-9a-f]+$/.test(v.seed)
        )
          throw Error("Invalid saved group signing identity.");
        identity = {
          contact: {
            suite: v.suite,
            fingerprint: v.fingerprint,
            seed: Uint8Array.fromHex(v.seed),
          },
          x25519PublicKey: Uint8Array.fromHex(v.agreementPublic),
          x25519SecretKey: Uint8Array.fromHex(v.agreementSecret),
        };
      }
      return { identity, certificate: this.row.certificate };
    } finally {
      plain.fill(0);
    }
  }
  /** Extend the vault's life to `lifetimeMs` from now (at most once in
   * ten seconds). */
  renew() {
    const expires = Date.now() + this.lifetimeMs;
    if (expires - this.row.expires < 10_000) return;
    this.row.expires = expires;
    const tx = this.db.transaction("vault", "readwrite");
    tx.objectStore("vault").put(this.row);
  }
  /**
   * The page's `state` with the claim that opens this vault again, for the
   * page to keep where a reload of this tab finds it; undefined once the
   * vault has expired. Nothing is stored: the page decides where.
   */
  snapshot<T extends object>(
    state: T,
  ): (Omit<T, keyof VaultClaim> & VaultClaim) | undefined {
    if (this.closed || !fresh(this.row.expires, this.lifetimeMs))
      return undefined;
    return {
      ...state,
      id: this.row.id,
      claim: this.row.claim,
      key: this.secret.toHex(),
      expires: this.row.expires,
    };
  }
  async put(path: (string | number)[], value: unknown) {
    return this.putAll([[path, value]]);
  }
  /** Offline text keys are credentials. Keep them under the same
   * vault key as the identity, authenticated to their purpose and direction. */
  private textKeyContext(path: string[]) {
    if (this.closed) throw Error("The group has closed.");
    return {
      additionalData: new TextEncoder().encode(
        JSON.stringify(["p2party/offline-key/v1", this.row.id, ...path]),
      ),
      key: crypto.subtle.importKey("raw", this.secret, "AES-GCM", false, [
        "encrypt",
        "decrypt",
      ]),
    };
  }
  async saveTextKey(path: string[], bytes: Uint8Array<ArrayBuffer>) {
    const { key, additionalData } = this.textKeyContext(path);
    const iv = randomBytes(12);
    const body = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData },
      await key,
      bytes,
    );
    await this.put(["offline-key", ...path], { iv, body });
  }
  async loadTextKey(path: string[]) {
    const value = await this.get<{
      iv: Uint8Array<ArrayBuffer>;
      body: ArrayBuffer;
    }>(["offline-key", ...path]);
    if (!value) return;
    const { key, additionalData } = this.textKeyContext(path);
    return new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: value.iv, additionalData },
        await key,
        value.body,
      ),
    );
  }
  async putAll(entries: DataEntry[]) {
    if (this.closed) throw Error("The group has closed.");
    const tx = this.db.transaction("data", "readwrite"),
      store = tx.objectStore("data");
    const completion = done(tx);
    try {
      for (const [path, value] of entries)
        store.put(value, [this.row.id, ...path]);
    } catch (error) {
      tx.abort();
      await completion.catch(() => {});
      throw error;
    }
    await completion;
  }
  async get<T>(path: (string | number)[]): Promise<T | undefined> {
    return request(
      this.db
        .transaction("data")
        .objectStore("data")
        .get([this.row.id, ...path]),
    );
  }
  async list<T>(...path: string[]): Promise<T[]> {
    return request(
      this.db
        .transaction("data")
        .objectStore("data")
        .getAll(keys(this.row.id, ...path)),
    );
  }
  /** Enumerate transfers, not every chunk or its bytes. */
  fileChunkIds(): Promise<string[]> {
    const prefix = [this.row.id, "file-chunk"];
    const cursor = this.db
      .transaction("data")
      .objectStore("data")
      .openKeyCursor(keys(...prefix));
    return new Promise((resolve, reject) => {
      const ids: string[] = [];
      cursor.onerror = () => reject(cursor.error);
      cursor.onsuccess = () => {
        const row = cursor.result;
        if (!row) return resolve(ids);
        const id = (row.key as IDBValidKey[])[2];
        if (typeof id !== "string") return row.continue();
        ids.push(id);
        row.continue([...prefix, id, []]);
      };
    });
  }
  async drop(...path: DataPath) {
    const tx = this.db.transaction("data", "readwrite");
    tx.objectStore("data").delete(keys(this.row.id, ...path));
    await done(tx);
  }
  async saveFile(
    path: DataPath,
    file: File,
    entry: DataEntry,
    signal?: AbortSignal,
  ) {
    signal?.throwIfAborted();
    if (this.fileCloning) {
      try {
        await this.putAll([[path, file], entry]);
        return;
      } catch (error) {
        if (
          !(error instanceof DOMException) ||
          !["DataCloneError", "UnknownError", "NotSupportedError"].includes(
            error.name,
          )
        )
          throw error;
        this.fileCloning = false;
      }
    }
    // Private WebKit can persist typed arrays in profiles that refuse File objects.
    // Publish the reference only after all of its bounded slices are durable.
    try {
      for (let offset = 0; offset < file.size; offset += filePartBytes) {
        signal?.throwIfAborted();
        const part = await file
          .slice(offset, offset + filePartBytes)
          .arrayBuffer();
        await this.put([...path, offset], new Uint8Array(part));
      }
      signal?.throwIfAborted();
      const { name, size, type, lastModified } = file;
      await this.putAll([
        [path, { name, size, type, lastModified } satisfies StoredFile],
        entry,
      ]);
    } catch (error) {
      await this.drop(...path).catch(() => {});
      throw error;
    }
  }
  async readFile(path: DataPath, signal?: AbortSignal) {
    signal?.throwIfAborted();
    const value = await this.get<File | StoredFile>(path);
    if (value instanceof File) return value;
    if (!value) throw Error("The browser lost the saved attachment.");
    const parts: Blob[] = [];
    for (let offset = 0; offset < value.size; offset += filePartBytes) {
      signal?.throwIfAborted();
      const bytes = await this.get<Uint8Array<ArrayBuffer>>([...path, offset]);
      if (
        !bytes ||
        bytes.byteLength !== Math.min(filePartBytes, value.size - offset)
      )
        throw Error("The browser lost a saved attachment part.");
      parts.push(new Blob([bytes]));
    }
    return new File(parts, value.name, {
      type: value.type,
      lastModified: value.lastModified,
    });
  }
  append(message: GroupChatMessage) {
    const path = ["chat", message.id];
    if (!message.attachment) return this.put(path, message);
    const { file, mimeType } = message.attachment;
    return this.saveFile(["attachments", message.id], file, [
      path,
      { ...message, attachment: { mimeType } },
    ]);
  }
  /** Read the transcript without fetching separately stored files. */
  messageIndex() {
    return this.list<SavedChatMessage>("chat");
  }
  /** Resolve a single row, including attachments saved inline by older clients. */
  async readMessage(
    row: SavedChatMessage,
    signal?: AbortSignal,
  ): Promise<GroupChatMessage> {
    const { attachment, ...message } = row;
    if (!attachment) return message;
    const file =
      attachment.file ?? (await this.readFile(["attachments", row.id], signal));
    return { ...message, attachment: { file, mimeType: attachment.mimeType } };
  }
  async messages(): Promise<GroupChatMessage[]> {
    const history: GroupChatMessage[] = [];
    for (const row of await this.messageIndex())
      history.push(await this.readMessage(row));
    return history;
  }
  close(keep = false) {
    this.closed = true;
    this.secret.fill(0);
    if (keep) return;
    const tx = this.db.transaction(["vault", "data"], "readwrite");
    tx.objectStore("vault").delete(this.row.id);
    tx.objectStore("data").delete(keys(this.row.id));
  }
}
