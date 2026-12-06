import { contactSuites, isContactPqSuite } from "../session/session";
import type { GroupIdentity } from "./groupSigningIdentity";
import type { GeneratedSessionIdentity } from "../session/session";
import {
  freshRoomReload,
  isDocumentReload,
  roomReloadDeadline,
} from "./reloadWindow";
import type { GroupChatMessage } from "./privateGroupChatHistory";
import type { GroupCheckpoint } from "./dynamicGroupTransport";
import { hex, unhex } from "./volunteerChannels";
import { BLIND_GROUP_INVITE_PREFIX } from "./privateGroupInviteRoute";
import { roomPublicOrigin } from "./environment";
import { ROLLING_VERSION } from "./rollingGroupProtocol";
import {
  GROUP_HANDOFF_KEY as handoffKey,
  ROOM_RELOAD_DATABASE,
} from "./browserStorage";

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
type SavedMessage = Omit<GroupChatMessage, "attachment"> & {
  attachment?: { file?: File; mimeType: string };
};
const filePartBytes = 256 * 1024;
type TabHandoff = {
  historyKey?: string;
  consentGeneration?: string;
  lookupSession?: import("./roomLookup").RoomLookupSession;
  id: string;
  claim: string;
  key: string;
  path: string;
  expires: number;
  custom?: Extract<
    import("./roomOptions").BlindService,
    { kind: "custom" | "operators" }
  >;
  discovery: "blind" | "exchange";
  recovery: boolean;
  lookup: boolean;
  inviterOnly: boolean;
};
/** A member's room, as its tab left it. */
export type GroupHandoff = TabHandoff & { state: GroupCheckpoint };
/**
 * A join this tab had not seen through: the invitation, and until when
 * the room may still hold a seat for the identity kept with it. The tab
 * returns as that identity, so a room that had already added it gives it
 * the same seat.
 */
export type SeatHandoff = TabHandoff & {
  joining: { version: typeof ROLLING_VERSION; link: string; until: number };
};
type SavedHandoff = GroupHandoff | SeatHandoff;
/** What the vault adds to a handoff: where the identity is and its claim. */
type VaultFields = "id" | "claim" | "key" | "path" | "expires";
const formatOf = (h: Partial<GroupHandoff & SeatHandoff>) =>
  h.state?.version ?? h.joining?.version;
/** The invitation a saved tab came in by, in its certified form. */
const linkOf = (h: Partial<GroupHandoff & SeatHandoff>) =>
  h.state?.introduction?.link ?? h.joining?.link;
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
function liveHandoffs(): SavedHandoff[] {
  const raw = sessionStorage.getItem(handoffKey);
  if (!raw) return [];
  const saved = JSON.parse(raw);
  // A pre-upgrade document stored one reload claim in the same slot.
  return (Array.isArray(saved) ? saved : [saved]).filter(
    (h) =>
      h &&
      freshRoomReload(h.expires) &&
      /^[0-9a-f]{64}$/.test(h.key) &&
      typeof h.claim === "string" &&
      formatOf(h) === ROLLING_VERSION,
  );
}
function keepHandoffs(entries: SavedHandoff[]) {
  if (entries.length)
    sessionStorage.setItem(
      handoffKey,
      JSON.stringify(entries.length === 1 ? entries[0] : entries),
    );
  else sessionStorage.removeItem(handoffKey);
}
export function takeGroupHandoff(
  fragment = location.hash,
  traversed = false,
): SavedHandoff | undefined {
  try {
    const saved = liveHandoffs();
    const navigation = window.navigation;
    const here = navigation?.currentEntry?.key;
    const path = location.pathname + location.search;
    const match = saved.findLast((h) => {
      if (fragment) {
        // A new child tab can inherit a copy of sessionStorage. It cannot
        // inherit the opener's same-origin navigation history entry key.
        return (
          fragment.startsWith("#" + BLIND_GROUP_INVITE_PREFIX) &&
          linkOf(h) === roomPublicOrigin() + "/" + fragment &&
          !!h.historyKey &&
          navigation?.entries().some((entry) => entry.key === h.historyKey)
        );
      }
      return (
        h.path === path &&
        (isDocumentReload() ||
          traversed ||
          navigation?.activation?.navigationType === "traverse") &&
        (h.historyKey ? here === h.historyKey : isDocumentReload())
      );
    });
    keepHandoffs(saved.filter((h) => h !== match));
    return match;
  } catch {
    /* An unavailable or malformed checkpoint cannot authorize a member. */
  }
  return undefined;
}
export class GroupReload {
  private closed = false;
  private fileCloning = true;
  private constructor(
    private db: IDBDatabase,
    private row: VaultRow,
    private secret: Uint8Array<ArrayBuffer>,
  ) {}
  static async create(identity: GroupIdentity, certificate: RTCCertificate) {
    const db = await open(),
      secret = crypto.getRandomValues(new Uint8Array(32)),
      iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await crypto.subtle.importKey("raw", secret, "AES-GCM", false, [
      "encrypt",
    ]);
    const plain = new TextEncoder().encode(
      JSON.stringify(
        "contact" in identity
          ? {
              suite: identity.contact.suite,
              fingerprint: identity.contact.fingerprint,
              seed: hex(identity.contact.seed),
              agreementPublic: hex(identity.x25519PublicKey),
              agreementSecret: hex(identity.x25519SecretKey),
            }
          : fields.map((f) => hex(identity[f])),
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
        expires: roomReloadDeadline(),
        certificate,
        iv,
        keys: sealed,
      };
      const tx = db.transaction("vault", "readwrite");
      tx.objectStore("vault").add(row);
      await done(tx);
      return new GroupReload(db, row, secret);
    } finally {
      plain.fill(0);
    }
  }
  static async restore(h: SavedHandoff) {
    if (!freshRoomReload(h.expires))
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
    store.put(row);
    await completion;
    const vault = new GroupReload(db, row, unhex(h.key));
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
          fields.map((f, i) => [f, unhex(values[i] as string)]),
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
            seed: unhex(v.seed),
          },
          x25519PublicKey: unhex(v.agreementPublic),
          x25519SecretKey: unhex(v.agreementSecret),
        };
      }
      return { identity, certificate: this.row.certificate };
    } finally {
      plain.fill(0);
    }
  }
  renew() {
    const expires = roomReloadDeadline();
    if (expires - this.row.expires < 10_000) return;
    this.row.expires = expires;
    const tx = this.db.transaction("vault", "readwrite");
    tx.objectStore("vault").put(this.row);
  }
  handoff(
    state: Omit<GroupHandoff, VaultFields> | Omit<SeatHandoff, VaultFields>,
  ) {
    if (!freshRoomReload(this.row.expires)) return false;
    try {
      const entry: SavedHandoff = {
        ...state,
        id: this.row.id,
        claim: this.row.claim,
        key: hex(this.secret),
        path: location.pathname + location.search,
        historyKey: window.navigation?.currentEntry?.key,
        expires: this.row.expires,
      };
      keepHandoffs([...liveHandoffs().filter((h) => h.id !== entry.id), entry]);
      return true;
    } catch {
      return false;
    }
  }
  async put(path: (string | number)[], value: unknown) {
    return this.putAll([[path, value]]);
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
  async readFile(path: DataPath) {
    const value = await this.get<File | StoredFile>(path);
    if (value instanceof File) return value;
    if (!value) throw Error("The browser lost the saved attachment.");
    const parts: Blob[] = [];
    for (let offset = 0; offset < value.size; offset += filePartBytes) {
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
  async messages(): Promise<GroupChatMessage[]> {
    const history: GroupChatMessage[] = [];
    for (const { attachment, ...message } of await this.list<SavedMessage>(
      "chat",
    )) {
      const file =
        attachment &&
        (attachment.file ?? (await this.readFile(["attachments", message.id])));
      history.push(
        file && attachment
          ? { ...message, attachment: { file, mimeType: attachment.mimeType } }
          : message,
      );
    }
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
