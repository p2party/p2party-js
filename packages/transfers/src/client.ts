import { pieceQueue } from "./limits";
import { readBoundedBody } from "@p2party/net";
import {
  clearLeaf,
  cryptoModule,
  fileSigner,
  openMetadata,
  openStripe,
  root,
  sealMetadata,
  sealStripe,
  signFields,
  verifyCustody,
  verifyIndex,
  verifyReceipt,
} from "./codec";
import {
  CLEAR_BYTES,
  PIECE_BYTES,
  PROFILES,
  SWARM_PATH,
  checkOrigin,
  checkShape,
  commit,
  countFor,
  decode,
  digest,
  encode,
  helperPlan,
  helperSlotLimit,
  indexFields,
  pieceDigest,
  placement,
  random,
  rarestFirst,
} from "./wire";
import type {
  Endpoint,
  Helper,
  Invitation,
  Label,
  Pickup,
  PieceIndex,
  ReadHost,
  Receipt,
  Term,
} from "./wire";

export type Transport = (request: Request) => Promise<Response>;
export const direct: Transport = (req) =>
  fetch(req, {
    credentials: "omit",
    referrerPolicy: "no-referrer",
    redirect: "error",
  });
export interface UploadHost extends Endpoint {
  admission: string;
}
type RequestOptions = {
  method?: string;
  token?: string;
  data?: BodyInit;
  signal?: AbortSignal;
};
export async function call(
  send: Transport,
  origin: string,
  path: string,
  opts: RequestOptions = {},
) {
  const headers: Record<string, string> = {};
  if (opts.token) headers.Authorization = "Bearer " + opts.token;
  const response = await send(
    new Request(checkOrigin(origin) + SWARM_PATH + path, {
      method: opts.method ?? "GET",
      headers,
      body: opts.data,
      signal: opts.signal,
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
    }),
  );
  if (!response.ok) {
    await response.body?.cancel();
    throw Error("Swarm request failed (" + response.status + ")");
  }
  return response;
}
async function parallel(
  count: number,
  width: number,
  action: (i: number) => Promise<void>,
) {
  let next = 0,
    failed = false;
  const outcomes = await Promise.allSettled(
    Array.from({ length: Math.min(count, width) }, async () => {
      try {
        while (!failed && next < count) await action(next++);
      } catch (error) {
        failed = true;
        throw error;
      }
    }),
  );
  for (const entry of outcomes)
    if (entry.status === "rejected") throw entry.reason;
}
const slots = [0, 1] as const;
export async function upload(
  file: Blob & { name?: string },
  hosts: [UploadHost, UploadHost],
  hours: Term,
  options: {
    send?: Transport;
    signal?: AbortSignal;
    progress?: (bytes: number) => void;
    helperStride?: number;
    expectedRecipients?: number;
    slots?: number;
    uploadBytesPerSecond?: number;
  } = {},
) {
  const width = options.slots ?? 3;
  const writePiece = pieceQueue(width, options.uploadBytesPerSecond);
  const count = countFor(file.size);
  checkShape(count, hours);
  if (
    file.size > PROFILES[hours] ||
    hosts[0].origin === hosts[1].origin ||
    hosts[0].key === hosts[1].key
  )
    throw Error(
      "Two distinct operators and capacity within the selected profile are required",
    );
  const send = options.send ?? direct,
    signal = options.signal;
  const stride = options.helperStride ?? 1;
  const volunteers = helperPlan(count, stride, options.expectedRecipients ?? 1);
  const id = random(16),
    key = random(32),
    idText = encode(id),
    salt = random(32);
  const signer = await fileSigner(),
    module = await cryptoModule();
  const layout = random(Math.ceil(count / 8)),
    leaves = new Uint8Array(count * 3 * 64),
    plainLeaves = new Uint8Array(count * 64);
  const credentials = slots.map(() => ({
    write: encode(random(32)),
    read: encode(random(32)),
    seed: encode(random(32)),
  }));
  const reserved: boolean[] = [false, false];
  try {
    // Both reservations must settle before cleanup can release either one.
    await parallel(2, 2, async (slot) => {
      const { write, read, seed } = credentials[slot];
      await call(send, hosts[slot].origin, "/reserve", {
        method: "POST",
        token: hosts[slot].admission,
        signal,
        data: JSON.stringify({
          id: idText,
          slot,
          count,
          hours,
          write: await commit(write),
          read: await commit(read),
          seed: await commit(seed),
          stride,
          offset: 0,
          helperPieces: volunteers.pieces,
          layout: encode(layout),
        }),
      });
      reserved[slot] = true;
    });
    let done = 0;
    await parallel(count, width, async (stripe) => {
      signal?.throwIfAborted();
      const clear = new Uint8Array(
        await file
          .slice(stripe * CLEAR_BYTES, (stripe + 1) * CLEAR_BYTES)
          .arrayBuffer(),
      );
      const parts = sealStripe(module, key, id, stripe, clear);
      plainLeaves.set(await clearLeaf(salt, stripe, clear), stripe * 64);
      await Promise.all(
        parts.map(async (part, label) =>
          leaves.set(await digest(part), (3 * stripe + label) * 64),
        ),
      );
      await parallel(2, 2, async (i) => {
        const slot = slots[i];
        const label = placement(layout, stripe, slot);
        await writePiece(PIECE_BYTES, signal, () =>
          call(
            send,
            hosts[slot].origin,
            "/piece/" + idText + "/" + stripe + "/" + label,
            {
              method: "PUT",
              token: credentials[slot].write,
              data: parts[label],
              signal,
            },
          ),
        );
      });
      done += clear.length;
      options.progress?.(done);
    });
    const meta = {
      name: file.name ?? "download",
      size: file.size,
      salt: encode(salt),
      root: await root(plainLeaves),
    };
    const index: PieceIndex = {
      version: 1,
      id: idText,
      count,
      hours,
      layout: encode(layout),
      leaves: encode(leaves),
      root: await root(leaves),
      sealed: sealMetadata(module, key, id, meta),
      signer: encode(signer.publicKey),
      signature: "",
      helperPlan: volunteers,
    };
    const fields = indexFields(index),
      pin = await commit(fields);
    index.signature = await signFields(fields, signer.secretKey);
    const start = Date.now(),
      expires = start + hours * 3600000;
    const receipts: Receipt[] = [];
    await parallel(2, 2, async (i) => {
      const slot = slots[i];
      const response = await call(
        send,
        hosts[slot].origin,
        "/commit/" + idText,
        {
          method: "POST",
          token: credentials[slot].write,
          signal,
          data: JSON.stringify({ index, start }),
        },
      );
      const r: Receipt = JSON.parse(
        new TextDecoder().decode(await readBoundedBody(response, 4096)),
      );
      await verifyReceipt(r, {
        id: idText,
        pin,
        slot,
        bytes: count * PIECE_BYTES,
        start,
        expires,
        operator: hosts[slot].key,
      });
      receipts[slot] = r;
    });
    const readers = (role: "read" | "seed") =>
      slots.map((slot) => ({
        origin: hosts[slot].origin,
        key: hosts[slot].key,
        token: credentials[slot][role],
      })) as [ReadHost, ReadHost];
    const rendezvous = encode(random(32));
    const pickup: Pickup = {
      type: "pickup",
      rendezvous,
      version: 1,
      id: idText,
      pin,
      key: encode(key),
      hosts: readers("read"),
      receipts: [receipts[0], receipts[1]],
    };
    const helper: Helper = {
      type: "helper",
      rendezvous,
      version: 1,
      id: idText,
      pin,
      hosts: readers("seed"),
      stride,
      offset: 0,
      expires,
    };
    return { pickup, helper, helperPieces: volunteers.pieces };
  } catch (error) {
    await Promise.allSettled(
      slots
        .filter((slot) => reserved[slot])
        .map((slot) =>
          call(send, hosts[slot].origin, "/transfer/" + idText, {
            method: "DELETE",
            token: credentials[slot].write,
          }),
        ),
    );
    throw error;
  } finally {
    key.fill(0);
    signer.secretKey.fill(0);
  }
}
export async function loadIndex(
  inv: Invitation,
  send: Transport = direct,
  signal?: AbortSignal,
) {
  for (const host of inv.hosts) {
    try {
      const res = await call(send, host.origin, "/index/" + inv.id, {
        token: host.token,
        signal,
      });
      const index: PieceIndex = JSON.parse(
        new TextDecoder().decode(await readBoundedBody(res, 2 * 1024 * 1024)),
      );
      if (index.id !== inv.id) throw Error("Wrong transfer");
      const parsed = await verifyIndex(index, inv.pin);
      if (inv.type === "pickup") await verifyCustody(inv, index);
      else if (Date.now() >= inv.expires)
        throw Error("Helper assignment expired");
      return { index, ...parsed };
    } catch {
      signal?.throwIfAborted();
    }
  }
  throw Error("No verified unexpired index is available");
}
export interface PieceSource {
  name: string;
  has: (stripe: number, label: Label) => boolean;
  get: (
    stripe: number,
    label: Label,
    signal: AbortSignal,
  ) => Promise<Uint8Array<ArrayBuffer>>;
}
export interface Sink {
  /** Previous durable writes, bound to this manifest pin. */
  read?: (
    stripe: number,
    offset: number,
    length: number,
  ) => Promise<Uint8Array<ArrayBuffer> | undefined>;
  write: (
    stripe: number,
    offset: number,
    data: Uint8Array<ArrayBuffer>,
  ) => Promise<void>;
  complete?: (size: number) => Promise<void>;
}
export async function fetchPiece(
  host: ReadHost,
  id: string,
  stripe: number,
  label: Label,
  send: Transport,
  signal: AbortSignal,
) {
  const res = await call(
    send,
    host.origin,
    "/piece/" + id + "/" + stripe + "/" + label,
    { token: host.token, signal },
  );
  const bytes = await readBoundedBody(res, PIECE_BYTES);
  if (bytes.length !== PIECE_BYTES) throw Error("Interrupted piece");
  return bytes as Uint8Array<ArrayBuffer>;
}

/** Reserve disjoint pieces for one volunteer. Each operator sees a fresh, independent read capability. */
export async function reserveHelperPieces(
  inv: Helper,
  index: PieceIndex,
  capacity: number,
  send: Transport = direct,
  signal?: AbortSignal,
) {
  if (!Number.isSafeInteger(capacity) || capacity < 0 || inv.id !== index.id)
    throw Error("Invalid volunteer capacity");
  const plan = index.helperPlan;
  if (plan && (plan.stride !== inv.stride || plan.offset !== inv.offset))
    throw Error("Volunteer invitation does not match the signed plan");
  const sessions = inv.hosts.map((host) => ({
    host: { ...host, token: encode(random(32)) },
    stripes: [] as number[],
    attempted: false,
  }));
  const release = async () => {
    await Promise.allSettled(
      sessions
        .filter((s) => s.attempted)
        .map(({ host }) =>
          call(send, host.origin, "/helpers/" + inv.id, {
            method: "DELETE",
            token: host.token,
            signal: AbortSignal.timeout(5000),
          }),
        ),
    );
  };
  const wanted = Math.min(capacity, plan?.pieces ?? 0);
  if (!wanted || !plan) return { sessions, release };
  const limits = slots.map((slot) => helperSlotLimit(plan, slot));
  async function claim(slot: 0 | 1, total: number) {
    const session = sessions[slot];
    if (total <= session.stripes.length) return;
    session.attempted = true;
    const response = await call(
      send,
      session.host.origin,
      "/helpers/" + inv.id,
      {
        method: "PUT",
        token: inv.hosts[slot].token,
        signal,
        data: JSON.stringify({
          pieces: total,
          commitment: await commit(session.host.token),
        }),
      },
    );
    const stripes: number[] = JSON.parse(
      new TextDecoder().decode(
        await readBoundedBody(response, 8 + 8 * index.count),
      ),
    );
    if (
      !Array.isArray(stripes) ||
      stripes.length > total ||
      new Set(stripes).size !== stripes.length ||
      stripes.some(
        (n) =>
          !Number.isSafeInteger(n) ||
          n < 0 ||
          n >= index.count ||
          n % 2 !== slot ||
          n % inv.stride !== inv.offset,
      )
    )
      throw Error("Invalid volunteer allocation");
    session.stripes = stripes;
  }
  try {
    const first = Math.min(
      limits[0],
      Math.max(Math.ceil(wanted / 2), wanted - limits[1]),
    );
    const requests = await Promise.allSettled([
      claim(0, first),
      claim(1, wanted - first),
    ]);
    for (const result of requests)
      if (result.status === "rejected") throw result.reason;
    // Another volunteer may already hold every available piece at one of the two stores.
    for (const slot of slots) {
      const total = Math.min(
        limits[slot],
        wanted - sessions[1 - slot].stripes.length,
      );
      if (total > (slot === 0 ? first : wanted - first))
        await claim(slot, total);
    }
    return { sessions, release };
  } catch (e) {
    await release();
    throw e;
  }
}

export async function pickup(
  inv: Pickup,
  sink: Sink,
  options: {
    send?: Transport;
    helpers?: PieceSource[];
    /** Start discovery after validating the signed index and both custody receipts. */
    discoverHelpers?: (index: PieceIndex) => Promise<PieceSource[]>;
    signal?: AbortSignal;
    slots?: number;
    timeoutMs?: number;
    downloadBytesPerSecond?: number;
    waiting?: (stripe: number) => void;
    retryMs?: number;
    retries?: number;
    progress?: (
      bytes: number,
      sourceBytes: Readonly<Record<string, number>>,
    ) => void;
  } = {},
) {
  const send = options.send ?? direct,
    signal = options.signal ?? new AbortController().signal;
  const width = options.slots ?? 3;
  const readPiece = pieceQueue(width, options.downloadBytesPerSecond);
  const { index, layout, leaves } = await loadIndex(inv, send, signal);
  const discovered = (await options.discoverHelpers?.(index)) ?? [];
  const module = await cryptoModule(),
    key = decode(inv.key, 32),
    id = decode(inv.id, 16);
  const meta = openMetadata(module, key, id, index),
    salt = decode(meta.salt, 32);
  const plainLeaves = new Uint8Array(index.count * 64);
  const sources: PieceSource[] = [
    ...(options.helpers ?? []),
    ...discovered,
    ...slots.map((slot) => ({
      name: "operator-" + slot,
      has: (stripe: number, label: Label) =>
        placement(layout, stripe, slot) === label,
      get: (stripe: number, label: Label, s: AbortSignal) =>
        fetchPiece(inv.hosts[slot], inv.id, stripe, label, send, s),
    })),
  ];
  const sourceBytes: Record<string, number> = {};
  let finished = 0,
    resumedBytes = 0;
  try {
    await parallel(index.count, width, async (stripe) => {
      const offset = stripe * CLEAR_BYTES,
        size = Math.min(CLEAR_BYTES, meta.size - offset);
      let clear = await sink.read?.(stripe, offset, size);
      if (clear) {
        if (clear.length !== size) clear = undefined;
        else {
          const reconstructed = sealStripe(module, key, id, stripe, clear);
          for (const label of [0, 1] as const) {
            if (
              encode(await digest(reconstructed[label])) !==
              pieceDigest(leaves, stripe, label)
            ) {
              clear = undefined;
              break;
            }
          }
        }
      }
      if (clear) resumedBytes += clear.length;
      if (!clear) {
        const parts = new Map<Label, Uint8Array<ArrayBuffer>>();
        for (let attempt = 0; parts.size < 2; attempt++) {
          signal.throwIfAborted();
          if (Date.now() >= inv.receipts[0].expires)
            throw Error("Transfer expired");
          const available = (l: Label) =>
            sources.filter((s) => s.has(stripe, l));
          // Prefer real data on healthy paths. Parity is useful when a data label disappears.
          const groups: Label[][] = [[0, 1], [2]];
          for (const group of groups) {
            const labels = rarestFirst(
              group.filter((l) => !parts.has(l)),
              (l) => available(l).length,
            );
            await Promise.all(
              labels.slice(0, 2 - parts.size).map(async (label) => {
                for (const source of available(label)) {
                  try {
                    const data = await readPiece(PIECE_BYTES, signal, () =>
                      source.get(
                        stripe,
                        label,
                        AbortSignal.any([
                          signal,
                          AbortSignal.timeout(options.timeoutMs ?? 30000),
                        ]),
                      ),
                    );
                    if (
                      data.length !== PIECE_BYTES ||
                      encode(await digest(data)) !==
                        pieceDigest(leaves, stripe, label)
                    )
                      throw Error("Piece verification failed");
                    parts.set(label, data);
                    sourceBytes[source.name] =
                      (sourceBytes[source.name] ?? 0) + data.length;
                    break;
                  } catch {
                    signal.throwIfAborted();
                  }
                }
              }),
            );
            if (parts.size >= 2) break;
          }
          if (parts.size < 2) {
            options.waiting?.(stripe);
            if (attempt >= (options.retries ?? 3))
              throw Error("Waiting for complementary verified pieces");
            await new Promise<void>((resolve) =>
              setTimeout(resolve, options.retryMs ?? 500),
            );
          }
        }
        clear = openStripe(module, key, id, stripe, parts, size);
        await sink.write(stripe, offset, clear);
      }
      if (clear.length !== size) throw Error("Incorrect stored stripe length");
      plainLeaves.set(await clearLeaf(salt, stripe, clear), stripe * 64);
      finished += size;
      options.progress?.(finished, sourceBytes);
    });
    if ((await root(plainLeaves)) !== meta.root)
      throw Error("Plaintext root mismatch");
    await sink.complete?.(meta.size);
    return {
      name: meta.name,
      size: meta.size,
      root: meta.root,
      sourceBytes,
      resumedBytes,
    };
  } finally {
    key.fill(0);
  }
}
