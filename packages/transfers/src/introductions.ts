import { until } from "@p2party/rooms";
import {
  readBoundedBody,
  relayElapsedMs,
  type TurnCredentials,
} from "@p2party/net";
import { swarmPeer, type PieceCache } from "./browser";
import { call, type PieceSource, type Transport } from "./client";
import {
  mintTicket,
  openIntroduction,
  sealIntroduction,
  type TicketPolicy,
} from "./routing";
import { commit, decode, encode, random, type Invitation } from "./wire";

interface TurnLease {
  credentials: TurnCredentials;
  renewAt: number;
  release(): Promise<void>;
}
export interface IntroductionOptions {
  /** Supply net.relayLeasePool for the TURN operators this person explicitly authorized. */
  turn?: { acquire(signal: AbortSignal): Promise<TurnLease> };
  policy: TicketPolicy;
  admission: string;
  send: Transport;
  issue?: Transport;
  signal: AbortSignal;
  lookupUrls?: string[];
  relayServers?: RTCIceServer[];
  relayOnly?: boolean;
  pollMs?: number;
}
type Peer = ReturnType<typeof swarmPeer>;
export function swarmIntroductions(
  inv: Invitation,
  count: number,
  opts: IntroductionOptions,
  cache?: PieceCache,
) {
  const ctrl = new AbortController(),
    signal = AbortSignal.any([opts.signal, ctrl.signal]),
    peers = new Set<Peer>();
  const ready: Peer[] = [];
  const address = (name: string) =>
    commit(["p2party/swarm/box/1", inv.rendezvous, name]);
  async function post(name: string, message: unknown) {
    const box = await address(name),
      ticket = await mintTicket(
        opts.policy,
        opts.admission,
        opts.issue,
        signal,
      );
    await call(opts.send, opts.policy.origin, "/box/" + box, {
      method: "POST",
      token: ticket,
      signal,
      data: await sealIntroduction(inv.rendezvous, box, message),
    });
  }
  async function read(name: string, after: number) {
    const box = await address(name),
      res = await call(
        opts.send,
        opts.policy.origin,
        "/box/" + box + "?after=" + after,
        { signal },
      );
    const rows: { seq: number; value: string }[] = JSON.parse(
      new TextDecoder().decode(await readBoundedBody(res, 2 * 1024 * 1024)),
    );
    const found = [];
    for (const entry of rows) {
      try {
        found.push({
          seq: entry.seq,
          value: await openIntroduction(
            inv.rendezvous,
            box,
            decode(entry.value),
          ),
        });
      } catch {
        // A forged or obsolete mailbox entry cannot join the swarm.
      }
    }
    return found;
  }
  const pause = () =>
    until(new Promise<void>((r) => setTimeout(r, opts.pollMs ?? 750)), signal);
  const localId = encode(random(16));
  const connections = new Map<string, Peer>(),
    attached = new Set<string>();
  let totalSent = 0;
  async function attach(
    id: string,
    offer?: RTCSessionDescriptionInit,
  ): Promise<void> {
    const attempt = AbortSignal.any([signal, AbortSignal.timeout(45000)]);
    const lease = await opts.turn?.acquire(attempt);
    const servers = lease
      ? [
          {
            urls: lease.credentials.urls,
            username: lease.credentials.username,
            credential: lease.credentials.credential,
          },
        ]
      : opts.relayServers;
    let peer: Peer;
    try {
      attempt.throwIfAborted();
      peer = swarmPeer(count, cache, {
        useStun: !!opts.lookupUrls?.length,
        lookupUrls: opts.lookupUrls,
        relayServers: servers,
        allowRelay: !!servers?.length,
        relayOnly: opts.relayOnly,
      });
    } catch (error) {
      await lease?.release().catch(() => {});
      throw error;
    }
    peers.add(peer);
    let renewal: ReturnType<typeof setTimeout> | undefined;
    peer.signal.addEventListener(
      "abort",
      () => {
        clearTimeout(renewal);
        peers.delete(peer);
        const i = ready.indexOf(peer);
        if (i >= 0) ready.splice(i, 1);
        totalSent += peer.servedBytes();
        if (connections.get(id) === peer) {
          connections.delete(id);
          attached.delete(id);
        }
        void lease?.release().catch(() => {});
      },
      { once: true },
    );
    try {
      if (offer) {
        if (typeof offer.sdp !== "string" || offer.type !== "offer")
          throw Error("Invalid offer");
        await peer.link.remote(
          { type: "offer", sdp: offer.sdp },
          "offer",
          attempt,
        );
        await post(
          "answer/" + id,
          await peer.link.local("answer", attempt, 8000),
        );
      } else {
        const reply = encode(random(16));
        await post("offer/" + id, {
          reply,
          offer: await peer.link.local("offer", attempt, 8000),
        });
        for (;;) {
          attempt.throwIfAborted();
          const answers = await read("answer/" + reply, 0);
          if (answers.length) {
            await peer.link.remote(answers[0].value, "answer", attempt);
            break;
          }
          await pause();
        }
      }
      await until(peer.ready, attempt);
      const previous = connections.get(id);
      connections.set(id, peer);
      ready.push(peer);
      previous?.close();
      if (lease && !cache) {
        const renew = () => {
          if (!signal.aborted && !peer.signal.aborted)
            void attach(id).catch(() => {
              if (!signal.aborted && !peer.signal.aborted)
                renewal = setTimeout(renew, 1500);
            });
        };
        renewal = setTimeout(
          renew,
          Math.max(1, lease.renewAt - relayElapsedMs()),
        );
      }
    } catch (e) {
      peer.close();
      peers.delete(peer);
      throw e;
    }
  }
  const started = (async () => {
    let cursor = 0,
      lastAnnounce = 0;
    while (!signal.aborted) {
      try {
        if (cache && Date.now() - lastAnnounce > 30000) {
          await post("helpers", { id: localId });
          lastAnnounce = Date.now();
        }
        const rows = await read(cache ? "offer/" + localId : "helpers", cursor);
        for (const row of rows) {
          cursor = Math.max(cursor, row.seq);
          const id = cache ? row.value?.reply : row.value?.id;
          if (
            typeof id !== "string" ||
            !/^[A-Za-z0-9_-]{22}$/.test(id) ||
            attached.has(id) ||
            peers.size >= 8
          )
            continue;
          attached.add(id);
          void attach(id, cache ? row.value?.offer : undefined).catch(() =>
            attached.delete(id),
          );
        }
      } catch {
        signal.throwIfAborted();
      }
      await pause();
    }
  })();
  void started.catch(() => {});
  const source: PieceSource = {
    name: "browser",
    has: (s, l) => ready.some((p) => p.source.has(s, l)),
    async get(s, l, signal) {
      for (const peer of [...ready]) {
        if (!peer.source.has(s, l)) continue;
        try {
          return await peer.source.get(s, l, signal);
        } catch {
          signal.throwIfAborted();
        }
      }
      throw Error("No connected browser holds this piece");
    },
  };
  return {
    peers: ready,
    source,
    servedBytes: () =>
      totalSent + ready.reduce((n, p) => n + p.servedBytes(), 0),
    started,
    async waitForPeer(ms = 15000) {
      const limit = AbortSignal.any([signal, AbortSignal.timeout(ms)]);
      while (!ready.length) {
        await until(Promise.race([pause(), started]), limit);
        limit.throwIfAborted();
      }
      return ready[0];
    },
    close() {
      ctrl.abort();
      for (const p of peers) p.close();
    },
  };
}
