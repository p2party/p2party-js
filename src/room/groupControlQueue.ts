/**
 * Bounded holding areas for envelope control records.
 *
 * A link's reader hands control records to a per-link queue so that reading
 * one record never waits on sending another (two members answering each
 * other would otherwise stall both readers under flow control). The queue is
 * bounded: once a link has `cap` records waiting, the reader waits for them
 * before taking more, which keeps the link's own flow control in charge.
 *
 * Records from a peer whose admission is still being certified are held per
 * peer until the roster names it, with a small cap and an expiry, and are
 * dropped once that admission is no longer pending.
 */

export const CONTROL_QUEUE_CAP = 32;
export const CONTROL_QUEUE_WAIT_MS = 15_000;
export const EARLY_RECORDS_PER_PEER = 8;
export const EARLY_RECORDS_MS = 30_000;

type Queue = { tail: Promise<void>; pending: number };

export class ControlQueue<K> {
  private readonly queues = new Map<K, Queue>();
  constructor(
    private readonly cap = CONTROL_QUEUE_CAP,
    private readonly waitMs = CONTROL_QUEUE_WAIT_MS,
  ) {}
  private queue(key: K): Queue {
    let q = this.queues.get(key);
    if (!q) this.queues.set(key, (q = { tail: Promise.resolve(), pending: 0 }));
    return q;
  }
  /** Run `task` after the key's earlier tasks. Resolves at once while fewer
   * than `cap` tasks wait; otherwise once the backlog has drained. Resolves
   * false when it did not drain in time: the caller should drop the link. */
  async push(key: K, task: () => Promise<void>): Promise<boolean> {
    let q = this.queue(key);
    if (q.pending >= this.cap) {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const drained = await Promise.race([
        q.tail.then(() => true),
        new Promise<boolean>((done) => {
          timer = setTimeout(() => done(false), this.waitMs);
        }),
      ]);
      clearTimeout(timer);
      if (!drained) return false;
      q = this.queue(key);
    }
    q.pending++;
    const queue = q;
    queue.tail = queue.tail
      .then(task)
      .catch(() => {})
      .finally(() => {
        queue.pending--;
        if (!queue.pending && this.queues.get(key) === queue)
          this.queues.delete(key);
      });
    return true;
  }
  pending(key: K) {
    return this.queues.get(key)?.pending ?? 0;
  }
}

type Held<V> = { value: V; at: number };

export class EarlyRecords<K, V> {
  private readonly held = new Map<K, Held<V>[]>();
  constructor(
    private readonly perPeer = EARLY_RECORDS_PER_PEER,
    private readonly ttlMs = EARLY_RECORDS_MS,
    private readonly now = () => Date.now(),
  ) {}
  /** Keep a record only while the peer's admission is pending, up to
   * `perPeer` records per peer. A full peer keeps its oldest records: they
   * carry its first prekeys and certificate. */
  hold(peer: K, value: V, pending: boolean): boolean {
    this.expire();
    if (!pending) return false;
    const list = this.held.get(peer) ?? [];
    if (list.length >= this.perPeer) return false;
    list.push({ value, at: this.now() });
    this.held.set(peer, list);
    return true;
  }
  /** The records of peers the roster now names, oldest first per peer. Peers
   * whose admission is no longer pending lose theirs. */
  take(
    isMember: (peer: K) => boolean,
    isPending: (peer: K) => boolean,
  ): [K, V][] {
    this.expire();
    const ready: [K, V][] = [];
    for (const [peer, list] of this.held) {
      if (isMember(peer)) {
        for (const { value } of list) ready.push([peer, value]);
        this.held.delete(peer);
      } else if (!isPending(peer)) this.held.delete(peer);
    }
    return ready;
  }
  drop(peer: K) {
    this.held.delete(peer);
  }
  count(peer: K) {
    this.expire();
    return this.held.get(peer)?.length ?? 0;
  }
  private expire() {
    const now = this.now();
    for (const [peer, list] of this.held) {
      const kept = list.filter(({ at }) => now - at < this.ttlMs);
      if (kept.length) this.held.set(peer, kept);
      else this.held.delete(peer);
    }
  }
}
