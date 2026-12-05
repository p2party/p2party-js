/**
 * The coordinator's door admissions. The room has one sponsor, so they run
 * one at a time; each door has its own small queue (the words-and-PIN door
 * this browser holds, each member that forwards arrivals at it, the link's
 * door), and the queues take turns, so a door kept busy turns no other
 * door's guests away.
 *
 * An admission that ends without a valid answer charges its door: the
 * arrival, or the holder that forwards it, held the room's one admission
 * up. A queue run with a penalty then takes nothing for a while.
 */

/** The arrival was offered a link and gave no valid answer. */
export class DoorUnanswered extends Error {
  override name = "DoorUnanswered";
  constructor(options?: { cause?: unknown }) {
    super("The arrival gave no valid answer.", options);
  }
}

/** An admission that ended this way held the room up: it is charged. */
export const admissionCharged = (cause: unknown) =>
  cause instanceof DoorUnanswered ||
  (cause as { name?: unknown } | null)?.name === "TimeoutError";

type Lane = {
  /** Admissions queued or running. */
  count: number;
  waiting: (() => Promise<void>)[];
  /** No admission before this time. */
  until: number;
};

export class AdmissionLanes {
  private readonly lanes = new Map<string, Lane>();
  private running = false;
  private last?: string;
  constructor(
    private readonly perLane = 2,
    private readonly penaltyMs = 60_000,
    private readonly now: () => number = Date.now,
  ) {}
  /** A queue that waits out a penalty now. */
  penalized(name: string) {
    return (this.lanes.get(name)?.until ?? 0) > this.now();
  }
  /**
   * Run one admission on a door's queue, in turn with the other doors.
   * With `penalty`, an admission that is charged (admissionCharged) stops
   * this queue for the penalty's time.
   */
  run<T>(name: string, task: () => Promise<T>, penalty = false): Promise<T> {
    let lane = this.lanes.get(name);
    if (lane && lane.until > this.now())
      return Promise.reject(
        Error("This door waits: its last arrival gave no answer."),
      );
    if (lane && lane.count >= this.perLane)
      return Promise.reject(Error("The room is busy admitting others."));
    if (!lane)
      this.lanes.set(name, (lane = { count: 0, waiting: [], until: 0 }));
    const queue = lane;
    queue.count++;
    return new Promise<T>((resolve, reject) => {
      queue.waiting.push(async () => {
        try {
          resolve(await task());
        } catch (cause) {
          if (penalty && admissionCharged(cause))
            queue.until = this.now() + this.penaltyMs;
          reject(cause);
        } finally {
          queue.count--;
        }
      });
      this.next();
    });
  }
  /** Start the next queue's first admission, after the one served last. */
  private next() {
    if (this.running) return;
    const names = [...this.lanes.keys()];
    const start = this.last === undefined ? 0 : names.indexOf(this.last) + 1;
    for (let i = 0; i < names.length; i++) {
      const name = names[(start + i) % names.length]!;
      const lane = this.lanes.get(name)!;
      const task = lane.waiting.shift();
      if (!task) continue;
      this.running = true;
      this.last = name;
      void task().finally(() => {
        this.running = false;
        this.prune();
        this.next();
      });
      return;
    }
  }
  /** Forget queues with nothing queued and no penalty. */
  private prune() {
    const now = this.now();
    for (const [name, lane] of this.lanes)
      if (!lane.count && lane.until <= now && name !== this.last)
        this.lanes.delete(name);
  }
}
