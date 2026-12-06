/**
 * No dead ends, and no wording: every failure a room reports is a stable
 * code, and every step it reports is a code, for the page to word; no
 * internal error's text reaches a page; attempts that can succeed are made
 * again, and a final problem says so.
 */
import { wasmBinary } from "./support/environment";
import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import * as envelopes from "../src/groupEnvelopes";
import {
  CONNECTION_PROBLEMS,
  DoorAbsent,
  DoorCoordinatorUnproven,
  DoorNotCurrent,
  DoorPinRefused,
  DoorSquatted,
  IntroductionError,
  LinkTooOld,
  AdmissionEnded,
  problemOf,
  retryHelps,
  ROOM_STEP_CODES,
  type RoomStepReport,
} from "../src/connectionProblems";
import { DoorKnockEnded } from "../src/doorSignaling";
import { DoorSuiteUnknown } from "../src/rollingGroupRecords";
import {
  admitThroughCarrier,
  enterThroughDoor,
  serveKnock,
  type DoorInstance,
} from "../src/doorAdmission";
import { DoorRefusals } from "../src/doorSession";
import type { DoorSignaling } from "../src/doorSignaling";
import { knockPair } from "./support/doorFakes";
import { noSeat, Room } from "./support/doorRoom";

const dir = new URL("../src/", import.meta.url);
const sources = Object.fromEntries(
  readdirSync(dir)
    .filter((f) => f.endsWith(".ts"))
    .map((f) => [f, readFileSync(new URL(f, dir), "utf8")]),
);

/** What a page reads from a failure: its code and whether to try again. */
const described = (error: unknown) => {
  const problem = problemOf(error);
  return { problem, retry: retryHelps(problem) };
};

describe("failures have stable codes and no wording", () => {
  test("an internal error's text never becomes the code", () => {
    // What a phone showed verbatim on 5 December 2026.
    const internal = Object.assign(
      Error(
        "blindRendezvousPrototype: two separately keyed stores must be reachable",
      ),
      { name: "PrototypeConfigError" },
    );
    expect(described(internal)).toEqual({
      problem: "introduction",
      retry: true,
    });
    for (const error of [
      internal,
      Error("webrtcProvider: data channel closed"),
      new TypeError("undefined is not a function"),
      "a string",
      undefined,
    ])
      expect(CONNECTION_PROBLEMS).toContain(problemOf(error));
    expect(problemOf(new DOMException("late", "TimeoutError"))).toBe("slow");
    expect(problemOf(Error("anything else"))).toBe("failed");
  });

  test("each door failure has its code, and says whether another try can help", () => {
    const cases: [IntroductionError, string, boolean][] = [
      [new DoorAbsent(), "door-absent", true],
      [new DoorPinRefused(), "door-pin", false],
      [new DoorSquatted(), "door-squatted", false],
      [new DoorCoordinatorUnproven(), "door-unproven", false],
      [new DoorNotCurrent(), "door-stale", false],
      [new LinkTooOld(), "link-too-old", false],
      [new AdmissionEnded("link", Error("closed")), "link", true],
      [new AdmissionEnded("retired"), "retired", false],
      [new AdmissionEnded("introduction-ended"), "introduction-ended", true],
      [new IntroductionError("direct"), "direct", true],
      [new IntroductionError("slow"), "slow", true],
    ];
    for (const [error, problem, retry] of cases) {
      expect(described(error)).toEqual({
        problem: problem as "direct",
        retry,
      });
      expect(error.problem).toBe(problem as "direct");
      // A developer reads the code in the message; a page never shows it.
      expect(error.message).toBe(`p2party room: ${problem}`);
    }
    // The final problems: another attempt cannot fix them.
    expect(
      CONNECTION_PROBLEMS.filter((problem) => !retryHelps(problem)),
    ).toEqual([
      "door-pin",
      "door-squatted",
      "door-unproven",
      "door-stale",
      "link-too-old",
      "retired",
      "expired",
      "door-suite",
    ]);
  });

  test("the room hands a page codes, never words", () => {
    const transport = sources["dynamicGroupTransport.ts"];
    // The transport's only way to tell the page: a code.
    expect(transport).toContain(
      "const error = (problem: ConnectionProblem) => options.onError?.(problem);",
    );
    expect(transport.split("options.onError").length - 1).toBe(1);
    const told = [
      ...transport.matchAll(/\n\s+(?:[^\n]*=> )?error\(([^;]*)\);/gu),
    ].map((m) => m[1]);
    expect(told.length).toBeGreaterThan(5);
    for (const argument of told)
      expect(argument).toMatch(
        /^(?:"[a-z-]+"|admissionRefusal \? problemOf\(admissionRefusal\) : "link")\)?$/u,
      );
    // Every code the transport names exists.
    for (const [, code] of transport.matchAll(/\n\s+error\("([a-z-]+)"\)/gu))
      expect(CONNECTION_PROBLEMS).toContain(code as "link");
    expect(transport).not.toContain("cause.message");
    // An introduction reports codes the same way.
    const introduction = sources["groupIntroduction.ts"];
    expect(introduction).toContain("options.onStep?.({ problem });");
    expect(introduction).not.toMatch(/onStep\?\.\([^;]*\.message/u);
    // Every step code a module reports exists.
    for (const [file, source] of Object.entries(sources))
      for (const [, code] of source.matchAll(/\bcode: "([a-z-]+)"/gu))
        expect([file, ROOM_STEP_CODES]).toEqual([
          file,
          expect.arrayContaining([code as "done"]),
        ]);
  });
});

describe("no dead ends at the door", () => {
  const origin = "https://door.test";
  const instances: DoorInstance[] = [
    {
      origin,
      operator: { key: "ed25519.door", name: "door" },
      roles: { signal: { url: "wss://door.test/ws" } },
    },
  ];
  /** A door socket whose every knock reaches this room's holder. */
  function sockets(room: Room, knocks: { count: number }) {
    return async () =>
      ({
        loginKey: crypto.getRandomValues(new Uint8Array(32)),
        knock(locator: string) {
          knocks.count++;
          const pair = knockPair(locator);
          void serveKnock(
            pair.holder,
            {
              loginKey: crypto.getRandomValues(new Uint8Array(32)),
            } as unknown as DoorSignaling,
            {
              wasmBinary,
              origin,
              pin: room.words.pin,
              anchor: room.view.anchor,
              door: room.view.door!,
              doorKey: room.doorKey,
              coordinator: () => room.host(),
              refusals: new DoorRefusals(),
              admit: (request, carrier, knockId, signal) =>
                admitThroughCarrier(carrier, request, {
                  group: room.group,
                  module: envelopes,
                  anchor: room.view.anchor,
                  coordinator: room.view.host,
                  signer: room.founder.signer,
                  knockId,
                  door: room.view.door!.epoch,
                  proof: room.proof,
                  wasmBinary,
                  signal,
                }),
            },
          );
          return pair.arrival;
        },
        disconnect() {},
      }) as unknown as DoorSignaling;
  }
  const enter = (
    room: Room,
    arrival: Awaited<ReturnType<Room["arrival"]>>,
    knocks: { count: number },
    steps: [string, RoomStepReport | undefined][],
  ) =>
    enterThroughDoor({
      wasmBinary,
      name: room.words.name,
      pin: room.words.words,
      instances,
      group: async () => arrival.group,
      seatFor: noSeat,
      connect: sockets(room, knocks),
      signal: AbortSignal.timeout(30_000),
      patienceMs: 20_000,
      retryMs: 1,
      busyMs: 1,
      onStep: (step, report) => steps.push([step, report]),
    });

  test("an admission that fails is made again, and the page is told it is retrying", async () => {
    const room = await Room.create();
    const arrival = await room.arrival("Arrival");
    // The room cannot admit the first time: it has no quorum online.
    const accept = room.group.acceptAnswer;
    let failures = 0;
    room.group.acceptAnswer = async (...args) => {
      if (failures++ === 0) throw Error("internal: no quorum reachable");
      return accept(...args);
    };
    const knocks = { count: 0 };
    const steps: [string, RoomStepReport | undefined][] = [];
    const entry = await enter(room, arrival, knocks, steps);
    expect(entry.origin).toBe(origin);
    expect(knocks.count).toBe(2);
    expect(room.view.members.length).toBe(2);
    const retrying = steps.filter(([step]) => step === "retrying");
    expect(retrying.length).toBe(1);
    // A code, not the error that caused it.
    expect(retrying[0][1]).toEqual({ problem: "introduction-ended" });
    expect(JSON.stringify(retrying)).not.toContain("quorum");
  }, 30_000);

  test("a problem another try cannot fix ends the entry at once, with its code", async () => {
    const room = await Room.create();
    const arrival = await room.arrival("Arrival");
    // The room shows a door record under another key than the hello's.
    const real = room.door.bind(room);
    void real;
    room.fresh = async () => [];
    const knocks = { count: 0 };
    const steps: [string, RoomStepReport | undefined][] = [];
    const failed = enter(room, arrival, knocks, steps);
    await expect(failed).rejects.toBeInstanceOf(IntroductionError);
    const error = await failed.catch((e: unknown) => e);
    expect(described(error)).toEqual({ problem: "door-stale", retry: false });
    expect(knocks.count).toBe(1);
    expect(steps.some(([step]) => step === "retrying")).toBe(false);
  }, 30_000);

  test("no module words what a page shows", () => {
    expect(described(new DoorSuiteUnknown())).toEqual({
      problem: "door-suite",
      retry: false,
    });
    expect(
      (
        ["absent", "refused", "busy", "busy-server", "done", "gone"] as const
      ).map((reason) => new DoorKnockEnded(reason).code),
    ).toEqual(["absent", "refused", "busy", "busy", "done", "interrupted"]);
    // A step or a failure reaches a page as a code: no module passes a
    // sentence to onStep, onProgress or onError.
    for (const [file, source] of Object.entries(sources))
      for (const [call] of source.matchAll(
        /\bon(?:Step|Progress|Error)\?\.\([^;]*?["`][A-Z][^"`]*["`]/gu,
      ))
        throw new Error(`${file} words a step itself: ${call}`);
    // And no wording table is left in the rooms.
    for (const [file, source] of Object.entries(sources))
      expect([file, source]).not.toEqual([
        file,
        expect.stringMatching(/connectionProblemWords|roomStepWords/u),
      ]);
  });
});

test("an admission that ends says so by name, with why", () => {
  const closed = Error("The link ran through an operator's relay.");
  const ended = new AdmissionEnded("link", closed);
  expect(ended.name).toBe("AdmissionEnded");
  expect(ended.cause).toBe(closed);
  expect(ended).toBeInstanceOf(IntroductionError);
  expect(problemOf(ended)).toBe("link");
});
