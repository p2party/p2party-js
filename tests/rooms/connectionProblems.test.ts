/**
 * No dead ends, and no internal text: every failure a room shows has a
 * stable code with plain wording in one module, attempts that can succeed
 * are made again, and a final problem says so.
 */
import { wasmBinary } from "./support/environment";
import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import * as sdk from "../../src/entries/session";
import * as envelopes from "../../src/rooms/groupEnvelopes";
import {
  connectionProblemWords,
  describeProblem,
  DoorAbsent,
  DoorCoordinatorUnproven,
  DoorNotCurrent,
  DoorPinRefused,
  DoorSquatted,
  IntroductionError,
  LinkTooOld,
  AdmissionEnded,
  problemOf,
  roomStepWords,
} from "../../src/rooms/connectionProblems";
import { DoorKnockEnded } from "../../src/rooms/doorSignaling";
import { DoorSuiteUnknown } from "../../src/rooms/rollingGroupRecords";
import {
  admitThroughCarrier,
  enterThroughDoor,
  serveKnock,
  type DoorInstance,
} from "../../src/rooms/doorAdmission";
import { DoorRefusals } from "../../src/rooms/doorSession";
import type { DoorSignaling } from "../../src/rooms/doorSignaling";
import { knockPair } from "./support/doorFakes";
import { noSeat, Room } from "./support/doorRoom";

const dir = new URL("../../src/rooms/", import.meta.url);
const sources = Object.fromEntries(
  readdirSync(dir)
    .filter((f) => f.endsWith(".ts"))
    .map((f) => [f, readFileSync(new URL(f, dir), "utf8")]),
);

describe("failures have stable codes and plain wording", () => {
  test("an internal error's text never becomes the message", () => {
    // What a phone showed verbatim on 5 December 2026.
    const internal = Object.assign(
      Error(
        "blindRendezvousPrototype: two separately keyed stores must be reachable",
      ),
      { name: "PrototypeConfigError" },
    );
    expect(describeProblem(internal)).toEqual({
      problem: "introduction",
      message: connectionProblemWords.introduction,
      retry: true,
    });
    for (const error of [
      internal,
      Error("webrtcProvider: data channel closed"),
      new TypeError("undefined is not a function"),
      "a string",
      undefined,
    ]) {
      const { message } = describeProblem(error);
      expect(Object.values<string>(connectionProblemWords)).toContain(message);
      expect(message).not.toMatch(/blindRendezvous|webrtcProvider|undefined/u);
    }
    expect(problemOf(new DOMException("late", "TimeoutError"))).toBe("slow");
    expect(problemOf(Error("anything else"))).toBe("failed");
  });

  test("each door failure has its code, and says whether another try can help", () => {
    const cases: [Error, string, boolean][] = [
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
      const words: string = connectionProblemWords[problem as "direct"];
      expect(describeProblem(error)).toEqual({
        problem: problem as "direct",
        message: words as never,
        retry,
      });
      expect(error.message).toBe(words);
    }
    expect(connectionProblemWords["link-too-old"]).toBe(
      "This link is too old for this room. Ask for a new link.",
    );
  });

  test("the room hands a page codes from the one table, never an error's own text", () => {
    const transport = sources["dynamicGroupTransport.ts"];
    // The transport's only way to tell the page: a code, worded there.
    expect(transport).toContain(
      "options.onError?.(connectionProblemWords[problem], problem);",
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
    // An introduction's failure reaches its page the same way.
    const introduction = sources["groupIntroduction.ts"];
    expect(introduction).toContain(
      "options.onStep?.(connectionProblemWords[problem], problem);",
    );
    expect(introduction).not.toMatch(/onStep\?\.\([^;]*\.message/u);
    // Every code the transport names exists.
    for (const [, code] of transport.matchAll(/\n\s+error\("([a-z-]+)"\)/gu))
      expect(Object.keys(connectionProblemWords)).toContain(code);
    expect(transport).not.toContain("cause.message");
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
              sdk,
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
    steps: [string, string | undefined][],
  ) =>
    enterThroughDoor({
      sdk,
      module: envelopes,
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
      onStep: (step, detail) => steps.push([step, detail]),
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
    const steps: [string, string | undefined][] = [];
    const entry = await enter(room, arrival, knocks, steps);
    expect(entry.origin).toBe(origin);
    expect(knocks.count).toBe(2);
    expect(room.view.members.length).toBe(2);
    const retrying = steps.filter(([step]) => step === "retrying");
    expect(retrying.length).toBe(1);
    // Plain wording from the table, not the error that caused it.
    expect(Object.values<string>(connectionProblemWords)).toContain(
      retrying[0][1]!,
    );
    expect(retrying[0][1]).not.toContain("quorum");
  }, 30_000);

  test("a problem another try cannot fix ends the entry at once, with its code", async () => {
    const room = await Room.create();
    const arrival = await room.arrival("Arrival");
    // The room shows a door record under another key than the hello's.
    const real = room.door.bind(room);
    void real;
    room.fresh = async () => [];
    const knocks = { count: 0 };
    const steps: [string, string | undefined][] = [];
    const failed = enter(room, arrival, knocks, steps);
    await expect(failed).rejects.toBeInstanceOf(IntroductionError);
    const error = await failed.catch((e: unknown) => e);
    expect(describeProblem(error)).toEqual({
      problem: "door-stale",
      message: connectionProblemWords["door-stale"],
      retry: false,
    });
    expect(knocks.count).toBe(1);
    expect(steps.some(([step]) => step === "retrying")).toBe(false);
  }, 30_000);

  test("no phrase a page shows names the mechanism", () => {
    const mechanism = /door|coordinator|operator|stun|turn/iu;
    const shown = [
      ...Object.values(connectionProblemWords),
      ...Object.values(roomStepWords),
      ...[
        new DoorAbsent(),
        new DoorPinRefused(),
        new DoorSquatted(),
        new DoorCoordinatorUnproven(),
        new DoorNotCurrent(),
        new LinkTooOld(),
        new AdmissionEnded("link"),
        new AdmissionEnded("retired"),
        new AdmissionEnded("introduction-ended"),
        new DoorSuiteUnknown(),
        Error("door operator coordinator STUN TURN"),
      ].map((error) => describeProblem(error).message),
      ...(
        ["absent", "refused", "busy", "busy-server", "done", "gone"] as const
      ).map((reason) => new DoorKnockEnded(reason).message),
    ];
    for (const phrase of shown) expect(phrase).not.toMatch(mechanism);
    expect(describeProblem(new DoorSuiteUnknown())).toEqual({
      problem: "door-suite",
      message: connectionProblemWords["door-suite"],
      retry: false,
    });
    // A step's words come from the table: no module words one itself.
    for (const [file, source] of Object.entries(sources))
      for (const [call] of source.matchAll(/onStep\?\.\([^;]*?"[A-Z][^"]*"/gu))
        throw new Error(`${file} words a step itself: ${call}`);
  });
});

test("an admission that ends says so by name, with why", () => {
  const closed = Error("The link ran through an operator's relay.");
  const ended = new AdmissionEnded("link", closed);
  expect(ended.name).toBe("AdmissionEnded");
  expect(ended.cause).toBe(closed);
  expect(ended).toBeInstanceOf(IntroductionError);
  expect(describeProblem(ended).problem).toBe("link");
});
