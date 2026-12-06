import { describe, expect, test } from "bun:test";
import type { DoorSignaling } from "../../src/rooms/doorSignaling";
import { OperatorRelay } from "../../src/rooms/operatorRelay";
import { RelayRefusal, type RelayIssuer } from "../../src/net/relayIssuer";
import type { TurnCredentials } from "../../src/net/turnCredentials";

const grant: TurnCredentials = {
  urls: ["turn:relay.example:3478?transport=udp"],
  username: "1900000000:" + "b".repeat(22),
  credential: "a".repeat(86) + "==",
  expiresAtUnixSeconds: 1900000000,
};

/** A door socket whose operator answers relay requests with `answer`. */
function socket(answer: () => Promise<TurnCredentials>) {
  const log: string[] = [];
  const issuer: RelayIssuer = {
    requestRelay: async () => {
      log.push("request");
      return answer();
    },
    returnRelay: async (returned) => {
      log.push("return " + returned.username);
    },
  };
  const state = { open: true };
  const fake = {
    relay: () => issuer,
    get isOpen() {
      return state.open;
    },
    disconnect: () => log.push("disconnect"),
  } as unknown as DoorSignaling;
  return { fake, log, state };
}
const settle = () => new Promise((resolve) => setTimeout(resolve, 10));

describe("an operator's relay for a member that entered through its door", () => {
  test("a grant is the link's TURN server, taken once and returned once, then the socket closes", async () => {
    const { fake, log } = socket(async () => grant);
    const relay = await OperatorRelay.request(
      fake,
      "https://door-a.test",
      new AbortController().signal,
    );
    expect(relay?.origin).toBe("https://door-a.test");
    // The validated grant, as the link's TURN server.
    expect(relay?.servers).toEqual([grant]);
    const owner = {};
    expect(relay!.take(owner)).toBe(true);
    expect(relay!.take({})).toBe(false);
    expect(relay!.taken).toBe(true);
    relay!.release();
    relay!.release();
    await settle();
    // Returned before the socket it was issued over closes; only once.
    expect(log).toEqual(["request", "return " + grant.username, "disconnect"]);
    expect(relay!.take({})).toBe(false);
  });

  test("a socket the operator closed is not asked to take the grant back", async () => {
    const { fake, log, state } = socket(async () => grant);
    const relay = await OperatorRelay.request(
      fake,
      "https://door-a.test",
      new AbortController().signal,
    );
    state.open = false;
    relay!.release();
    await settle();
    expect(log).toEqual(["request"]);
  });

  test("an operator that refuses, or runs no relay, leaves the link direct", async () => {
    const { fake, log } = socket(async () => {
      throw new RelayRefusal("relay_busy");
    });
    const refused: string[] = [];
    const relay = await OperatorRelay.request(
      fake,
      "https://door-a.test",
      new AbortController().signal,
      (code) => refused.push(code),
    );
    expect(relay).toBeUndefined();
    // Asked once, and the page hears why; the socket is the knock's: the
    // door still uses it.
    expect(log).toEqual(["request"]);
    expect(refused).toEqual(["relay_busy"]);
  });

  test("a request that comes before the holder's acceptance is asked again, a few times", async () => {
    let early = 2;
    const { fake, log } = socket(async () => {
      if (early-- > 0) throw new RelayRefusal("invalid_account");
      return grant;
    });
    const relay = await OperatorRelay.request(
      fake,
      "https://door-a.test",
      new AbortController().signal,
    );
    expect(relay?.servers).toEqual([grant]);
    expect(log).toEqual(["request", "request", "request"]);
    // Never accepted: four more tries, then direct.
    const never = socket(async () => {
      throw new RelayRefusal("invalid_account");
    });
    const refused: string[] = [];
    expect(
      await OperatorRelay.request(
        never.fake,
        "https://door-a.test",
        new AbortController().signal,
        (code) => refused.push(code),
      ),
    ).toBeUndefined();
    expect(never.log).toHaveLength(5);
    expect(refused).toEqual(["invalid_account"]);
  }, 10_000);

  test("an abandoned entry is not mistaken for a refusal", async () => {
    const stop = new AbortController();
    const { fake } = socket(
      () =>
        new Promise((_, reject) =>
          stop.signal.addEventListener("abort", () =>
            reject(stop.signal.reason),
          ),
        ),
    );
    const asked = OperatorRelay.request(
      fake,
      "https://door-a.test",
      stop.signal,
    );
    stop.abort(Error("left"));
    await expect(asked).rejects.toThrow("left");
  });
});
