import { DoorCoordinatorUnproven } from "../../src/rooms/connectionProblems";
import "./support/environment";
import { expect, test, spyOn } from "bun:test";
import * as carrier from "../../src/rooms/blindConnection";
import {
  newGroupEntry,
  protectGroupEntry,
  enterGroup,
} from "../../src/rooms/groupIntroduction";
import {
  isRollingInvite,
  readRollingInvite,
  readRollingReply,
  rollingInviteLink,
  rollingReplyText,
} from "../../src/rooms/rollingGroupInvite";
import {
  BLIND_GROUP_INVITE_PREFIX,
  GROUP_HANDOFF_KEY,
  forgetRetiredHandoffs,
  isPrivateGroupInviteFragment,
  isRetiredRoomLink,
  peerInviteFragment,
  privateGroupInviteFragment,
} from "../../src/rooms/privateGroupInviteRoute";
import { ROLLING_VERSION } from "../../src/rooms/rollingGroupProtocol";
import type {
  DynamicGroup,
  DynamicGroupAnswer,
  DynamicGroupContact,
  DynamicGroupInvite,
} from "../../src/rooms/dynamicGroupTransport";

const coordinator: DynamicGroupContact = {
  name: "Νίκος",
  identity: "12".repeat(32),
  fingerprint: "34".repeat(32),
};
const guest: DynamicGroupContact = {
  name: "Zoë",
  identity: "56".repeat(32),
  fingerprint: "78".repeat(32),
};
const sdp = (card: DynamicGroupContact) =>
  "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=fingerprint:sha-256 " +
  card.fingerprint.match(/../gu)!.join(":") +
  "\r\n";
const now = Date.now();
const invite: DynamicGroupInvite = {
  version: ROLLING_VERSION,
  groupId: "21".repeat(16),
  id: "01".repeat(16),
  anchor: "81".repeat(64),
  head: "9a".repeat(64),
  expiresAt: now + 60000,
  coordinator,
  description: { type: "offer", sdp: sdp(coordinator) },
};
const reply: DynamicGroupAnswer = {
  version: ROLLING_VERSION,
  groupId: invite.groupId,
  id: invite.id,
  member: guest,
  description: { type: "answer", sdp: sdp(guest) },
};

test("rolling invitations carry the genesis and current head only in the homepage fragment and paste locally", () => {
  const url = new URL(rollingInviteLink(invite));
  expect(url.origin + url.pathname + url.search).toBe("https://p2party.com/");
  expect(isPrivateGroupInviteFragment(url.hash)).toBe(true);
  expect(
    isPrivateGroupInviteFragment("#p2party-private-group-v1.previous"),
  ).toBe(false);
  expect(isPrivateGroupInviteFragment("#unrelated")).toBe(false);
  for (const input of [url.href, url.hash, url.hash.slice(1)]) {
    expect(isRollingInvite(input)).toBe(true);
    expect(readRollingInvite(input)).toEqual(invite);
  }
  for (const wrong of [
    url.href.replace("/#", "/other/#"),
    url.href.replace("/#", "/?metadata=1#"),
    url.href.replace(".com", ".example"),
    url.href + "&bad",
    url.href.replace("-v6.", "-v1."),
    url.href.replace("-v6.", "-v5."),
    "x".repeat(100000),
  ])
    expect(() => readRollingInvite(wrong)).toThrow();
});

test("an older invitation stays on the page and cannot initiate a new group connection", () => {
  const oldLink = rollingInviteLink(invite).replace("-v6.", "-v5.");
  expect(isPrivateGroupInviteFragment(new URL(oldLink).hash)).toBe(false);
  expect(isRetiredRoomLink(oldLink)).toBe(true);
  expect(isRollingInvite(oldLink)).toBe(false);
  expect(() => readRollingInvite(oldLink)).toThrow();
  const answer = rollingReplyText(reply, invite, now);
  expect(() =>
    readRollingReply(answer.replace("-v6.", "-v5."), invite, now),
  ).toThrow();
});

test("the locally inspected coordinator contact must match the certificate and timestamps and IDs must be bounded", () => {
  for (const card of [
    { ...invite, anchor: "" },
    { ...invite, head: "no" },
    { ...invite, id: "123" },
    { ...invite, expiresAt: Infinity },
    { ...invite, description: { type: "offer" as const, sdp: sdp(guest) } },
    { ...invite, coordinator: { ...coordinator, name: "bad\u202ename" } },
  ])
    expect(() => rollingInviteLink(card)).toThrow();
  expect(
    readRollingInvite(rollingInviteLink({ ...invite, expiresAt: 1 })).expiresAt,
  ).toBe(1);
});

test("a reply can admit only the intended member on the same live offer and membership head", () => {
  const text = rollingReplyText(reply, invite, now);
  expect(readRollingReply(text, invite, now)).toEqual(reply);
  for (const wrong of [
    { ...invite, groupId: "00".repeat(16) },
    { ...invite, id: "11".repeat(16) },
    { ...invite, anchor: "99".repeat(64) },
    { ...invite, head: "71".repeat(64) },
  ])
    expect(() => readRollingReply(text, wrong, now)).toThrow();
  expect(() => readRollingReply(text, invite, invite.expiresAt)).toThrow();
  expect(() =>
    readRollingReply(rollingInviteLink(invite), invite, now),
  ).toThrow();
  expect(() => readRollingInvite(text)).toThrow();
  expect(() =>
    rollingReplyText({ ...reply, member: coordinator }, invite, now),
  ).toThrow();
  expect(() =>
    rollingReplyText(
      { ...reply, description: { type: "answer", sdp: sdp(coordinator) } },
      invite,
      now,
    ),
  ).toThrow();
});

test("a selected-operator join can lose its carrier after it answered and must verify this admission", async () => {
  const entry = await protectGroupEntry(
    newGroupEntry(invite.groupId, coordinator.identity, false),
    invite.anchor,
    invite.head,
  );
  entry.service = {
    kind: "custom",
    origins: ["https://a.example", "https://b.example"],
    windowMs: 1000,
  };
  const closed = Object.assign(
    new Error("webrtcProvider: data channel closed"),
    { name: "WebRtcProviderError", reason: "closed" },
  );
  const encoder = new TextEncoder();
  const meet = async (
    result:
      "lost" | "stale" | "wrong-anchor" | "aborted" | "malformed" | "protocol",
  ) => {
    const controller = new AbortController();
    let reads = 0,
      checks = 0;
    const group = {
      answerInvite: async () => reply,
      trickle: () => undefined,
      enteredThrough: () => {},
      scout: () => {},
      waitForAdmission: async (
        request: DynamicGroupInvite,
        signal: AbortSignal,
      ) => {
        checks++;
        expect([request.groupId, request.anchor, request.id]).toEqual([
          invite.groupId,
          invite.anchor,
          invite.id,
        ]);
        await new Promise((resolve) => setTimeout(resolve, 10));
        signal.throwIfAborted();
        if (result === "stale")
          throw Error("No certificate for this invitation");
      },
    } as unknown as DynamicGroup;
    const peer = spyOn(carrier, "connectBlindPeer").mockResolvedValue({
      send: async () => {},
      stop: async () => {},
      receive: async () => {
        if (++reads === 1)
          return encoder.encode(
            JSON.stringify({
              invite: rollingInviteLink(
                result === "wrong-anchor"
                  ? { ...invite, anchor: "b2".repeat(64) }
                  : invite,
              ),
            }),
          );
        if (result === "malformed") return encoder.encode("wrong response");
        if (result === "aborted")
          controller.abort(Error("cancelled explicitly"));
        if (result === "protocol")
          throw Object.assign(new Error("invalid signature"), {
            name: "WebRtcProviderError",
            reason: "protocol",
          });
        throw closed;
      },
    } as unknown as Awaited<ReturnType<typeof carrier.connectBlindPeer>>);
    try {
      const joined = enterGroup({
        group,
        entry,
        host: false,
        lookup: false,
        signal: controller.signal,
      });
      // The introduction only carried the link's signalling: whatever
      // happens to it after the answer, the admission is what this browser
      // verifies over the link itself.
      if (result === "lost" || result === "malformed" || result === "protocol")
        await joined;
      else if (result === "wrong-anchor")
        await expect(joined).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
      else
        await expect(joined).rejects.toThrow(
          { stale: "No certificate", aborted: "cancelled explicitly" }[result],
        );
      // Nothing is checked for a room this browser did not answer.
      if (result === "wrong-anchor") expect(checks).toBe(0);
      else expect(checks).toBeGreaterThanOrEqual(1);
    } finally {
      peer.mockRestore();
    }
  };
  for (const mode of [
    "lost",
    "stale",
    "wrong-anchor",
    "aborted",
    "malformed",
    "protocol",
  ] as const)
    await meet(mode);
});

test("this release's labels, and every earlier room link and handoff, recognised as retired", () => {
  expect(BLIND_GROUP_INVITE_PREFIX).toBe("p2party-group-blind-v5.");
  expect(GROUP_HANDOFF_KEY).toBe("p2party.groupReload.v4");
  const current = rollingInviteLink(invite);
  for (const live of [
    current,
    new URL(current).hash,
    "#p2party-group-blind-v5.abc",
    "https://p2party.com/#p2party-group-blind-v5.abc",
    "https://p2party.com/blind-chat/#blind-v4&a",
    "#unrelated",
    "",
    // A words-and-PIN form counts only in a link: bare, it is just text.
    "v5.abc",
    "name=abc",
  ])
    expect(isRetiredRoomLink(live)).toBe(false);
  for (const retired of [
    "#p2party-group-blind-v4.abc",
    "p2party-group-blind-v1.abc",
    "https://p2party.com/#p2party-group-blind-v3.abc",
    "https://p2party.com/r/#p2party-group-blind-v4.abc",
    " https://p2party.com/#p2party-private-group-v1.abc ",
    "#p2party-private-group-v5.abc",
    // The site's words-and-PIN rooms: capability, one device's address, name.
    "https://p2party.com/r#v5.abc",
    "https://p2party.com/r/#local.abc",
    "https://p2party.com/rooms/#name-v3=abc",
    "#name=abc",
  ])
    expect(isRetiredRoomLink(retired)).toBe(true);
  // Another origin's link names no room of this one.
  expect(
    isRetiredRoomLink("https://example.org/#p2party-group-blind-v4.a"),
  ).toBe(false);
  const tab = new Map<string, string>();
  const storage = {
    getItem: (key: string) => tab.get(key) ?? null,
    removeItem: (key: string) => void tab.delete(key),
  } as Storage;
  expect(forgetRetiredHandoffs(() => storage)).toBe(false);
  tab.set(GROUP_HANDOFF_KEY, "[]");
  tab.set("p2party.groupReload.v3", "[]");
  tab.set("p2party.roomReload.v1", "1234");
  expect(forgetRetiredHandoffs(() => storage)).toBe(true);
  expect([...tab.keys()]).toEqual([GROUP_HANDOFF_KEY]);
  expect(forgetRetiredHandoffs(() => storage)).toBe(false);
  expect(
    forgetRetiredHandoffs(() => {
      throw new DOMException("refused", "SecurityError");
    }),
  ).toBe(false);
});

test("a room link opens on the origin's root or on the page an application names", () => {
  const link = rollingInviteLink(invite);
  const { hash } = new URL(link);
  const onPage = link.replace("/#", "/r/#");
  expect(peerInviteFragment(onPage)).toBeUndefined();
  expect(peerInviteFragment(onPage, "/r/")).toBe(hash);
  expect(peerInviteFragment(link, "/r/")).toBe(hash);
  expect(privateGroupInviteFragment(onPage, "/r/")).toBe(hash);
  for (const other of [
    link.replace("/#", "/r#"),
    link.replace("/#", "/s/#"),
    link.replace("/#", "/r/?x=1#"),
  ])
    expect(peerInviteFragment(other, "/r/")).toBeUndefined();
  for (const path of [
    "r/",
    "//example.org/",
    "/r/?x",
    "/r/#x",
    "/r/../",
    "https://p2party.com/r/",
    "",
  ])
    expect(() => peerInviteFragment(link, path)).toThrow(TypeError);
});
