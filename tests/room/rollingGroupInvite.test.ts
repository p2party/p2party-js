import "./support/environment";
import { expect, test, spyOn } from "bun:test";
import * as carrier from "../../src/room/blindConnection";
import {
  newGroupEntry,
  protectGroupEntry,
  enterGroup,
} from "../../src/room/groupIntroduction";
import {
  isRollingInvite,
  isRetiredRollingInvite,
  readRollingInvite,
  readRollingReply,
  rollingInviteLink,
  rollingReplyText,
} from "../../src/room/rollingGroupInvite";
import { isPrivateGroupInviteFragment } from "../../src/room/privateGroupInviteRoute";
import type {
  DynamicGroup,
  DynamicGroupAnswer,
  DynamicGroupContact,
  DynamicGroupInvite,
} from "../../src/room/dynamicGroupTransport";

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
  version: 5,
  groupId: "21".repeat(16),
  id: "01".repeat(16),
  anchor: "81".repeat(64),
  head: "9a".repeat(64),
  expiresAt: now + 60000,
  coordinator,
  description: { type: "offer", sdp: sdp(coordinator) },
};
const reply: DynamicGroupAnswer = {
  version: 5,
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
  ).toBe(true);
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
    url.href.replace("-v5.", "-v1."),
    url.href.replace("-v5.", "-v4."),
    "x".repeat(100000),
  ])
    expect(() => readRollingInvite(wrong)).toThrow();
});

test("an older invitation stays on the page and cannot initiate a new group connection", () => {
  const oldLink = rollingInviteLink(invite).replace("-v5.", "-v4.");
  expect(isPrivateGroupInviteFragment(new URL(oldLink).hash)).toBe(true);
  expect(isRetiredRollingInvite(oldLink)).toBe(true);
  expect(isRollingInvite(oldLink)).toBe(false);
  expect(() => readRollingInvite(oldLink)).toThrow();
  const answer = rollingReplyText(reply, invite, now);
  expect(() =>
    readRollingReply(answer.replace("-v5.", "-v4."), invite, now),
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

test("a selected-operator join can lose only its final receipt and must verify this admission", async () => {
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
            rollingInviteLink(
              result === "wrong-anchor"
                ? { ...invite, anchor: "b2".repeat(64) }
                : invite,
            ),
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
      if (result === "lost") await joined;
      else
        await expect(joined).rejects.toThrow(
          {
            stale: "No certificate",
            "wrong-anchor": "another group",
            aborted: "cancelled explicitly",
            malformed: "Unconfirmed group admission",
            protocol: "invalid signature",
          }[result],
        );
      expect(checks).toBe(result === "lost" || result === "stale" ? 1 : 0);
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
