import "./support/environment";
import { expect, test } from "bun:test";
import {
  makeBlindInvite,
  blindInviteLink,
  readBlindInvite,
  blindChatMBPerMinute,
} from "../../src/rooms/blindChatInvite";
import { peerInviteFragment } from "../../src/rooms/privateGroupInviteRoute";

test("the two-store invitation round trips only in the fragment", () => {
  const invite = makeBlindInvite(
    " https://a.example/",
    "https://b.example:443",
    500,
    new Uint8Array(32).fill(222),
  );
  const link = new URL(blindInviteLink(invite, "https://p2party.com"));
  expect(peerInviteFragment(link.href)).toBe(link.hash);
  expect(
    peerInviteFragment("https://p2party.com/" + link.hash),
  ).toBeUndefined();
  expect(
    peerInviteFragment("https://example.org/blind-chat/" + link.hash),
  ).toBeUndefined();
  expect(link.search).toBe("");
  expect(link.pathname).toBe("/blind-chat/");
  expect(() =>
    readBlindInvite(link.hash.replace("#blind-v4", "#blind-v5")),
  ).toThrow();
  expect(readBlindInvite(link.hash)).toEqual(invite);
  expect(link.hash.startsWith("#blind-v4&")).toBe(true);
  expect(blindChatMBPerMinute(invite)).toBe(34);
  expect(() =>
    readBlindInvite(link.hash.replace("#blind-v4", "#blind-v1")),
  ).toThrow();
  for (const address of [
    "https://a.example",
    "http://b.example",
    "https://b.example/keys",
    "https://foo@b.example",
    "https://b.example/?token=x",
    "https://b.example/#key",
  ]) {
    expect(() =>
      makeBlindInvite("https://a.example", address, 1000, invite.secret),
    ).toThrow();
  }
  expect(() => readBlindInvite(link.hash + "&w=200")).toThrow();
  expect(() => readBlindInvite(link.hash.replace("w=500", "w=7"))).toThrow();
});
