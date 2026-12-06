import "./support/environment";
import { describe, expect, test } from "bun:test";
import {
  admit,
  group,
  member,
  randomHex,
  register,
} from "./support/rollingGroup";
import {
  ROLLING_TEXT_BYTES,
  resignRollingText,
  signRollingText,
  verifyRollingText,
  signRollingReceipt,
  inspectRollingReceipt,
  verifyRollingReceipt,
  RollingTextWindow,
} from "../../src/rooms/rollingGroupDelivery";
import {
  applyRollingCertificate,
  certifyRollingChange,
  rollingDeparture,
  rollingHandoff,
  signRollingLeave,
  signRollingStandby,
  verifyRollingLeave,
} from "../../src/rooms/rollingGroupMembership";

describe("signed texts and recipient receipts for a certified roster", () => {
  test("a random salt keeps a relay from testing guesses of a short text against its digest", async () => {
    const {
      view,
      devices: [a, b],
    } = await group(2);
    const first = await signRollingText(view, a.signer, "1", "yes");
    const second = await signRollingText(view, a.signer, "2", "yes");
    expect(first.salt).toMatch(/^[0-9a-f]{32}$/);
    expect(first.salt).not.toBe(second.salt);
    expect((await verifyRollingText(view, first, b.card.identity)).id).toBe(
      first.id,
    );
    const unsalted: Record<string, unknown> = { ...first };
    delete unsalted.salt;
    await expect(
      verifyRollingText(view, unsalted, b.card.identity),
    ).rejects.toThrow();
    await expect(
      verifyRollingText(
        view,
        { ...first, salt: "0".repeat(32) },
        b.card.identity,
      ),
    ).rejects.toThrow("signed room broadcast");
  });
  test("a paused seat can receipt an earlier message only after proving its return; a later admission cannot read it", async () => {
    const {
      view,
      chain,
      devices: [a, b],
    } = await group(2, true);
    const handoff = await rollingHandoff(view, b.card.identity, true);
    const certificate = await certifyRollingChange(
      view,
      handoff,
      [await b.voter.vote(view, handoff, { hostDisconnected: true })],
      await signRollingStandby(view, a.signer, true),
    );
    chain.certificates.push(certificate);
    const paused = await applyRollingCertificate(view, certificate);
    const signed = await signRollingText(
      paused,
      b.signer,
      "1",
      "For the original two",
    );
    const message = await verifyRollingText(paused, signed, a.card.identity);
    await expect(
      signRollingReceipt(paused, a.signer, message),
    ).rejects.toThrow();
    const c = await member("new admission");
    const expanded = await register(chain, paused, [b], c);
    expect(expanded.members).toContainEqual(c.card);
    await expect(
      verifyRollingText(paused, signed, c.card.identity),
    ).rejects.toThrow();
    // The paused seat's return is one add: it has no seat to take.
    const current = await admit(chain, expanded, [b, c], a);
    expect(current.members).toContainEqual(a.card);
    expect(current.paused).toBeUndefined();
    const receipt = await signRollingReceipt(
      paused,
      a.signer,
      message,
      current,
    );
    expect(
      await verifyRollingReceipt(paused, receipt, signed, a.card.identity),
    ).toEqual(receipt);
    await expect(
      signRollingReceipt(paused, c.signer, message, current),
    ).rejects.toThrow();
  });
  test("a file receipt binds the exact binary write and waits for one successful application", async () => {
    const {
      view,
      devices: [sender, recipient],
    } = await group(2);
    const id = randomHex(16),
      bytes = new Uint8Array([0, 9, 255]);
    const signed = await signRollingText(view, sender.signer, "1", id, bytes);
    await expect(
      verifyRollingText(view, signed, recipient.card.identity),
    ).rejects.toThrow();
    await expect(
      verifyRollingText(view, signed, recipient.card.identity, bytes.slice(1)),
    ).rejects.toThrow();
    const verified = await verifyRollingText(
      view,
      signed,
      recipient.card.identity,
      bytes,
    );
    const window = new RollingTextWindow();
    let writes = 0;
    const apply = () => {
      writes++;
      return Promise.resolve();
    };
    expect(
      await Promise.all([
        window.deliver(verified, apply),
        window.deliver(verified, apply),
      ]),
    ).toEqual([true, true]);
    expect(writes).toBe(1);
    const second = await signRollingText(view, sender.signer, "2", id, bytes);
    await expect(
      window.deliver(second, () => {
        throw Error("disk full");
      }),
    ).rejects.toThrow("disk full");
    await expect(window.deliver(second, apply)).rejects.toThrow("disk full");
    expect(writes).toBe(1);
    const receipt = await signRollingReceipt(view, recipient.signer, verified);
    await expect(
      verifyRollingReceipt(view, receipt, second, recipient.card.identity),
    ).rejects.toThrow();
  });
  test("a forwarded broadcast retains its author and each recipient signs for itself", async () => {
    const {
      view,
      devices: [host, a, b],
    } = await group(3);
    const sent = await signRollingText(
      view,
      a.signer,
      "1",
      "Hello to the room 👋",
    );
    const onHost = await verifyRollingText(
      view,
      structuredClone(sent),
      host.card.identity,
    );
    const onLeaf = await verifyRollingText(
      view,
      structuredClone(onHost),
      b.card.identity,
    );
    expect(onHost).toEqual(sent);
    expect(onLeaf.from).toBe(a.card.identity);
    const hostReceipt = await signRollingReceipt(view, host.signer, onHost);
    const leafReceipt = await signRollingReceipt(view, b.signer, onLeaf);
    expect(
      await inspectRollingReceipt(view, structuredClone(leafReceipt)),
    ).toEqual(leafReceipt);
    expect(
      await verifyRollingReceipt(view, hostReceipt, sent, host.card.identity),
    ).toEqual(hostReceipt);
    expect(
      await verifyRollingReceipt(view, leafReceipt, sent, b.card.identity),
    ).toEqual(leafReceipt);
    await expect(
      verifyRollingReceipt(view, hostReceipt, sent, b.card.identity),
    ).rejects.toThrow("different message or intended recipient");
    await expect(
      verifyRollingReceipt(
        view,
        { ...hostReceipt, from: b.card.identity },
        sent,
        b.card.identity,
      ),
    ).rejects.toThrow("signature");
    await expect(signRollingReceipt(view, a.signer, sent)).rejects.toThrow(
      "own group broadcast",
    );
    const next = await signRollingText(view, a.signer, "2", sent.text);
    await expect(
      verifyRollingReceipt(view, leafReceipt, next, b.card.identity),
    ).rejects.toThrow("different message");
    await expect(
      verifyRollingReceipt(
        view,
        leafReceipt,
        structuredClone(sent),
        b.card.identity,
      ),
    ).rejects.toThrow("verified original");
  });

  test("body, author, audience, sequence, room and epoch are inseparable", async () => {
    const {
        view,
        chain,
        devices: [h, a, b],
      } = await group(3),
      other = await group(2),
      late = await member("Late");
    const text = await signRollingText(view, a.signer, "9", "café");
    const receipt = await signRollingReceipt(
      view,
      b.signer,
      await verifyRollingText(view, text, b.card.identity),
    );
    const leave = await signRollingLeave(other.view, other.host.signer);
    for (const tampered of [
      { ...text, text: "cafe\u0301" },
      { ...text, from: h.card.identity },
      { ...text, n: "10" },
      { ...text, signature: leave.signature },
      { ...text, roomId: other.view.roomId },
      { ...text, head: randomHex(64) },
      { ...text, epoch: text.epoch + 1 },
      { ...text, audience: [b.card.identity] },
    ])
      await expect(
        verifyRollingText(view, tampered, b.card.identity),
      ).rejects.toThrow();
    await expect(verifyRollingText(other.view, text)).rejects.toThrow(
      "room or epoch",
    );
    await expect(inspectRollingReceipt(other.view, receipt)).rejects.toThrow(
      "room or epoch",
    );
    await expect(
      inspectRollingReceipt(view, { ...receipt, to: h.card.identity }),
    ).rejects.toThrow("signature");
    await expect(
      inspectRollingReceipt(view, { ...receipt, id: randomHex(64) }),
    ).rejects.toThrow("signature");
    const updated = await register(chain, view, [h, a, b], late);
    await expect(
      verifyRollingText(updated, text, late.card.identity),
    ).rejects.toThrow("room or epoch");
    await expect(inspectRollingReceipt(updated, receipt)).rejects.toThrow(
      "room or epoch",
    );
    await expect(
      signRollingReceipt(updated, late.signer, text),
    ).rejects.toThrow("verified original");
    await expect(verifyRollingLeave(updated, leave)).rejects.toThrow(
      "room or epoch",
    );
  });

  test("the same signed message can arrive on both paths, while reusing its sequence for different content earns no receipt", async () => {
    const {
        view,
        devices: [h, a, b],
      } = await group(3),
      window = new RollingTextWindow();
    const msg = async (n: string, t: string) =>
      verifyRollingText(
        view,
        await signRollingText(view, a.signer, n, t),
        b.card.identity,
      );
    const original = await msg("3", "Original"),
      copy = await verifyRollingText(
        view,
        structuredClone(original),
        b.card.identity,
      );
    expect(window.accept(original)).toBe("new");
    expect(window.accept(copy)).toBe("duplicate");
    expect(await signRollingReceipt(view, b.signer, original)).toEqual(
      await signRollingReceipt(view, b.signer, copy),
    );
    const conflict = await msg("3", "Different");
    expect(() => window.accept(conflict)).toThrow("reused a sequence");
    expect(window.accept(await msg("2", "Out of order"))).toBe("new");
    expect(window.accept(await msg("67", "Later"))).toBe("new");
    expect(window.accept(copy)).toBe("stale");
    expect(() => window.accept(structuredClone(copy))).toThrow("Verify");
    const another = await signRollingText(
      view,
      h.signer,
      "1",
      "Different origin",
    );
    expect(() => window.accept(another)).toThrow("separate receive window");
  });

  test("invalid text, sequence, outsiders, and unverified inputs fail before display or acknowledgment", async () => {
    const {
        view,
        devices: [h, a],
      } = await group(2),
      outsider = await member("Not in room");
    const first = await signRollingText(view, h.signer, "1", "Hi");
    await expect(
      signRollingText(view, outsider.signer, "1", "Fake"),
    ).rejects.toThrow("uncertified");
    await expect(
      verifyRollingText(view, first, outsider.card.identity),
    ).rejects.toThrow("uncertified");
    await expect(
      signRollingReceipt(view, outsider.signer, first),
    ).rejects.toThrow("uncertified");
    await expect(
      signRollingReceipt(view, a.signer, structuredClone(first)),
    ).rejects.toThrow("verified original");
    for (const n of ["", "0", "01", "-1", "1e3", "18446744073709551616"])
      await expect(signRollingText(view, h.signer, n, "Hi")).rejects.toThrow(
        "sequence",
      );
    for (const text of ["", "\ud800", "🙂".repeat(ROLLING_TEXT_BYTES / 4 + 1)])
      await expect(signRollingText(view, h.signer, "1", text)).rejects.toThrow(
        "message text",
      );
    expect(
      (
        await signRollingText(
          view,
          h.signer,
          "18446744073709551615",
          "🙂".repeat(ROLLING_TEXT_BYTES / 4),
        )
      ).n,
    ).toBe("18446744073709551615");
  });

  test("a forwarded self-withdrawal lets surviving members vote, but a coordinator cannot announce another person's departure", async () => {
    const {
      view,
      devices: [h, a, b],
    } = await group(3);
    const voluntary = await signRollingLeave(view, a.signer),
      malicious = await signRollingText(
        view,
        h.signer,
        "1",
        "A room broadcast",
      );
    expect(await verifyRollingLeave(view, structuredClone(voluntary))).toEqual(
      voluntary,
    );
    const p = await rollingDeparture(view, a.card.identity);
    await expect(
      b.voter.vote(view, p, {
        signedLeave: { ...voluntary, signature: malicious.signature },
      }),
    ).rejects.toThrow("signature");
    await expect(
      b.voter.vote(view, await rollingHandoff(view, b.card.identity), {
        signedLeave: voluntary,
      }),
    ).rejects.toThrow("disconnect");
    const supports = await Promise.all(
      [h, b].map((m) => m.voter.vote(view, p, { signedLeave: voluntary })),
    );
    await expect(certifyRollingChange(view, p, [supports[0]])).rejects.toThrow(
      "majorities",
    );
    const remaining = await applyRollingCertificate(
      view,
      await certifyRollingChange(view, p, supports),
    );
    expect(remaining.members.map((m) => m.identity)).toEqual([
      h.card.identity,
      b.card.identity,
    ]);
    await expect(verifyRollingLeave(remaining, voluntary)).rejects.toThrow(
      "room or epoch",
    );
    const second = await group(3);
    const change = await rollingHandoff(second.view),
      evidence = await signRollingLeave(second.view, second.host.signer);
    const votes = await Promise.all(
      second.devices
        .slice(1)
        .map((d) =>
          d.voter.vote(second.view, change, { signedLeave: evidence }),
        ),
    );
    expect(
      (
        await applyRollingCertificate(
          second.view,
          await certifyRollingChange(second.view, change, votes),
        )
      ).host,
    ).toBe(change.successor);
  });
});

describe("texts saved by an earlier release", () => {
  test("this member's own unsent text is signed again in the current format and keeps its id", async () => {
    const {
      view,
      devices: [a, b],
    } = await group(3);
    const current = await signRollingText(view, a.signer, "4", "still queued");
    // What the previous release saved: no `after`, the same id and signature.
    const { after, ...saved } = structuredClone(current);
    expect(after).toBe("0");
    await expect(verifyRollingText(view, saved)).rejects.toThrow();
    const again = await resignRollingText(view, a.signer, saved);
    expect(again.id).toBe(current.id);
    expect(again.after).toBe("0");
    expect((await verifyRollingText(view, structuredClone(again))).id).toBe(
      current.id,
    );
    // Only the author re-signs, and only the text its id commits to.
    await expect(resignRollingText(view, b.signer, saved)).rejects.toThrow(
      "own texts",
    );
    await expect(
      resignRollingText(view, a.signer, { ...saved, text: "changed" }),
    ).rejects.toThrow("does not match");
    // A text that follows another one hashes differently.
    const next = await signRollingText(
      view,
      a.signer,
      "5",
      "still queued",
      undefined,
      "4",
    );
    expect(next.after).toBe("4");
    expect((await verifyRollingText(view, structuredClone(next))).after).toBe(
      "4",
    );
  });
});
