import "./support/environment";
import { describe, expect, it } from "bun:test";
import {
  groupPieces,
  GroupAssembler,
  encodeGroupFrame,
  decodeGroupFrame,
  CELL_GROUP_KINDS,
  GROUP_PIECE_BYTES,
  needsPublicCandidate,
} from "../src/dynamicGroupWire";
describe("incremental room transport framing", () => {
  it("pads live texts and key offers while stored copies and live calls stay unpadded", () => {
    expect([...CELL_GROUP_KINDS].sort()).toEqual([
      "group-chunk",
      "group-door",
      "group-file",
      "group-text",
      "group-text-key",
    ]);
    expect(CELL_GROUP_KINDS.has("group-text-copy")).toBe(false);
  });
  it("keeps ordinary JSON controls and binary envelope bodies distinct", () => {
    const json = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));
    const receipt = { kind: "group-receipt", head: "h" };
    expect(encodeGroupFrame(receipt)).toEqual(json(receipt));
    expect(decodeGroupFrame(json(receipt))).toEqual(receipt);
    expect(() =>
      encodeGroupFrame({ ...receipt, bytes: Uint8Array.of(1) }),
    ).toThrow();
    for (const kind of [
      "group-text",
      "group-text-key",
      "group-text-copy",
      "group-text-clear",
      "group-file",
      "group-advert",
    ])
      for (const bytes of [Uint8Array.of(0, 255, 1), new Uint8Array(0)]) {
        const sealed = { kind, head: "h", bytes };
        expect(decodeGroupFrame(encodeGroupFrame(sealed))).toEqual(sealed);
        expect(() => encodeGroupFrame({ kind, head: "h" })).toThrow();
        expect(() => decodeGroupFrame(json({ kind }))).toThrow();
      }
    expect(() => decodeGroupFrame(json({ ...receipt, bytes: [1] }))).toThrow();
    expect(() =>
      decodeGroupFrame(Uint8Array.of(0, 255, 255, 255, 255, 1)),
    ).toThrow();
  });
  it("reassembles multiple authenticated pieces at the exact byte limit", () => {
    const bytes = Uint8Array.from(
      { length: 3 * GROUP_PIECE_BYTES },
      (_, i) => i & 255,
    );
    const pieces = [...groupPieces(bytes)],
      assembler = new GroupAssembler();
    for (const piece of pieces.slice(0, -1))
      expect(assembler.push(piece, bytes.length)).toBeUndefined();
    expect(assembler.push(pieces.at(-1)!, bytes.length)).toEqual(bytes);
  });
  it("refuses oversized or out-of-order first pieces before allocation", () => {
    const pieces = [...groupPieces(new Uint8Array(2 * GROUP_PIECE_BYTES))];
    expect(() => new GroupAssembler().push(pieces[0], 100)).toThrow();
    expect(() =>
      new GroupAssembler().push(pieces[1], 3 * GROUP_PIECE_BYTES),
    ).toThrow();
    const a = new GroupAssembler();
    a.push(pieces[0], 3 * GROUP_PIECE_BYTES);
    expect(() => a.push(pieces[0], 3 * GROUP_PIECE_BYTES)).toThrow();
  });
  it("looks up IPv4 until the description contains a public IPv4 host or an IPv4 reflexive candidate", () => {
    const line = (ip: string, type = "host") =>
      "a=candidate:1 1 UDP 123 " + ip + " 12345 typ " + type + "\r\n";
    for (const ip of [
      "computer.local",
      "127.0.0.1",
      "10.3.2.1",
      "100.64.1.1",
      "172.16.0.1",
      "192.168.3.2",
      "fe80::234",
      "2001:4860:4860::8888",
      "169.254.10.11",
      "198.18.0.2",
      "192.0.2.1",
      "224.1.1.1",
    ])
      expect(needsPublicCandidate(line(ip))).toBe(true);
    expect(needsPublicCandidate(line("8.8.8.8"))).toBe(false);
    expect(
      needsPublicCandidate(line("2001:4860:4860::8888") + line("peer.local")),
    ).toBe(true);
    expect(needsPublicCandidate(line("2001:4860:4860::8888", "srflx"))).toBe(
      true,
    );
    expect(needsPublicCandidate(line("8.8.8.8", "relay"))).toBe(true);
    expect(
      needsPublicCandidate(
        line("2001:4860:4860::8888") + line("192.0.2.1", "srflx"),
      ),
    ).toBe(false);
    expect(needsPublicCandidate(line("192.0.2.1", "srflx"))).toBe(false);
  });
});
