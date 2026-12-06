import { describe, expect, test } from "bun:test";

import { ByteReader, ByteWriter, type ByteRefusal } from "../src/byteCodec";

/** A failure that throws the refusal itself, for the tests to read. */
const thrown = (refusal: ByteRefusal): never => {
  throw Object.assign(new Error(refusal.problem), { refusal });
};
const refusalOf = (run: () => unknown): ByteRefusal | undefined => {
  try {
    run();
  } catch (error) {
    return (error as { refusal?: ByteRefusal }).refusal;
  }
  return undefined;
};

describe("ByteWriter", () => {
  test("writes big-endian integers and bytes in order", () => {
    const writer = new ByteWriter(64, thrown);
    writer.u8(0xab);
    writer.u16(0x1234);
    writer.u32(0xdeadbeef);
    writer.u64(0x0102030405060708n);
    writer.bytes(Uint8Array.of(9, 8, 7));
    expect(writer.length).toBe(18);
    expect(writer.finish().toHex()).toBe(
      "ab1234deadbeef0102030405060708090807",
    );
    expect(writer.length).toBe(0);
  });

  test("writes the extremes of each width", () => {
    const writer = new ByteWriter(64, thrown);
    for (const value of [0, 0xff]) writer.u8(value);
    for (const value of [0, 0xffff]) writer.u16(value);
    for (const value of [0, 0xffff_ffff]) writer.u32(value);
    for (const value of [0n, 0xffff_ffff_ffff_ffffn]) writer.u64(value);
    expect(writer.finish().toHex()).toBe(
      "00ff0000ffff00000000ffffffff0000000000000000ffffffffffffffff",
    );
  });

  test("refuses a value outside its width, and writes nothing for it", () => {
    const writer = new ByteWriter(64, thrown);
    for (const [width, write] of [
      ["u8", () => writer.u8(256)],
      ["u8", () => writer.u8(-1)],
      ["u16", () => writer.u16(0x1_0000)],
      ["u32", () => writer.u32(0x1_0000_0000)],
      ["u32", () => writer.u32(1.5)],
      ["u64", () => writer.u64(1n << 64n)],
      ["u64", () => writer.u64(-1n)],
    ] as const)
      expect(refusalOf(write)).toEqual({ problem: "out of range", width });
    expect(writer.length).toBe(0);
  });

  test("refuses the byte past its maximum, before copying it", () => {
    const writer = new ByteWriter(4, thrown);
    writer.bytes(new Uint8Array(3));
    expect(refusalOf(() => writer.bytes(new Uint8Array(2)))).toEqual({
      problem: "too long",
      maximum: 4,
    });
    expect(writer.length).toBe(3);
    writer.u8(1);
    expect(writer.finish().toHex()).toBe("00000001");
  });

  test("copies each part, so a caller may reuse its buffer", () => {
    const writer = new ByteWriter(8, thrown);
    const part = Uint8Array.of(1, 2, 3);
    writer.bytes(part);
    part.fill(0xee);
    expect(writer.finish().toHex()).toBe("010203");
  });
});

describe("ByteReader", () => {
  test("reads what the writer wrote", () => {
    const reader = new ByteReader(
      Uint8Array.fromHex("ab1234deadbeef0102030405060708090807"),
      thrown,
    );
    expect(reader.u8()).toBe(0xab);
    expect(reader.u16()).toBe(0x1234);
    expect(reader.u32()).toBe(0xdeadbeef);
    expect(reader.u64()).toBe(0x0102030405060708n);
    expect(reader.offset).toBe(15);
    expect(reader.take(3).toHex()).toBe("090807");
    expect(reader.offset).toBe(reader.length);
  });

  test("refuses to read past the end, naming where", () => {
    const reader = new ByteReader(Uint8Array.of(1, 2, 3), thrown);
    expect(refusalOf(() => reader.u32("record.field"))).toEqual({
      problem: "truncated",
      at: "record.field",
    });
    expect(reader.offset).toBe(0);
    expect(refusalOf(() => reader.take(-1))).toEqual({
      problem: "truncated",
      at: "",
    });
    expect(reader.take(3).toHex()).toBe("010203");
    expect(refusalOf(() => reader.u8())).toEqual({
      problem: "truncated",
      at: "",
    });
  });

  test("reads its own copy and hands out copies", () => {
    const input = Uint8Array.of(1, 2, 3, 4);
    const reader = new ByteReader(input, thrown);
    input.fill(0);
    const first = reader.take(2);
    first.fill(0xff);
    expect(reader.take(2).toHex()).toBe("0304");
  });

  test("destroy wipes the copy and ends the reading", () => {
    const reader = new ByteReader(Uint8Array.of(1, 2), thrown);
    reader.destroy();
    expect(reader.offset).toBe(reader.length);
    expect(refusalOf(() => reader.u8())?.problem).toBe("truncated");
  });
});
