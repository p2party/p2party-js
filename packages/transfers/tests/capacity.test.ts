import { expect, test } from "bun:test";
import { helperPlan, helperSlotLimit } from "../src/wire";

test("the expected audience bounds extra pieces across both stores and every stride", () => {
  for (const count of [1, 2, 3, 10, 2385]) {
    for (const stride of [1, 2, 3].filter((n) => n <= count)) {
      const eligible = Array.from(
        { length: Math.ceil(count / stride) },
        (_, i) => i * stride,
      );
      for (const audience of [1, 2, 3, 100, Number.MAX_SAFE_INTEGER]) {
        const plan = helperPlan(count, stride, audience);
        const limits = ([0, 1] as const).map((slot) =>
          helperSlotLimit(plan, slot),
        );
        expect(limits[0] + limits[1]).toBe(plan.pieces);
        expect(plan.pieces).toBe(
          eligible.length - Math.floor(eligible.length / audience),
        );
        expect(
          limits.every(
            (n, slot) =>
              n <= eligible.filter((stripe) => stripe % 2 === slot).length,
          ),
        ).toBe(true);
      }
    }
  }
  for (const estimate of [
    0,
    -1,
    0.5,
    Infinity,
    NaN,
    Number.MAX_SAFE_INTEGER + 1,
  ])
    expect(() => helperPlan(3, 1, estimate)).toThrow();
});
