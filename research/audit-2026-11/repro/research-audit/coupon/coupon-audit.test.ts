import { expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { randomBytes } from "node:crypto";
import { WorkAdmission, tokenBinding } from "research/fosdem-2027/admission/auth";
import { solve } from "research/fosdem-2027/admission/pow";
import { CouponIssuer } from "research/fosdem-2027/admission/coupons";
import { createCoupon, finalizeCoupon, decodeCouponBytes } from "research/fosdem-2027/admission/coupon-client";

async function setup() {
  const db = new Database(":memory:");
  const clock = { now: 1_800_000 };
  const auth = new WorkAdmission(db, { service: "http://localhost:5930", profile: "ab".repeat(32), difficulty: 8, now: () => clock.now });
  const token = randomBytes(32).toString("base64url");
  const challenge = auth.challenge(tokenBinding(token)).challenge;
  const { nonce } = await solve(challenge, 8);
  const grant = auth.redeem({ token, challenge, nonce });
  const issuer = await CouponIssuer.create(auth);
  return { db, clock, auth, token, grant, issuer };
}

test("AUDIT coupon roundtrip: issue -> finalize -> authorize; what the issuer stores and sees", async () => {
  const f = await setup();
  const w = f.grant.fromWindow + 3;
  const state = await createCoupon(f.issuer.config, w);
  const issued = await f.issuer.issue({ token: f.token, window: w, blindedRequest: state.blindedRequest });
  const done = await finalizeCoupon(f.issuer.config, state, issued.evaluation);
  const allocKey = decodeCouponBytes(done.publicKey, 32);
  const tok = decodeCouponBytes(done.token!, 32);
  const quota = await f.issuer.authorize({ privacyPassToken: tok, allocationEd25519PublicKey: allocKey, ingressWindow: BigInt(w) });
  expect(quota).toBeInstanceOf(Uint8Array);
  // wrong window / wrong key / wrong token rejected
  expect(await f.issuer.authorize({ privacyPassToken: tok, allocationEd25519PublicKey: allocKey, ingressWindow: BigInt(w + 1) })).toBeNull();
  const other = new Uint8Array(allocKey); other[0] ^= 1;
  expect(await f.issuer.authorize({ privacyPassToken: tok, allocationEd25519PublicKey: other, ingressWindow: BigInt(w) })).toBeNull();
  // replay of the same coupon yields the same quota key (so the core can dedupe) 
  const quota2 = await f.issuer.authorize({ privacyPassToken: tok, allocationEd25519PublicKey: allocKey, ingressWindow: BigInt(w) });
  expect(Buffer.from(quota2!).equals(Buffer.from(quota!))).toBe(true);
  // second, different blinded request for the same (grant, window) refused; identical retry returns stored evaluation
  const state2 = await createCoupon(f.issuer.config, w);
  await expect(f.issuer.issue({ token: f.token, window: w, blindedRequest: state2.blindedRequest })).rejects.toThrow("window-already-issued");
  expect((await f.issuer.issue({ token: f.token, window: w, blindedRequest: state.blindedRequest })).evaluation).toBe(issued.evaluation);
  // tampered evaluation rejected by client (DLEQ)
  const bad = Buffer.from(issued.evaluation, "base64url"); bad[bad.length - 1] ^= 1;
  await expect(finalizeCoupon(f.issuer.config, state, bad.toString("base64url"))).rejects.toThrow();
  // the direct bearer path still authorizes the same grant in the same window: two entitlements, two different quota keys
  const direct = f.auth.authorize({ privacyPassToken: Buffer.from(f.token, "base64url"), ingressWindow: BigInt(w) });
  console.log("AUDIT direct-bearer quota key == coupon quota key ?", Buffer.from(direct!).equals(Buffer.from(quota!)));
  // pre-issuance of whole horizon is permitted
  let pre = 0;
  for (let x = f.grant.fromWindow; x <= f.grant.throughWindow; x++) { if (x === w) continue; const s = await createCoupon(f.issuer.config, x); await f.issuer.issue({ token: f.token, window: x, blindedRequest: s.blindedRequest }); pre++; }
  console.log("AUDIT windows pre-issued in one burst:", pre + 1, "of", f.grant.throughWindow - f.grant.fromWindow + 1);
  console.log("AUDIT issuance ledger columns:", f.db.query("SELECT grant_id, window, length(request) AS reqLen, length(evaluation) AS evalLen FROM admission_coupon_issuance WHERE window=?").get(w));
  console.log("AUDIT blinded request appears in redemption inputs?", Buffer.from(tok).toString("base64url") === state.blindedRequest || Buffer.from(allocKey).toString("base64url") === state.blindedRequest);
  // after token rotation (passkey recovery) an already issued coupon still redeems
  f.auth.rotateToken(f.grant.id);
  expect(await f.issuer.authorize({ privacyPassToken: tok, allocationEd25519PublicKey: allocKey, ingressWindow: BigInt(w) })).not.toBeNull();
  // after the grant expires and is gone, coupon verification still succeeds for its window (no grant lookup at redemption)
  f.clock.now = f.grant.expiresAt + 10_000_000;
  console.log("AUDIT coupon for window", w, "still verifies long after grant expiry:", (await f.issuer.authorize({ privacyPassToken: tok, allocationEd25519PublicKey: allocKey, ingressWindow: BigInt(w) })) !== null);
});
