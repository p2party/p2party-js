import "./support/environment";
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import {
  createSession,
  generateSessionIdentity,
} from "../../src/session/session";
import { roomCryptoEnabled } from "../../src/rooms/cryptoPolicy";
import { GROUP_ENVELOPE_SUITE } from "../../src/rooms/groupEnvelopeApi";
import {
  GROUP_MESSAGE_POLICY,
  GROUP_SESSION_POLICY,
  groupPolicyDigest,
} from "../../src/rooms/groupMessagePolicy";
import { rollingBytes, rollingHash } from "../../src/rooms/rollingGroupKeys";
import {
  verifyRollingChain,
  verifyRollingGenesis,
} from "../../src/rooms/rollingGroupMembership";
import { group } from "./support/rollingGroup";

const wasmBinary = readFileSync(
  new URL("../../src/crypto/libcrypto.wasm", import.meta.url),
);

describe("the certified group message policy", () => {
  test("the founder certifies the envelope suite and the hop suite in the genesis", async () => {
    const { chain, view } = await group(2);
    expect(chain.genesis.messagePolicy).toEqual({
      envelope: GROUP_ENVELOPE_SUITE,
      hop: "hybrid-mlkem1024",
    });
    expect((await verifyRollingChain(chain, view.anchor)).head).toBe(view.head);
  });

  test("a genesis without the policy or with any altered value is rejected", async () => {
    const { host, chain, view } = await group(1);
    const { messagePolicy, ...missing } = chain.genesis;
    expect(messagePolicy).toBe(GROUP_MESSAGE_POLICY);
    await expect(verifyRollingGenesis(missing)).rejects.toThrow();
    await expect(
      verifyRollingGenesis({ ...chain.genesis, messagePolicy: null }),
    ).rejects.toThrow("message policy");
    const altered = [
      { envelope: "x25519-mlkem768-envelope-v1", hop: "hybrid-mlkem1024" },
      { envelope: GROUP_ENVELOPE_SUITE, hop: "hybrid-mlkem768" },
      { envelope: GROUP_ENVELOPE_SUITE },
      { ...GROUP_MESSAGE_POLICY, extra: true },
    ];
    for (const policy of altered) {
      await expect(
        verifyRollingGenesis({ ...chain.genesis, messagePolicy: policy }),
      ).rejects.toThrow("message policy");
      // A founder who signs a different policy still names an unsupported group.
      const fields = [
        view.roomId,
        [host.card.identity, host.card.fingerprint, host.card.name ?? ""],
        ["message-policy", policy.envelope, policy.hop],
      ];
      const signature = await host.signer.sign(rollingBytes("founder", fields));
      await expect(
        verifyRollingGenesis({
          ...chain.genesis,
          messagePolicy: policy,
          signature,
        }),
      ).rejects.toThrow("message policy");
      // The anchor carried by every invitation also commits to the policy.
      if ("extra" in policy) continue;
      expect(await rollingHash("genesis", fields)).not.toBe(view.anchor);
    }
  });

  test("the founding anchor and signature cover the policy fields", async () => {
    const { host, chain, view } = await group(1);
    const withoutPolicy = [
      view.roomId,
      [host.card.identity, host.card.fingerprint, host.card.name ?? ""],
    ];
    const signature = await host.signer.sign(
      rollingBytes("founder", withoutPolicy),
    );
    await expect(
      verifyRollingGenesis({ ...chain.genesis, signature }),
    ).rejects.toThrow("signature");
    expect(await rollingHash("genesis", withoutPolicy)).not.toBe(view.anchor);
  });

  test("the policy digest is SHA-512 over the canonical encoding", async () => {
    const digest = await groupPolicyDigest();
    expect(digest.length).toBe(64);
    const expected = new Uint8Array(
      await crypto.subtle.digest(
        "SHA-512",
        new TextEncoder().encode(
          JSON.stringify([
            "p2party/rolling-membership/v6",
            "message-policy",
            "message-policy",
            GROUP_ENVELOPE_SUITE,
            "hybrid-mlkem1024",
          ]),
        ),
      ),
    );
    expect(digest).toEqual(expected);
  });

  test("group hop sessions complete an ML-KEM-1024 hybrid handshake", async () => {
    expect(GROUP_SESSION_POLICY.pqMode).toBe(GROUP_MESSAGE_POLICY.hop);
    expect(roomCryptoEnabled(GROUP_SESSION_POLICY)).toBe(true);
    const [a, b] = await Promise.all([
      generateSessionIdentity({ wasmBinary }),
      generateSessionIdentity({ wasmBinary }),
    ]);
    const queues = [[], []] as Uint8Array[][];
    const waiting = [[], []] as ((bytes: Uint8Array) => void)[][];
    const transport = (out: number) => ({
      send(bytes: Uint8Array) {
        const wake = waiting[out].shift();
        if (wake) wake(bytes);
        else queues[out].push(bytes);
      },
      recv: () =>
        queues[1 - out].length
          ? Promise.resolve(queues[1 - out].shift()!)
          : new Promise<Uint8Array>((wake) => waiting[1 - out].push(wake)),
    });
    const pins = [new Uint8Array(32).fill(1), new Uint8Array(32).fill(2)];
    const channelId = new TextEncoder().encode("p2party/incremental-group/v5");
    const [initiator, responder] = await Promise.all(
      [a, b].map((identity, i) =>
        createSession({
          role: i ? "responder" : "initiator",
          identity,
          peerIdentityEd25519PublicKey: (i ? a : b).ed25519PublicKey,
          channel: {
            channelId,
            localFingerprint: pins[i],
            remoteFingerprint: pins[1 - i],
          },
          transport: transport(i),
          mode: GROUP_SESSION_POLICY.authMode,
          pqMode: GROUP_SESSION_POLICY.pqMode,
          crypto: { wasmBinary },
        }),
      ),
    );
    expect(initiator.pqMode).toBe("hybrid-mlkem1024");
    expect(responder.pqMode).toBe("hybrid-mlkem1024");
    const sealed = await initiator.encrypt(new TextEncoder().encode("hop"));
    expect(new TextDecoder().decode(await responder.decrypt(sealed))).toBe(
      "hop",
    );
    await Promise.all([initiator.destroy(), responder.destroy()]);
  });
});
