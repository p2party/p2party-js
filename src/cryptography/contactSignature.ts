import {
  checkContactProof,
  fingerprint,
  proofContext,
  type ProofUse,
} from "../contactVerifier";
import {
  contactSuites,
  defaultSigningSuite,
  signingIdentityId,
  type IdentitySigningSuite,
  requireAllowedSigningSuite,
  isContactPqSuite,
  requireContactCredential,
  type ContactCredential,
  type ContactPqSuite,
  type ContactSigningKey,
  type ContactSignatureProvider,
  type SessionContactAuthentication,
} from "../contactIdentity";
import { hexToUint8Array, joinBytes } from "../utils/uint8array";
import { snapshotByteInput } from "./byteInput";
import { newKeyPair } from "./ed25519";
import { keyPairFromMnemonic } from "./mnemonic";
import type { LibCrypto } from "./libcrypto";
import type { HandshakeTransport } from "../handlers/handshakeCore";

const utf8 = new TextEncoder();
const derivationDomain = utf8.encode("p2party/signing-identity/recovery/v1");
const policyDomain = utf8.encode("p2party/session/contact-auth/v1\0");
const exporterDomain = utf8.encode("p2party/session/contact-exporter/v1\0");
type ProviderSource =
  ContactSignatureProvider | (() => Promise<ContactSignatureProvider>);
let configuredProvider: ProviderSource | undefined;
let loadingProvider: Promise<ContactSignatureProvider> | undefined;

/** Named rooms resolve the application's native signer only for a PQ identity. */
export function setContactSignatureProvider(source: ProviderSource): void {
  if (
    typeof source !== "function" &&
    (!source ||
      typeof source.openNativeKey !== "function" ||
      typeof source.verifyNativeSignature !== "function")
  )
    throw new Error("Missing native signature provider");
  configuredProvider = source;
  loadingProvider = undefined;
}

export function getContactSignatureProvider(): Promise<ContactSignatureProvider> {
  const source = configuredProvider;
  if (!source)
    throw new Error(
      "Configure a native signature provider to use this signing identity",
    );
  if (typeof source !== "function") return Promise.resolve(source);
  if (!loadingProvider) {
    const attempt = Promise.resolve().then(source);
    loadingProvider = attempt;
    void attempt.catch(() => {
      if (loadingProvider === attempt) loadingProvider = undefined;
    });
  }
  return loadingProvider;
}

export async function assertContactKeySeed(
  key: ContactSigningKey,
  provider: ContactSignatureProvider,
): Promise<void> {
  requireContactCredential(key);
  const reopened = await ownContactKey(
    key.suite,
    Uint8Array.from(key.seed),
    provider,
  );
  try {
    if (reopened.fingerprint !== key.fingerprint)
      throw new Error("Signing identity does not match the stored seed");
  } finally {
    reopened.seed.fill(0);
  }
}

async function ownContactKey(
  suite: ContactPqSuite,
  seed: Uint8Array,
  provider: ContactSignatureProvider,
): Promise<ContactSigningKey> {
  let transferred = false;
  let signer: ReturnType<ContactSignatureProvider["openNativeKey"]> | undefined;
  try {
    signer = provider.openNativeKey(contactSuites[suite].id, seed);
    if (signer.publicKey.length !== contactSuites[suite].publicKey)
      throw new Error("Invalid native public key");
    const id = await fingerprint(suite, signer.publicKey);
    transferred = true;
    return { suite, fingerprint: id, seed };
  } finally {
    signer?.lock();
    if (!transferred) seed.fill(0);
  }
}

/** Fresh key for an unlinkable group, invitation or pair. */
export function generateContactSigningKey(
  suite: ContactPqSuite,
  provider: ContactSignatureProvider,
) {
  if (!isContactPqSuite(suite))
    throw new Error("Unknown contact signing algorithm");
  requireAllowedSigningSuite(suite);
  return ownContactKey(
    suite,
    crypto.getRandomValues(new Uint8Array(contactSuites[suite].seed)),
    provider,
  );
}

/** Apply the SDK's checked mnemonic and Argon2id derivation, then derive an
 * independent signing key. A different suite gives a different fingerprint. */
export async function restoreContactSigningKey(
  words: string,
  password: string | undefined,
  suite: ContactPqSuite,
  provider: ContactSignatureProvider,
  module?: LibCrypto,
) {
  if (!isContactPqSuite(suite))
    throw new Error("Unknown contact signing algorithm");
  requireAllowedSigningSuite(suite);
  const base = await keyPairFromMnemonic(words, password, module);
  const root = Uint8Array.from(base.secretKey.subarray(0, 32));
  try {
    const master = await crypto.subtle.importKey("raw", root, "HKDF", false, [
      "deriveBits",
    ]);
    const bits = await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-512",
        salt: derivationDomain,
        info: utf8.encode(suite),
      },
      master,
      contactSuites[suite].seed * 8,
    );
    return await ownContactKey(suite, new Uint8Array(bits), provider);
  } finally {
    root.fill(0);
    base.secretKey.fill(0);
  }
}

const accountKeyPair = (key: ContactSigningKey) => ({
  publicKey: hexToUint8Array(signingIdentityId(key)),
  secretKey: key.seed,
});

export async function generateAccountSigningIdentity() {
  const suite = defaultSigningSuite();
  if (suite === "Ed25519") return newKeyPair();
  return accountKeyPair(
    await generateContactSigningKey(suite, await getContactSignatureProvider()),
  );
}

export async function deriveRecoverableSigningIdentity(
  mnemonic: string,
  password?: string,
  suite: IdentitySigningSuite = "Ed25519",
) {
  requireAllowedSigningSuite(suite);
  if (suite === "Ed25519") return keyPairFromMnemonic(mnemonic, password);
  const key = await restoreContactSigningKey(
    mnemonic,
    password,
    suite,
    await getContactSignatureProvider(),
  );
  return accountKeyPair(key);
}

/** Capture both pins and the caller-owned secret before the first await. */
export function captureContactAuth(
  value: SessionContactAuthentication,
): SessionContactAuthentication {
  if (!value || (!value.local && !value.peer))
    throw new Error("Missing contact signing identity");
  const provider = value.provider;
  if (
    !provider ||
    typeof provider.openNativeKey !== "function" ||
    typeof provider.verifyNativeSignature !== "function"
  )
    throw new Error("Missing native signature provider");
  const peer = value.peer && {
    suite: value.peer.suite,
    fingerprint: value.peer.fingerprint,
  };
  if (peer) requireContactCredential(peer);
  if (!value.local) return { peer, provider };
  requireContactCredential(value.local);
  const { suite, fingerprint: id } = value.local;
  const seed = snapshotByteInput(value.local.seed, "contact signing seed", {
    exactLength: contactSuites[suite].seed,
  });
  return { local: { suite, fingerprint: id, seed }, peer, provider };
}
const encodePin = (key?: ContactCredential) =>
  key
    ? joinBytes(
        Uint8Array.of(contactSuites[key.suite].id),
        hexToUint8Array(key.fingerprint),
      )
    : new Uint8Array(33);
export async function bindContactPolicy(
  base: Uint8Array,
  local: ContactCredential | undefined,
  peer: ContactCredential | undefined,
  initiator: boolean,
) {
  // Encode the variable-length original input and both fixed-size pins explicitly.
  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, base.length, false);
  // Normal v4 channel inputs contain four 32-byte values and are longer than this digest.
  const policy = joinBytes(
    policyDomain,
    length,
    base,
    encodePin(initiator ? local : peer),
    encodePin(initiator ? peer : local),
  );
  return new Uint8Array(await crypto.subtle.digest("SHA-256", policy));
}

export async function signContactDigest(
  use: ProofUse,
  local: ContactSigningKey,
  digest: Uint8Array,
  provider: ContactSignatureProvider,
) {
  requireContactCredential(local);
  requireAllowedSigningSuite(local.suite);
  const context = proofContext(use);
  const message = snapshotByteInput(digest, "signing digest", {
    exactLength: 64,
  });
  const suite = contactSuites[local.suite];
  const signer = provider.openNativeKey(suite.id, local.seed);
  try {
    if (
      signer.publicKey.length !== suite.publicKey ||
      (await fingerprint(local.suite, signer.publicKey)) !== local.fingerprint
    )
      throw new Error("The signing key does not match the local fingerprint");
    const signature = signer.sign(message, context);
    if (signature.length !== suite.signature)
      throw new Error("Invalid native signature length");
    return joinBytes(Uint8Array.of(suite.id), signer.publicKey, signature);
  } finally {
    signer.lock();
  }
}
export async function verifyContactDigest(
  use: ProofUse,
  received: Uint8Array,
  peer: ContactCredential,
  digest: Uint8Array,
  provider: ContactSignatureProvider,
) {
  requireAllowedSigningSuite(peer.suite);
  if (
    !(await checkContactProof(use, received, peer, digest, (...args) =>
      provider.verifyNativeSignature(...args),
    ))
  )
    throw new Error(
      "Peer contact proof does not match the pinned identity and session",
    );
}
export async function confirmContactAuthentication(
  transport: HandshakeTransport,
  auth: SessionContactAuthentication,
  root: Uint8Array,
  binding: Uint8Array,
  initiator: boolean,
) {
  // Sign an exporter for this fresh hybrid handshake, never the root itself.
  const rootBytes = Uint8Array.from(root);
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey(
      "raw",
      rootBytes,
      { name: "HMAC", hash: "SHA-512" },
      false,
      ["sign"],
    );
  } finally {
    rootBytes.fill(0);
  }
  const exportFor = async (side: number) =>
    new Uint8Array(
      await crypto.subtle.sign(
        "HMAC",
        key,
        joinBytes(exporterDomain, binding, Uint8Array.of(side)),
      ),
    );
  const [ours, theirs] = await Promise.all([
    exportFor(initiator ? 1 : 2),
    exportFor(initiator ? 2 : 1),
  ]);
  try {
    if (!initiator && auth.peer)
      await verifyContactDigest(
        "session",
        await transport.recv(),
        auth.peer,
        theirs,
        auth.provider,
      );
    if (auth.local)
      await transport.send(
        await signContactDigest("session", auth.local, ours, auth.provider),
      );
    if (initiator && auth.peer)
      await verifyContactDigest(
        "session",
        await transport.recv(),
        auth.peer,
        theirs,
        auth.provider,
      );
  } finally {
    ours.fill(0);
    theirs.fill(0);
  }
}
