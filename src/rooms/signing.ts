import {
  contactSuites,
  isContactPqSuite,
  type IdentitySigningSuite,
} from "../session/session";
import { signingAlgorithmEnabled } from "./cryptoPolicy";
import { roomContactProvider } from "./services";

export type SigningAlgorithm = IdentitySigningSuite;
export const signingAlgorithms: readonly SigningAlgorithm[] = [
  "Ed25519",
  ...Object.keys(contactSuites).filter(isContactPqSuite),
];
/** The configured policy's signing algorithms, in the SDK's suite order. */
export const enabledSigningAlgorithms = (): SigningAlgorithm[] =>
  signingAlgorithms.filter((suite) => signingAlgorithmEnabled(suite));
export const defaultSigningAlgorithm = (): SigningAlgorithm =>
  enabledSigningAlgorithms()[0] ?? "Ed25519";

export function requireSigningAlgorithm(suite: SigningAlgorithm) {
  if (!signingAlgorithmEnabled(suite))
    throw new Error(
      suite +
        " is retired in this release. Choose an enabled signing algorithm.",
    );
}
/** The application's native ML-DSA and SLH-DSA signer. */
export const nativeContactProvider = roomContactProvider;
