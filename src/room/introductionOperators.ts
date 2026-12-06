import { stunHost } from "./introductionLookup";
import { operatorOrigin, operatorName } from "./roomOptions";
import { INTRODUCTION_OPERATORS_KEY } from "../browserStorage";
/** The two participants can read these public hints before making any request. */
export type IntroductionOperator = {
  name: string;
  origin: string;
  key: string;
  store: string;
  lookup?: string;
};
export type OperatorPair = [IntroductionOperator, IntroductionOperator];
export type OperatorService = { kind: "operators"; operators: OperatorPair };

export function operatorFields({
  name,
  origin,
  key,
  store,
  lookup,
}: IntroductionOperator) {
  return [name, origin, key, store, ...(lookup ? [lookup] : [])];
}
export function readOperators(fields: unknown): OperatorPair {
  if (!Array.isArray(fields) || fields.length !== 2)
    throw Error("This invitation is incomplete. Ask for a new link.");
  const read = (item: unknown): IntroductionOperator => {
    if (!Array.isArray(item) || (item.length !== 4 && item.length !== 5))
      throw Error("Invalid introduction operator.");
    const [name, directory, key, store, lookup] = item;
    if (
      (item.length === 5 &&
        (typeof lookup !== "string" ||
          lookup.length > 512 ||
          !stunHost(lookup))) ||
      !operatorName(name) ||
      !operatorOrigin(directory) ||
      !operatorOrigin(store) ||
      typeof key !== "string" ||
      !/^ed25519\.[A-Za-z0-9_-]{43}$/.test(key)
    )
      throw Error("Invalid introduction operator.");
    return { name, origin: directory, key, store, ...(lookup && { lookup }) };
  };
  const pair: OperatorPair = [read(fields[0]), read(fields[1])];
  if (
    pair[0].key === pair[1].key ||
    pair[0].origin === pair[1].origin ||
    pair[0].store === pair[1].store
  )
    throw Error(
      "Choose two distinct operator keys, directory addresses and stores.",
    );
  return pair;
}
export const operatorConsent = (pair: OperatorPair) =>
  "urn:p2party:introduction-operators:" +
  encodeURIComponent(JSON.stringify(pair.map(operatorFields)));

export function savedOperators(): OperatorService | undefined {
  try {
    const saved = localStorage.getItem(INTRODUCTION_OPERATORS_KEY);
    if (saved)
      return { kind: "operators", operators: readOperators(JSON.parse(saved)) };
  } catch {
    /* An incomplete preference cannot authorize a connection. */
  }
  return undefined;
}
export function saveOperators(service?: OperatorService) {
  try {
    if (service)
      localStorage.setItem(
        INTRODUCTION_OPERATORS_KEY,
        JSON.stringify(service.operators.map(operatorFields)),
      );
    else localStorage.removeItem(INTRODUCTION_OPERATORS_KEY);
  } catch {
    /* The active room still has the selected pair. */
  }
}
