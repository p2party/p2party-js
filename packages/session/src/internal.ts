/**
 * @p2party/session/internal: for the @p2party packages above the session,
 * not for an application. package.json marks it internal ("p2party"
 * "internal") and names the packages that may import it.
 *
 * Not covered by semver: it may change in any release, including a patch.
 *
 * An application deletes what p2party stores with `purge()` of
 * `@p2party/rooms`, or the identity alone with `purgeIdentity` of
 * `@p2party/session/identity`.
 */
export { purgeStorage } from "./purge";
export type { PurgeTargets } from "./db/types";
