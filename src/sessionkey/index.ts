/**
 * The S7CommPlus V1 SessionKey handshake and the V1 password legitimation for real S7-1200 and S7-1500 PLCs (key
 * families 01 and 00), and the primitives of S7-PLCSIM's family 03.
 *
 * A TypeScript port of the s7commplus v1_session_key package, a port of the legacy-challenge half of
 * bonk-dev/HarpoS7 (MIT), itself a clean-room re-implementation of the algorithm in Siemens'
 * OMSp_core_managed.dll. See LICENSE-HarpoS7.
 */
export * from "./authenticator.js";
export { fingerprint } from "./fingerprint.js";
export { fingerprints, publicKey } from "./keys.js";
export { deriveLegitimationChallengeKey, solveLegitimation } from "./legitimation.js";
export * from "./plcsim.js";
export { type Random, cryptoRandom, replayRandom } from "./random.js";
