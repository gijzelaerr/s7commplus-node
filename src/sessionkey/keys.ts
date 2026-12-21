import { fromHex } from "../bytes.js";
import { type Family, FamilyPlcsim, FamilyS71200, FamilyS71500 } from "./authenticator.js";
import { publicKeys } from "./keysData.js";

/** The public key and family for the fingerprint a PLC advertises in its CreateObject reply ("FF:HHHHHHHHHHHHHHHH"). */
export function publicKey(fingerprint: string): { key: Uint8Array; family: Family } {
  if (fingerprint.length !== 19 || fingerprint[2] !== ":")
    throw new Error(`sessionkey: invalid fingerprint "${fingerprint}"`);
  if (!/^[0-9a-fA-F]{2}$/.test(fingerprint.slice(0, 2))) {
    throw new Error(`sessionkey: invalid family in fingerprint "${fingerprint}"`);
  }
  const family = parseInt(fingerprint.slice(0, 2), 16);
  if (family !== FamilyS71500 && family !== FamilyS71200 && family !== FamilyPlcsim) {
    throw new Error(
      `sessionkey: unsupported key family ${family.toString(16).padStart(2, "0").toUpperCase()} in fingerprint "${fingerprint}"`,
    );
  }
  const key = publicKeys.get(fingerprint.toUpperCase());
  if (key === undefined) throw new Error(`sessionkey: no public key for fingerprint "${fingerprint}"`);
  return { key: fromHex(key), family };
}

/**
 * The bundled public keys of a key family, sorted: the candidates to try when a PLC names only its family, or no
 * key at all (s7commplus fingerprints_for_family).
 */
export function fingerprints(family: Family): string[] {
  const prefix = family.toString(16).padStart(2, "0").toUpperCase() + ":";
  return [...publicKeys.keys()].filter((f) => f.startsWith(prefix)).sort();
}
