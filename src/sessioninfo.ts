import { Cursor } from "./cursor.js";
import * as P from "./protocol.js";

/**
 * The ServerSession.Role bit seen set on secured (SessionKey-protected) PLCs in TIA Portal captures (s7commplus
 * SERVER_SESSION_ROLE_SECURED_BIT; not verified on a PLC).
 */
export const ServerSessionRoleSecuredBit = 0x20000000;

// The ServerSessionVersion elements of the OMS versions (s7commplus legitimation.py).
const sessionVersionSystemOMS = 315;
const sessionVersionProjectOMS = 316;

/**
 * The OMS version of a session: SystemOMS (64..448, V1..V7) and the loaded project's ProjectOMS, where an
 * explicit 0 means no project is loaded.
 */
export interface OMSVersion {
  system: number;
  /** Undefined when the PLC did not send it. */
  project: number | undefined;
}

/** The OMS versions of a ServerSessionVersion; undefined when it carries no SystemOMS. */
export function sessionOMSVersion(raw: Uint8Array): OMSVersion | undefined {
  const elements = structElementUints(raw);
  const system = elements.get(sessionVersionSystemOMS);
  if (system === undefined) return undefined;
  return { system, project: elements.get(sessionVersionProjectOMS) };
}

/**
 * Walks the elements of a struct value ([flags][STRUCT][u32 id] elements... terminator) at their boundaries and
 * returns the UDINT ones by key. It stops at the terminator, at an element it cannot size, or at damage
 * (s7commplus iter_struct_elements).
 */
export function structElementUints(raw: Uint8Array): Map<number, number> {
  const out = new Map<number, number>();
  if (raw.length < 2 || raw[1] !== P.TypeStruct) return out;
  const c = new Cursor(raw, 6);
  try {
    while (c.offset < raw.length) {
      const key = c.vu32();
      if (key === 0 || c.remaining() < 2) return out;
      const flags = raw[c.offset]!;
      const datatype = raw[c.offset + 1]!;
      c.offset += 2;
      if ((flags & 0x10) === 0 && datatype === P.TypeUDInt) {
        out.set(key, c.vu32());
      } else if (
        (flags & 0x10) === 0 &&
        (datatype === P.TypeWString || datatype === P.TypeBlob || datatype === P.TypeS7String)
      ) {
        const length = c.vu32();
        if (length > c.remaining()) return out;
        c.offset += length;
      } else {
        return out;
      }
    }
  } catch {
    return out;
  }
  return out;
}
