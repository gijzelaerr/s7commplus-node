// Python's str(), repr() and %-formatting of the values an alarm text interpolates, for the conversions
// alarm texts use.

/** A decoded associated value: an integer, a float, a bool or a string. */
export type PyValue = { int: bigint } | { float: number } | { bool: boolean } | { str: string };

/** Python's repr() of a float: the shortest round-trip digits, in exponent form below 1e-4 and from 1e16. */
export function pythonFloatRepr(f: number): string {
  if (Number.isNaN(f)) return "nan";
  if (f === Infinity) return "inf";
  if (f === -Infinity) return "-inf";
  const a = Math.abs(f);
  if (a !== 0 && (a < 1e-4 || a >= 1e16)) {
    const s = f.toExponential();
    const [mantissa, exp] = s.split("e") as [string, string];
    const sign = exp[0] === "-" ? "-" : "+";
    let digits = exp.replace(/^[+-]/, "").replace(/^0+/, "");
    if (digits.length < 2) digits = "0".repeat(2 - digits.length) + digits;
    return mantissa + "e" + sign + digits;
  }
  if (Object.is(f, -0)) return "-0.0";
  let s = String(f);
  if (s.includes("e")) s = expandExponent(s);
  if (!s.includes(".")) s += ".0";
  return s;
}

function expandExponent(s: string): string {
  // Number#toString uses exponent form from 1e21; Python's repr switches at 1e16 (handled above).
  const [m, e] = s.split("e") as [string, string];
  const exp = Number(e);
  const negative = m.startsWith("-");
  const digits = m.replace("-", "").replace(".", "");
  const point =
    (m.replace("-", "").indexOf(".") === -1 ? m.replace("-", "").length : m.replace("-", "").indexOf(".")) + exp;
  let out =
    point >= digits.length
      ? digits + "0".repeat(point - digits.length)
      : digits.slice(0, point) + "." + digits.slice(point);
  if (point <= 0) out = "0." + "0".repeat(-point) + digits;
  return (negative ? "-" : "") + out;
}

/** Python's str() (or repr()) of a decoded associated value. */
export function pythonStr(v: PyValue, repr: boolean): string {
  if ("int" in v) return v.int.toString();
  if ("bool" in v) return v.bool ? "True" : "False";
  if ("float" in v) return pythonFloatRepr(v.float);
  if (repr) return "'" + v.str.replaceAll("\\", "\\\\").replaceAll("'", "\\'") + "'";
  return v.str;
}

function intOf(v: PyValue): bigint | undefined {
  if ("int" in v) return v.int;
  if ("bool" in v) return v.bool ? 1n : 0n;
  if ("float" in v) {
    if (!Number.isFinite(v.float) || Math.abs(v.float) >= 2 ** 63) return undefined;
    return BigInt(Math.trunc(v.float));
  }
  return undefined;
}

function floatOf(v: PyValue): number | undefined {
  if ("int" in v) return Number(v.int);
  if ("bool" in v) return v.bool ? 1 : 0;
  if ("float" in v) return v.float;
  return undefined;
}

interface Spec {
  minus: boolean;
  plus: boolean;
  space: boolean;
  alt: boolean;
  zero: boolean;
  width: number;
}

function pad(body: string, sign: string, prefix: string, spec: Spec, numeric: boolean): string {
  const length = sign.length + prefix.length + [...body].length;
  if (length >= spec.width) return sign + prefix + body;
  const fill = spec.width - length;
  if (spec.minus) return sign + prefix + body + " ".repeat(fill);
  if (spec.zero && numeric) return sign + prefix + "0".repeat(fill) + body;
  return " ".repeat(fill) + sign + prefix + body;
}

function signOf(negative: boolean, spec: Spec): string {
  if (negative) return "-";
  if (spec.plus) return "+";
  if (spec.space) return " ";
  return "";
}

function expForm(x: number, precision: number, upper: boolean, alt: boolean): string {
  let s = x.toExponential(precision);
  let [m, e] = s.split("e") as [string, string];
  if (alt && precision === 0) m += ".";
  const sign = e[0] === "-" ? "-" : "+";
  let digits = e.replace(/^[+-]/, "");
  if (digits.length < 2) digits = "0" + digits;
  s = m + "e" + sign + digits;
  return upper ? s.toUpperCase() : s;
}

function generalForm(x: number, precision: number, upper: boolean, alt: boolean): string {
  const p = precision === 0 ? 1 : precision;
  if (x === 0) {
    const zero = alt ? "0." + "0".repeat(p - 1) : "0";
    return zero;
  }
  const exp = Number(x.toExponential(p - 1).split("e")[1]);
  let s: string;
  if (exp < -4 || exp >= p) {
    s = expForm(x, p - 1, upper, alt);
    if (!alt) {
      const [m, e] = s.split(/e/i) as [string, string];
      s = (m.includes(".") ? m.replace(/\.?0+$/, "") : m) + (upper ? "E" : "e") + e;
    }
  } else {
    s = x.toFixed(Math.max(0, p - 1 - exp));
    if (!alt && s.includes(".")) s = s.replace(/\.?0+$/, "");
    if (alt && !s.includes(".")) s += ".";
  }
  return s;
}

const percentSpec = /^%([-+ #0]*)(\d*)(?:\.(\d*))?[hlL]?([diouxXeEfFgGcrsa])(.*)$/s;

/**
 * Formats one value with a Python %-format, for the conversions alarm texts use; undefined where Python
 * raises or the format is one this does not handle.
 */
export function pythonPercent(format: string, v: PyValue): string | undefined {
  const m = percentSpec.exec(format);
  if (!m) return undefined;
  const [, flags = "", width = "", precision, conv = "", rest = ""] = m;
  if (rest.includes("%")) return undefined; // a second conversion needs a tuple in Python
  const spec: Spec = {
    minus: flags.includes("-"),
    plus: flags.includes("+"),
    space: flags.includes(" "),
    alt: flags.includes("#"),
    zero: flags.includes("0"),
    width: width === "" ? 0 : Number(width),
  };
  let out: string;
  switch (conv) {
    case "d":
    case "i":
    case "u": {
      const n = intOf(v);
      if (n === undefined) return undefined;
      let body = (n < 0n ? -n : n).toString();
      if (precision !== undefined) body = body.padStart(Number(precision), "0");
      out = pad(body, signOf(n < 0n, spec), "", spec, true);
      break;
    }
    case "o":
    case "x":
    case "X": {
      if (!("int" in v) && !("bool" in v)) return undefined;
      const n = intOf(v)!;
      const magnitude = n < 0n ? -n : n;
      let body = magnitude.toString(conv === "o" ? 8 : 16);
      if (conv === "X") body = body.toUpperCase();
      if (precision !== undefined) body = body.padStart(Number(precision), "0");
      const prefix = spec.alt ? (conv === "o" ? "0o" : conv === "x" ? "0x" : "0X") : "";
      out = pad(body, signOf(n < 0n, spec), prefix, spec, true);
      break;
    }
    case "e":
    case "E":
    case "f":
    case "F":
    case "g":
    case "G": {
      const f = floatOf(v);
      if (f === undefined) return undefined;
      const p = precision === undefined ? 6 : Number(precision);
      const negative = f < 0 || Object.is(f, -0);
      const x = Math.abs(f);
      let body: string;
      if (!Number.isFinite(x)) body = Number.isNaN(x) ? "nan" : "inf";
      else if (conv === "e" || conv === "E") body = expForm(x, p, conv === "E", spec.alt);
      else if (conv === "f" || conv === "F") body = x.toFixed(p) + (spec.alt && p === 0 ? "." : "");
      else body = generalForm(x, p, conv === "G", spec.alt);
      if (conv === "E" || conv === "F" || conv === "G") body = body.toUpperCase();
      out = pad(body, signOf(negative && !Number.isNaN(f), spec), "", spec, Number.isFinite(x));
      break;
    }
    case "s":
    case "r":
    case "a": {
      let s = pythonStr(v, conv !== "s");
      if (precision !== undefined) s = [...s].slice(0, Number(precision)).join("");
      out = pad(s, "", "", spec, false);
      break;
    }
    case "c": {
      let ch: string;
      if ("int" in v) {
        if (v.int < 0n || v.int > 0x10ffffn) return undefined;
        ch = String.fromCodePoint(Number(v.int));
      } else if ("bool" in v) {
        ch = String.fromCodePoint(v.bool ? 1 : 0);
      } else if ("str" in v) {
        const rs = [...v.str];
        if (rs.length !== 1) return undefined;
        ch = rs[0]!;
      } else {
        return undefined;
      }
      out = pad(ch, "", "", spec, false);
      break;
    }
    default:
      return undefined;
  }
  return out + rest;
}
