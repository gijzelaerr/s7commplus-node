/** The kinds of failure. Test them with `instanceof`. */
export class S7CommPlusError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

/** The transport failed or the connection is closed. */
export class ConnectionError extends S7CommPlusError {}

/** The peer sent something this client does not accept. */
export class ProtocolError extends S7CommPlusError {}

/** A reply of a SessionKey session failed its integrity check; the session is closed. */
export class IntegrityError extends S7CommPlusError {}

/** A reply did not arrive in time; the session is closed. */
export class TimeoutError extends S7CommPlusError {}

/** The PLC refused the password. */
export class AuthenticationError extends S7CommPlusError {}

/** The PLC's TLS certificate failed verification or its pin, or the TLS options name no way to check it. */
export class CertificateError extends S7CommPlusError {}

/** The PLC answered with an error for a request or an item. */
export class PLCError extends S7CommPlusError {}

/** Bytes a decoder does not accept, and where. */
export class DecodeError extends ProtocolError {
  constructor(
    readonly offset: number,
    readonly reason: string,
  ) {
    super(`s7commplus: invalid data at offset ${offset}: ${reason}`);
  }
}

/** A non-zero return value of a request, or the error of one item. */
export class ReturnValueError extends PLCError {
  constructor(
    readonly operation: string,
    readonly code: bigint,
  ) {
    super(`s7commplus: ${operation} failed: PLC returned ${showCode(code)} (${describeReturnValue(code)})`);
  }
}

/** A return value or error code as s7commplus-lean and the CLI print it: 0x and upper-case hex. */
export function showCode(code: bigint): string {
  return "0x" + code.toString(16).toUpperCase();
}

/**
 * The fields of a return value, as s7commplus ReturnValue names them: a 16-bit code (or a subsystem's
 * 32-bit code), its subsystem and whether it failed.
 */
export function describeReturnValue(code: bigint): string {
  const source = Number((code >> 32n) & 0xffn);
  const failed = code >> 63n !== 0n;
  const value = source !== 0 ? BigInt.asIntN(32, code) : BigInt.asIntN(16, code);
  let text =
    source !== 0 ? `subsystem 0x${source.toString(16).toUpperCase().padStart(2, "0")} code ${value}` : `code ${value}`;
  if (failed) text += ", error flag set";
  return text;
}

export const connectionError = (message: string): ConnectionError =>
  new ConnectionError(`s7commplus: connection error: ${message}`);
export const protocolError = (message: string): ProtocolError =>
  new ProtocolError(`s7commplus: protocol error: ${message}`);
export const integrityError = (message: string): IntegrityError =>
  new IntegrityError(`s7commplus: integrity error: ${message}`);
export const timeoutError = (message: string): TimeoutError => new TimeoutError(`s7commplus: timeout: ${message}`);
export const authenticationError = (message: string): AuthenticationError =>
  new AuthenticationError(`s7commplus: authentication error: ${message}`);
export const certificateError = (message: string): CertificateError =>
  new CertificateError(`s7commplus: certificate error: ${message}`);
export const plcError = (message: string): PLCError => new PLCError(`s7commplus: PLC error: ${message}`);
