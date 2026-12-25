import { createHash } from "node:crypto";
import { Socket, connect as netConnect } from "node:net";
import { Duplex } from "node:stream";
import { type ConnectionOptions, type TLSSocket, checkServerIdentity, connect as tlsConnect } from "node:tls";
import { be16, concat, hexOf, readU16 } from "./bytes.js";
import { certificateError, connectionError, S7CommPlusError, timeoutError } from "./errors.js";
import { LocalTSAP, RemoteTSAP } from "./protocol.js";
import type { ChunkSource } from "./stream.js";

/** Bytes that arrive on their own schedule, read with a deadline (ms since the epoch, 0 for none). */
export class ChunkQueue implements ChunkSource {
  private chunks: Uint8Array[] = [];
  private failure: Error | undefined;
  private readonly waiters = new Set<() => void>();

  push(chunk: Uint8Array): void {
    if (chunk.length === 0) return;
    this.chunks.push(chunk);
    this.wake();
  }

  fail(err: Error): void {
    if (!this.failure) this.failure = err;
    this.wake();
  }

  private wake(): void {
    const waiting = [...this.waiters];
    this.waiters.clear();
    for (const w of waiting) w();
  }

  /** Whether there is nothing to receive yet: no chunk and no failure. */
  idle(): boolean {
    return this.chunks.length === 0 && this.failure === undefined;
  }

  async receive(deadline: number): Promise<Uint8Array> {
    for (;;) {
      const chunk = this.chunks.shift();
      if (chunk) return chunk;
      if (this.failure) throw this.failure;
      await this.wait(deadline);
    }
  }

  /** Waits until a chunk or a failure arrives, or signal aborts; throws a timeout at the deadline. */
  async wait(deadline: number, signal?: AbortSignal): Promise<void> {
    if (!this.idle() || signal?.aborted) return;
    await new Promise<void>((resolve, reject) => {
      let timer: NodeJS.Timeout | undefined;
      const waiter = () => {
        if (timer) clearTimeout(timer);
        this.waiters.delete(waiter);
        signal?.removeEventListener("abort", waiter);
        resolve();
      };
      signal?.addEventListener("abort", waiter);
      if (deadline > 0) {
        const ms = Math.max(0, deadline - Date.now());
        timer = setTimeout(() => {
          this.waiters.delete(waiter);
          signal?.removeEventListener("abort", waiter);
          reject(timeoutError("receive timed out"));
        }, ms);
      }
      this.waiters.add(waiter);
    });
  }
}

/** The TPDU size s7commplus requests in its connection request: 1024 bytes. */
const tpduSizeExponent = 0x0a;

export function encodeConnectionRequest(): Uint8Array {
  const tsap = Buffer.from(RemoteTSAP, "latin1");
  const params = [0xc1, 2, ...be16(LocalTSAP), 0xc2, tsap.length, ...tsap, 0xc0, 1, tpduSizeExponent];
  return Uint8Array.from([6 + params.length, 0xe0, 0, 0, 0, 1, 0, ...params]);
}

/**
 * An ISO-on-TCP (RFC 1006) connection: TCP, TPKT framing and COTP class 0. COTP data units go to a sink: the
 * plain chunk queue, or the TLS layer.
 */
export class IsoConnection {
  remoteRef = 0;
  pduSize = 240;
  readonly units = new ChunkQueue();
  private buf: Uint8Array = new Uint8Array(0);
  private closed = false;
  /** Where COTP data units go; the plain queue until TLS starts. */
  sink: (data: Uint8Array) => void = (d) => this.units.push(d);
  private onFailure: (err: Error) => void = (e) => this.units.fail(e);
  private tpkt = new ChunkQueue();

  private constructor(
    readonly socket: Socket,
    readonly timeout: number,
  ) {
    socket.on("data", (d: Buffer) => this.onData(new Uint8Array(d.buffer, d.byteOffset, d.byteLength)));
    socket.on("error", (e) => this.fail(connectionError(`connection failed: ${e.message}`)));
    socket.on("close", () => this.fail(connectionError("the PLC closed the connection")));
  }

  private fail(err: Error): void {
    this.closed = true;
    this.tpkt.fail(err);
    this.onFailure(err);
  }

  static async dial(host: string, port: number, timeout: number): Promise<IsoConnection> {
    const socket = await new Promise<Socket>((resolve, reject) => {
      const s = netConnect({ host, port, noDelay: true, keepAlive: true, keepAliveInitialDelay: 60_000 });
      const timer = setTimeout(() => {
        s.destroy();
        reject(timeoutError(`TCP connection to ${host}:${port} timed out`));
      }, timeout);
      s.once("connect", () => {
        clearTimeout(timer);
        resolve(s);
      });
      s.once("error", (e) => {
        clearTimeout(timer);
        reject(connectionError(`TCP connection to ${host}:${port} failed: ${e.message}`));
      });
    });
    const c = new IsoConnection(socket, timeout);
    try {
      await c.connectCOTP();
    } catch (e) {
      socket.destroy();
      throw e;
    }
    return c;
  }

  /** Splits the TCP stream into TPKT payloads: the first is the connection confirm, then COTP data units. */
  private onData(d: Uint8Array): void {
    this.buf = this.buf.length === 0 ? d.slice() : concat(this.buf, d);
    while (this.buf.length >= 4) {
      const length = readU16(this.buf, 2);
      if (this.buf[0] !== 3 || length < 7) {
        this.fail(connectionError(`invalid TPKT header ${hexOf(this.buf.subarray(0, 4))}`));
        this.socket.destroy();
        return;
      }
      if (this.buf.length < length) return;
      const payload = this.buf.slice(4, length);
      this.buf = this.buf.subarray(length);
      this.tpkt.push(payload);
    }
  }

  private async connectCOTP(): Promise<void> {
    this.writeTPKT(encodeConnectionRequest());
    const payload = await this.tpkt.receive(Date.now() + this.timeout);
    if (payload.length < 7 || payload[1] !== 0xd0) throw connectionError("expected a COTP connection confirm");
    this.remoteRef = readU16(payload, 4);
    let params = payload.subarray(7);
    while (params.length >= 2) {
      const code = params[0]!;
      const length = params[1]!;
      if (2 + length > params.length) break;
      const value = params.subarray(2, 2 + length);
      if (code === 0xc0 && length === 1 && value[0]! >= 7 && value[0]! <= 13) this.pduSize = 1 << value[0]!;
      params = params.subarray(2 + length);
    }
    // From now on every TPKT payload is a COTP data unit.
    void this.pumpUnits();
  }

  private async pumpUnits(): Promise<void> {
    for (;;) {
      let payload: Uint8Array;
      try {
        payload = await this.tpkt.receive(0);
      } catch {
        return;
      }
      if (payload.length < 3 || payload[0] !== 2 || payload[1] !== 0xf0 || (payload[2]! & 0x7f) !== 0) {
        this.fail(connectionError(`expected a COTP data unit, got ${hexOf(payload.subarray(0, 3))}`));
        this.socket.destroy();
        return;
      }
      this.sink(payload.subarray(3));
    }
  }

  writeTPKT(payload: Uint8Array): void {
    if (this.closed) throw connectionError("send failed: not connected");
    if (payload.length + 4 > 0xffff) throw connectionError("TPKT frame too long");
    this.socket.write(concat([3, 0, ...be16(payload.length + 4)], payload));
  }

  /** Sends data as one COTP data unit with the end-of-transmission mark. */
  send(data: Uint8Array): void {
    this.writeTPKT(concat([2, 0xf0, 0x80], data));
  }

  /** Routes failures somewhere else (the TLS layer's queue). */
  setFailureSink(f: (err: Error) => void): void {
    this.onFailure = f;
  }

  close(): void {
    if (this.closed) return;
    try {
      this.writeTPKT(Uint8Array.from([6, 0x80, ...be16(this.remoteRef), 0, 1, 0, 0]));
    } catch {
      // closing anyway
    }
    this.closed = true;
    this.socket.end();
    setTimeout(() => this.socket.destroy(), 1000).unref();
  }
}

/** The RFC 8446 exporter label and length of the OMS secret new-mode legitimation uses (s7commplus _tls). */
export const omsExporterLabel = "EXPERIMENTAL_OMS";
export const omsExporterLength = 32;

/** The largest TLS record chunk sent per COTP data unit, as s7commplus sends them. */
const maxTLSUnit = 1000;

/** The TLS 1.2 suites s7commplus offers (TLS 1.3 uses Node's defaults). */
const s7Ciphers = [
  "ECDHE-RSA-AES128-GCM-SHA256",
  "ECDHE-RSA-AES256-GCM-SHA384",
  "AES128-GCM-SHA256",
  "AES256-GCM-SHA384",
  "AES128-SHA256",
  "TLS_AES_128_GCM_SHA256",
  "TLS_AES_256_GCM_SHA384",
  "TLS_CHACHA20_POLY1305_SHA256",
].join(":");

export interface TLSOptions {
  /** PEM CA certificates to verify the PLC's certificate with; it must also name the host connected to. */
  ca?: string | Buffer | (string | Buffer)[];
  /** The SHA-256 of the PLC certificate (DER) to pin. */
  certFingerprint?: Uint8Array;
  /** Accept any certificate. */
  insecureSkipVerify?: boolean;
  /** A client certificate and key (PEM). */
  cert?: string | Buffer;
  key?: string | Buffer;
}

/** A TLS session inside COTP data units, as S7CommPlus V2/V3 carries it. */
export class TLSLink {
  readonly plain = new ChunkQueue();
  peerFingerprint: Uint8Array | undefined;
  omsSecret: Uint8Array | undefined;
  version = "";
  cipher = "";
  private readonly outgoing: Uint8Array[] = [];
  private writing = false;

  private constructor(readonly socket: TLSSocket) {}

  static async start(iso: IsoConnection, host: string, opts: TLSOptions, timeout: number): Promise<TLSLink> {
    if (!opts.ca && !opts.certFingerprint && !opts.insecureSkipVerify) {
      throw certificateError("TLS needs a CA, a certificate fingerprint or insecureSkipVerify");
    }
    if (opts.certFingerprint && opts.certFingerprint.length !== 32) {
      throw certificateError("the certificate fingerprint must be a 32-byte SHA-256 digest");
    }
    const unit = Math.min(maxTLSUnit, iso.pduSize - 3);
    const duplex = new Duplex({
      read() {},
      write(chunk: Buffer, _encoding, callback) {
        try {
          for (let sent = 0; sent < chunk.length; sent += unit) iso.send(chunk.subarray(sent, sent + unit));
          callback();
        } catch (e) {
          callback(e as Error);
        }
      },
    });
    iso.sink = (d) => duplex.push(Buffer.from(d));
    const options: ConnectionOptions = {
      socket: duplex,
      minVersion: "TLSv1.2",
      ciphers: s7Ciphers,
      ecdhCurve: "X25519",
      rejectUnauthorized: opts.ca !== undefined,
      ca: opts.ca,
      cert: opts.cert,
      key: opts.key,
      // Node would check the name of the socket it was given, which has none.
      checkServerIdentity: (_, cert) => (opts.ca === undefined ? undefined : checkServerIdentity(host, cert)),
    };
    if (opts.ca !== undefined && !/^[0-9.]+$|:/.test(host)) options.servername = host;
    const socket = tlsConnect(options);
    const link = new TLSLink(socket);
    iso.setFailureSink((e) => {
      link.plain.fail(e);
      socket.destroy();
    });
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        socket.destroy();
        reject(timeoutError("TLS handshake timed out"));
      }, timeout);
      socket.once("secureConnect", () => {
        clearTimeout(timer);
        resolve();
      });
      socket.once("error", (e: Error & { code?: string }) => {
        clearTimeout(timer);
        if (e instanceof S7CommPlusError) reject(e);
        else if (e.code?.startsWith("ERR_TLS_CERT") || /certificate|self.signed|CERT_/i.test(e.message)) {
          reject(certificateError(`PLC TLS certificate failed verification: ${e.message}`));
        } else reject(connectionError(`TLS handshake with the PLC did not complete: ${e.message}`));
      });
    });
    const peer = socket.getPeerCertificate(true);
    if (peer && peer.raw) link.peerFingerprint = new Uint8Array(createHash("sha256").update(peer.raw).digest());
    if (opts.certFingerprint) {
      if (!link.peerFingerprint) {
        socket.destroy();
        throw certificateError("PLC did not present a TLS certificate to pin");
      }
      if (hexOf(link.peerFingerprint) !== hexOf(opts.certFingerprint)) {
        socket.destroy();
        throw certificateError(
          `PLC TLS certificate does not match the pinned fingerprint (expected ${hexOf(opts.certFingerprint)}, got ${hexOf(link.peerFingerprint)})`,
        );
      }
    }
    link.version = socket.getProtocol() ?? "";
    link.cipher = socket.getCipher()?.standardName ?? "";
    if (link.version === "TLSv1.3") {
      link.omsSecret = new Uint8Array(
        socket.exportKeyingMaterial(omsExporterLength, omsExporterLabel, Buffer.alloc(0)),
      );
    }
    socket.on("data", (d: Buffer) => link.plain.push(new Uint8Array(d)));
    socket.on("error", (e) => link.plain.fail(connectionError(`TLS receive failed: ${e.message}`)));
    socket.on("close", () => link.plain.fail(connectionError("the TLS session closed")));
    return link;
  }

  /**
   * Sends a frame in TLS records of its own. Node puts writes that wait for an earlier one together into one record, and
   * whether a PLC takes two requests from one record is not known.
   */
  send(frame: Uint8Array): void {
    this.outgoing.push(frame);
    if (!this.writing) this.writeNext();
  }

  private writeNext(): void {
    const frame = this.outgoing.shift();
    this.writing = frame !== undefined;
    if (frame) this.socket.write(frame, () => this.writeNext());
  }

  close(): void {
    this.socket.destroy();
  }
}
