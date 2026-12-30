import { type Alarm, type AlarmEvent, decodeAlarmEvent, decodeAlarmExplore, pythonUTF8 } from "./alarm.js";
import { BlockProperties, BlockPropertyAttributes, decodeBlockProperties } from "./blockprops.js";
import { createHash } from "node:crypto";
import { CommentAttributes, CommentCollector, Comments } from "./comments.js";
import { Cursor } from "./cursor.js";
import { type DeviceInfo, parseDeviceString } from "./devices.js";
import {
  ConnectionError,
  PLCError,
  ProtocolError,
  ReturnValueError,
  S7CommPlusError,
  TimeoutError,
  authenticationError,
  connectionError,
  integrityError,
  protocolError,
  showCode,
  timeoutError,
} from "./errors.js";
import { exploreItems } from "./explore.js";
import {
  type LeafValue,
  type TagValue,
  assembleValue,
  decodeTagValue,
  encodeTagValue,
  isMember,
  splitValue,
  tagPValue,
} from "./values.js";
import {
  type DataBlock,
  type SymbolInfo,
  TagCatalog,
  type TagRoot,
  type TagSource,
  defaultTagCheckInterval,
  idTypeModificationTime,
  inRoot,
  typeTimes,
} from "./tagcatalog.js";
import { type ZlibDictionaries, findAndDecompress } from "./explorexml.js";
import {
  CPUState,
  IDCPUCommonTime,
  IDIM0Data,
  IDIM1Data,
  IDIM2Data,
  IDIM3Data,
  IDNativeTheCPUCommon,
  IDNativeTheIMData,
  type Identification,
  OperatingStateRequest,
  buildClockWritePayload,
  buildOperatingStatePayload,
  cpuStateOf,
  decodeIMRecord,
  variableReply,
} from "./identification.js";
import {
  FragmentVerifier,
  ReplyIntegrity,
  buildActivationPayload,
  buildChallengeReadPayload,
  buildLegacyLegitimationPayload,
  buildLegitimationPayload,
  buildNewLegitimationPayload,
  checkLegitimationReply,
  checkTLSLegitimationReply,
  encodeSecurityKey,
  errNoSessionKey,
  legacyLegitimationResponse,
  newLegitimationResponse,
  responseIntegrity,
  stripIntegrity,
  tlsResponseIntegrity,
} from "./keyed.js";
import {
  type Address,
  type ItemResult,
  type ResponseHeader,
  type WriteItem,
  areaAddress,
  buildExplorePayload,
  buildGetVarSubstreamedPayload,
  buildReadPayload,
  buildSetVariablePayload,
  buildWritePayload,
  checkSize,
  dbAddress,
  decodeReadReply,
  decodeWriteReply,
  returnValueOf,
} from "./message.js";
import { type Notification, decodeNotification } from "./notification.js";
import { ProgramObject, collectProgramObjects, decodeObjectName } from "./program.js";
import * as P from "./protocol.js";
import { type Pending, Session, isKeyID, stripPaomString } from "./session.js";
import { type OMSVersion, ServerSessionRoleSecuredBit, sessionOMSVersion } from "./sessioninfo.js";
import { type Family, FamilyPlcsim, FamilyS71200, FamilyS71500, authenticate } from "./sessionkey/authenticator.js";
import { fingerprints, publicKey } from "./sessionkey/keys.js";
import { solveLegitimation } from "./sessionkey/legitimation.js";
import { authenticatePlcsim, solvePlcsimLegitimation } from "./sessionkey/plcsim.js";
import { cryptoRandom } from "./sessionkey/random.js";
import { patchPlcsimServerSessionVersion } from "./plcsimecho.js";
import {
  LegitimationMode,
  decideLegitimationMode,
  decodeLegitimationChallenge,
  decodeProtectionLevel,
  sessionVersionString,
} from "./sessionversion.js";
import {
  PduStream,
  checkSystemEvent,
  classifyIncoming,
  incomingNotification,
  incomingStale,
  incomingUnexpected,
  maxStaleRepliesPerWait,
  maxSystemEventsPerReply,
  plainFragment,
  type FragmentFn,
} from "./stream.js";
import {
  type SubscriptionItem,
  buildAlarmExplorePayload,
  buildAlarmSubscriptionPayload,
  buildDeleteSubscriptionPayload,
  buildSubscriptionPayload,
  idSubscriptionCreditLimit,
  notificationSubscription,
  objectIDsOf,
} from "./subscription.js";
import { type TypeObject, collectTypeObjects, resolveName } from "./symbols.js";
import { ChunkQueue, IsoConnection, TLSLink, type TLSOptions } from "./transport.js";
import { Item, ItemKind } from "./tree.js";
import { Value, ValueKind, blobValue } from "./value.js";

/** Batch limits of multi-item reads and writes. */
export interface Limits {
  /** Items per request; 0 or less turns the limit off. Default 50. */
  maxItems?: number;
  /** Bytes per request frame; 0 or less turns the limit off. Default 900. */
  maxRequestBytes?: number;
}

/** Connection options; times are in milliseconds. */
export interface ClientOptions {
  /**
   * How many of the requests a large read is split into may be on their way at once. Default 8. 1 waits for each reply
   * before the next request, as writes always do.
   */
  maxParallel?: number;
  /** TCP, COTP, TLS and session setup steps. Default 5000. */
  timeout?: number;
  /** Each request. Default: timeout. */
  requestTimeout?: number;
  /** EXPLORE requests, which can be large. Default 30000. */
  exploreTimeout?: number;
  limits?: Limits;
  /** Whether EXPLORE replies carry an ExploreId before their objects; undefined guesses from the reply. */
  exploreHeader?: boolean;
  /** Legitimates the session: after a V1 SessionKey setup, or over TLS with the exchange the firmware expects. */
  password?: string;
  /**
   * The ServerSession.Role to ask the PLC for. Default: none is sent. 2 is what an HMI sends; 1 is what TIA Portal
   * sends, and with it an S7-1200 was reported to refuse the client while TIA Portal is online.
   */
  sessionRole?: number;
  /** A UMAC user for the new TLS legitimation. */
  username?: string;
  /** Runs the session over TLS inside COTP (S7CommPlus V2/V3). */
  tls?: TLSOptions;
  /** The peer is the s7commplus-python emulator, whose replies differ from a controller's in places. */
  emulator?: boolean;
  /** Reconnects once and retries an operation that failed because the connection dropped. */
  autoReconnect?: boolean;
  /** The least time between two automatic reconnects. Default 1000. */
  autoReconnectMinInterval?: number;
  /**
   * How old the kept tag names may be. The client reads the data-block list and the type information once and
   * resolves names from them. Before a read by name it compares the named blocks with the PLC program if that was last
   * done longer ago than this, or on an earlier session; before a write by name it always does. 0 for the default 10
   * seconds; negative turns the comparisons off, for reads and writes, so that only refreshTagCatalog notices a new
   * program.
   */
  tagCheckInterval?: number;
  /** SessionKey renewal interval: 0 for the default 25 minutes, negative for none. */
  sessionKeyRenewal?: number;
  /** The public key ("FF:KEYID") for a PLC that names only its key family or none. */
  sessionKeyFingerprint?: string;
  /** Test hook: this key2 instead of a random one, so the session key matches an emulator's. */
  testKey2?: Uint8Array;
}

interface Resolved {
  timeout: number;
  requestTimeout: number;
  exploreTimeout: number;
  maxItems: number;
  maxRequestBytes: number;
  maxParallel: number;
  autoReconnectMinInterval: number;
  tagCheckInterval: number;
  o: ClientOptions;
}

function resolve(o: ClientOptions): Resolved {
  const timeout = o.timeout && o.timeout > 0 ? o.timeout : 5000;
  return {
    timeout,
    requestTimeout: o.requestTimeout && o.requestTimeout > 0 ? o.requestTimeout : timeout,
    exploreTimeout: o.exploreTimeout && o.exploreTimeout > 0 ? o.exploreTimeout : 30_000,
    maxItems: Math.max(0, o.limits?.maxItems ?? 50),
    maxRequestBytes: Math.max(0, o.limits?.maxRequestBytes ?? 900),
    maxParallel: Math.max(1, o.maxParallel ?? 8),
    autoReconnectMinInterval:
      o.autoReconnectMinInterval && o.autoReconnectMinInterval > 0 ? o.autoReconnectMinInterval : 1000,
    tagCheckInterval: o.tagCheckInterval || defaultTagCheckInterval,
    o: { ...o, exploreHeader: o.exploreHeader ?? (o.emulator ? false : undefined) },
  };
}

/** The SessionKey renewal interval s7commplus uses: 25 minutes. */
export const defaultSessionKeyRenewal = 25 * 60 * 1000;
const maxQueuedNotifications = 256;
const sessionPreLegitimized = 17;

/** Controllers that refused a SessionKey renewal, by address: they are not asked again. */
const refusedRenewals = new Set<string>();

/** A serializing lock: one operation at a time, as the PLC answers one request at a time. */
class Mutex {
  private tail: Promise<void> = Promise.resolve();

  run<T>(fn: () => Promise<T>): Promise<T> {
    const result = this.tail.then(fn);
    this.tail = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }
}

interface Reply {
  header: ResponseHeader;
  body: Uint8Array;
  raw: Uint8Array;
  integrity: ReplyIntegrity;
}

class GenericErrorReply extends PLCError {}
const genericErrorReply = (): GenericErrorReply =>
  new GenericErrorReply("s7commplus: PLC error: PLC answered with the generic error function");

/** The PLC refused some items of a multi-item write: item index (from 0) to error code. */
export class WriteError extends PLCError {
  constructor(readonly refused: Map<number, bigint>) {
    super(`s7commplus: PLC refused ${refused.size} of the written items`);
  }
}

/** The outcome of a password legitimation: the mode and the protection level before and after. */
export interface LegitimationReport {
  mode: LegitimationMode;
  before: number;
  after: number;
}

export interface SubscribeOptions {
  /** Notification cycle in ms. Default 100. */
  cycle?: number;
  /** Notifications before the client must grant more credit; -1 unlimited. Default 10. */
  creditLimit?: number;
  /** Credit granted at a time; -1 or 0 none. Default 5. */
  creditStep?: number;
}

interface SubscriptionState {
  items: SubscriptionItem[];
  options: SubscribeOptions;
  changeCounter: number;
  creditLimit: number;
  creditStep: number;
  nextCreditLimit: number;
}

export interface AlarmSubscribeOptions {
  languages?: number[];
  domains?: number[];
  /** -1 unlimited, else 0 to 255. Default 10. */
  creditLimit?: number;
}

const s71500OrderNumber = /(?:^|;)\s*(?:6ES7|6AG1) 51\d-/;
const s71200OrderNumber = /(?:^|;)\s*(?:6ES7|6AG1) 21\d-/;

const errAutoReconnectStandDown =
  "connection lost while data or alarm subscriptions depend on the session; auto-reconnect does not rebuild it silently: " +
  "call reconnect, then resubscribe, and create alarm subscriptions again";

/** An S7CommPlus client for S7-1200 and S7-1500 PLCs: plain V1, V1 SessionKey and TLS (V2/V3) sessions. */
export class Client {
  private readonly mu = new Mutex();
  private readonly reconnectMu = new Mutex();
  private readonly r: Resolved;
  private iso: IsoConnection | undefined;
  private link: TLSLink | undefined;
  private source: ChunkQueue | undefined;
  private stream: PduStream | undefined;
  private s = new Session();
  private protectionLevel_: number | undefined;
  private queued: Uint8Array[] = [];
  private closed = true;
  private lastHeader: ResponseHeader | undefined;
  private omsSecret: Uint8Array | undefined;
  private legitimation_: LegitimationReport | undefined;
  private probedKey = "";
  private probeFamily = "";
  private awaitingKeySetup = false;
  private renewTimer: NodeJS.Timeout | undefined;
  private renewErr: Error | undefined;
  private generation_ = 0;
  private readonly tagsMu = new Mutex(); // taken before mu
  private readonly tags = new TagCatalog(this.tagSource());
  private lastAutoReconnect = 0;
  private autoReconnect_: boolean;
  private userClosed = false;
  private subscriptions = new Map<number, SubscriptionState>();
  private pendingRestore: { oldID: number; state: SubscriptionState }[] = [];
  private alarmSubscriptions = new Set<number>();
  private subscriptionCounter = 0;
  private subscriptionRelation = 0;

  private constructor(
    readonly host: string,
    readonly port: number,
    options: ClientOptions,
  ) {
    this.r = resolve(options);
    this.autoReconnect_ = options.autoReconnect ?? false;
  }

  /** Connects to a PLC (port 102 by default) and sets up a session. */
  static async connect(host: string, port = 102, options: ClientOptions = {}): Promise<Client> {
    const c = new Client(host, port, options);
    await c.mu.run(() => c.open());
    return c;
  }

  private get peer(): string {
    return `${this.host}:${this.port}`;
  }

  private async open(): Promise<void> {
    let err: unknown;
    try {
      await this.openOnce(this.keyCandidate());
      return;
    } catch (e) {
      err = e;
    }
    const fixed = this.r.o.sessionKeyFingerprint ?? "";
    const tried = new Set<string>();
    if (fixed === "" && this.probedKey !== "" && this.awaitingKeySetup) {
      tried.add(this.probedKey);
      this.probeFamily = this.probedKey.slice(0, 2);
      this.probedKey = "";
    }
    if (this.probeFamily === "" || fixed !== "") throw err;
    const family = parseInt(this.probeFamily, 16);
    let rejected = 0;
    for (const candidate of fingerprints(family)) {
      if (tried.has(candidate)) continue;
      this.resetSessionState();
      try {
        await this.openOnce(candidate);
        this.probedKey = candidate;
        return;
      } catch (e) {
        err = e;
        if (!this.awaitingKeySetup) throw e;
        rejected++;
      }
    }
    if (rejected === 0) throw err;
    throw connectionError(
      `the PLC refused all ${rejected} bundled public keys of key family ${this.probeFamily.toUpperCase()} (last: ${(err as Error).message})`,
    );
  }

  private keyCandidate(): string {
    return this.r.o.sessionKeyFingerprint || this.probedKey;
  }

  private resetSessionState(): void {
    this.s = new Session();
    this.protectionLevel_ = undefined;
    this.queued = [];
    this.lastHeader = undefined;
  }

  private async openOnce(candidate: string): Promise<void> {
    this.probeFamily = "";
    this.awaitingKeySetup = false;
    let iso: IsoConnection;
    try {
      iso = await IsoConnection.dial(this.host, this.port, this.r.timeout);
    } catch (e) {
      this.closed = true;
      throw e;
    }
    this.iso = iso;
    this.closed = false;
    this.link = undefined;
    this.source = iso.units;
    this.stream = new PduStream(iso.units);
    try {
      if (this.r.o.tls) await this.startTLS(this.r.o.tls);
      await this.setup(candidate);
    } catch (e) {
      this.closeTransport();
      throw e;
    }
    this.scheduleRenewal();
  }

  private async startTLS(opts: TLSOptions): Promise<void> {
    const p = this.s.encodeInitSSL();
    this.iso!.send(p.frame);
    try {
      await this.awaitReply(p, this.stepDeadline());
    } catch (e) {
      throw wrap(e, "InitSSL");
    }
    const link = await TLSLink.start(this.iso!, this.host, opts, this.r.timeout);
    this.link = link;
    this.omsSecret = link.omsSecret;
    this.source = link.plain;
    this.stream = new PduStream(link.plain);
    this.s.tls = true;
  }

  /** Closes the session and reconnects with the same options; subscriptions wait for resubscribe(). */
  reconnect(): Promise<void> {
    return this.mu.run(() => this.reconnectLocked());
  }

  private async reconnectLocked(): Promise<void> {
    if (this.iso) this.deleteSessionLocked();
    this.closeTransport();
    for (const [oldID, state] of this.subscriptions) this.pendingRestore.push({ oldID, state });
    this.pendingRestore.sort((a, b) => a.oldID - b.oldID);
    this.resetSessionState();
    this.link = undefined;
    this.omsSecret = undefined;
    this.legitimation_ = undefined;
    this.renewErr = undefined;
    this.subscriptions = new Map();
    this.alarmSubscriptions = new Set();
    this.subscriptionCounter = 0;
    this.subscriptionRelation = 0;
    this.generation_++;
    this.userClosed = false;
    await this.open();
  }

  private async setup(candidate: string): Promise<void> {
    const p = this.s.encodeCreateObject(this.r.o.sessionRole);
    this.sendFrame(p.frame);
    const [version, payload] = await this.awaitReply(p, this.stepDeadline());
    this.s.applyCreateObjectReply(version, payload);
    if (this.s.tls) this.s.version = P.VersionV2;
    else if (this.s.version >= P.VersionV2) {
      throw connectionError(`PLC reports S7CommPlus V${this.s.version}, which needs TLS: connect with the tls option`);
    }
    let securityKey: Uint8Array | undefined;
    let sessionKey: Uint8Array | undefined;
    if (!this.s.tls && this.s.challenge !== undefined) {
      const fingerprint = this.chooseKey(candidate);
      let key: Uint8Array;
      let family: number;
      try {
        ({ key, family } = publicKey(fingerprint));
      } catch (e) {
        throw errNoSessionKey((e as Error).message);
      }
      let blob: Uint8Array;
      try {
        ({ blob, sessionKey } = this.sessionKeyBlob(this.s.challenge, key, family));
      } catch (e) {
        throw errNoSessionKey((e as Error).message);
      }
      securityKey = encodeSecurityKey(key, family, blob, sessionKey);
      this.s.family = family;
      this.s.publicKey = key;
      this.s.keyFingerprint = fingerprint;
    }
    // PLCSIM refuses the later legitimation unless the echo carries the S7-1500 values of elements 315-318
    // (s7commplus _patch_plcsim_server_session_version).
    const echo =
      securityKey !== undefined && this.s.family === FamilyPlcsim
        ? stripPaomString(patchPlcsimServerSessionVersion(this.s.serverSessionVersion))
        : undefined;
    const setup = this.s.encodeSessionSetup(securityKey, echo);
    this.awaitingKeySetup = securityKey !== undefined;
    this.sendFrame(setup.frame);
    const [, reply] = await this.awaitReply(setup, this.stepDeadline());
    const rv = returnValueOf(reply);
    if (rv !== 0n) {
      const what = sessionKey ? "SessionKey setup" : "S7CommPlus session setup";
      throw connectionError(`${what} was rejected by the PLC (return value ${showCode(rv)})`);
    }
    this.awaitingKeySetup = false;
    if (sessionKey) {
      this.s.sessionKey = sessionKey;
      this.s.withIntegrity = true;
      await this.activateAndLegitimate();
    }
    if (this.s.tls) {
      this.s.withIntegrity = true;
      this.s.integrityRead = 0;
      this.s.integrityWrite = 0;
    }
    await this.readProtectionLevel();
    if (this.s.tls && this.r.o.password) {
      this.legitimation_ = await this.authenticateLocked(this.r.o.password, this.r.o.username ?? "");
    }
  }

  private stepDeadline(): number {
    return Date.now() + this.r.timeout;
  }

  private async readProtectionLevel(): Promise<void> {
    this.protectionLevel_ = undefined;
    const payload = buildGetVarSubstreamedPayload(this.s.id, P.IDEffectiveProtectionLevel, this.s.fixedQualifier());
    let r: Reply;
    try {
      r = await this.exchangeLocked(P.FunctionGetVarSubstreamed, payload, 4, this.r.requestTimeout);
    } catch (e) {
      if (e instanceof PLCError) return;
      throw e;
    }
    try {
      this.protectionLevel_ = decodeProtectionLevel(r.body);
    } catch {
      // the PLC does not report one
    }
  }

  private async activateAndLegitimate(): Promise<void> {
    const family = this.s.family;
    // The address-323 activation goes only to an S7-1500: an S7-1200 and PLCSIM reset the next CreateObject after
    // it (s7commplus _sends_session_activation).
    if (family === FamilyS71500) {
      const sequence = this.s.sequence;
      try {
        const r = await this.exchangeLocked(
          P.FunctionSetVariable,
          buildActivationPayload(this.s.id, sequence),
          3,
          this.r.requestTimeout,
        );
        if (r.header.function !== P.FunctionError && family === FamilyS71500)
          this.s.integrityWrite = (sequence + 1) >>> 0;
      } catch (e) {
        if (!(e instanceof GenericErrorReply)) throw e;
      }
    }
    const password = this.r.o.password ?? "";
    const legitimated =
      password !== "" && BigInt.asIntN(16, this.s.createReturnValue) !== BigInt(sessionPreLegitimized);
    if (legitimated) {
      const [payload, tail] = buildChallengeReadPayload(family, this.s.id, this.s.sequence);
      let r = await this.exchangeLocked(P.FunctionGetVarSubstreamed, payload, tail, this.r.requestTimeout);
      let challenge: Uint8Array;
      try {
        challenge = decodeLegitimationChallenge(r.body);
      } catch (e) {
        throw wrap(e, "legitimation challenge");
      }
      if (challenge.length !== 20) throw protocolError(`legitimation challenge has ${challenge.length} bytes, not 20`);
      const blob =
        family === FamilyPlcsim
          ? solvePlcsimLegitimation(challenge, this.s.publicKey!, this.s.sessionKey!, password, cryptoRandom)
          : solveLegitimation(challenge, this.s.publicKey!, family, this.s.sessionKey!, password, cryptoRandom);
      r = await this.exchangeLocked(
        P.FunctionSetVarSubstreamed,
        buildLegitimationPayload(this.s.id, blob),
        4,
        this.r.requestTimeout,
      );
      checkLegitimationReply(r.body, r.raw);
    }
    if (family === FamilyS71200) {
      this.s.integrityRead = (this.s.integrityRead + 1) >>> 0;
      if (!legitimated) this.s.integrityWrite = (this.s.integrityWrite + 1) >>> 0;
    }
  }

  /**
   * The SecurityKey blob and session key for a challenge: PLCSIM's P-256 blob for family 03, the real-PLC blob
   * otherwise. testKey2 fixes the draw the session key derives from (key2 on real PLCs, key1 on PLCSIM), for the
   * emulator.
   */
  private sessionKeyBlob(
    challenge: Uint8Array,
    key: Uint8Array,
    family: Family,
  ): { blob: Uint8Array; sessionKey: Uint8Array } {
    const testKey = this.r.o.testKey2;
    return family === FamilyPlcsim
      ? authenticatePlcsim(challenge, key, cryptoRandom, testKey)
      : authenticate(challenge, key, family, cryptoRandom, testKey, this.s.blobKeySigns);
  }

  private chooseKey(candidate: string): string {
    let advertised = this.s.fingerprint;
    this.s.blobKeySigns = false;
    if (isKeyID(advertised)) return advertised;
    if (advertised === "") {
      const device = sessionVersionString(this.s.serverSessionVersion);
      if (device !== undefined && s71500OrderNumber.test(device)) advertised = "00";
      if (device !== undefined && s71200OrderNumber.test(device)) {
        advertised = "01";
        this.s.blobKeySigns = true;
      }
    }
    if (advertised !== "" && candidate !== "") {
      if (candidate.length < 2 || candidate.slice(0, 2).toLowerCase() !== advertised.toLowerCase()) {
        throw connectionError(
          `the SessionKey fingerprint ${candidate} does not belong to the PLC's key family ${advertised}`,
        );
      }
      return candidate;
    }
    if (candidate !== "") return candidate;
    if (advertised !== "") {
      this.probeFamily = advertised.toUpperCase();
      throw errNoSessionKey(
        `the PLC names only its key family ${this.probeFamily}; set sessionKeyFingerprint to one of ${fingerprints(parseInt(advertised, 16)).join(", ")}`,
      );
    }
    throw errNoSessionKey("the PLC sends a challenge but names no public key; set sessionKeyFingerprint");
  }

  private sendFrame(frame: Uint8Array): void {
    if (!this.iso) throw connectionError("not connected");
    if (this.link) this.link.send(frame);
    else this.iso.send(frame);
  }

  private fragments(): FragmentFn {
    if (this.s.sessionKey) {
      const verifier = new FragmentVerifier(this.s.sessionKey, this.s.family);
      return (version, data) => {
        if (version !== P.VersionV3)
          throw integrityError(`SessionKey reply used unauthenticated frame version V${version}`);
        return verifier.verify(data);
      };
    }
    return plainFragment;
  }

  private async awaitReply(p: Pending, deadline: number): Promise<[number, Uint8Array]> {
    let events = 0;
    let stale = 0;
    for (;;) {
      const [version, message] = await this.stream!.next(deadline, this.fragments());
      if (version === P.VersionSystemEvent) {
        checkSystemEvent(message);
        if (++events > maxSystemEventsPerReply) throw protocolError("too many SystemEvents while waiting for a reply");
        continue;
      }
      switch (classifyIncoming(message, p.sequence)) {
        case incomingNotification:
          if (this.queued.length < maxQueuedNotifications) this.queued.push(message);
          continue;
        case incomingStale:
          if (++stale > maxStaleRepliesPerWait) {
            throw protocolError(`too many stale replies while waiting for sequence ${p.sequence}`);
          }
          continue;
        case incomingUnexpected:
          throw protocolError(
            `unexpected opcode 0x${message[0]!.toString(16).toUpperCase().padStart(2, "0")} while waiting for a reply`,
          );
        default:
          break;
      }
      const [h, payload] = this.s.checkReply(p, message);
      this.lastHeader = h;
      return [version, payload];
    }
  }

  private async exchangeLocked(fn: number, payload: Uint8Array, tail: number, timeout: number): Promise<Reply> {
    return this.receiveReply(this.sendRequest(fn, payload, tail), timeout);
  }

  private sendRequest(fn: number, payload: Uint8Array, tail: number): Pending {
    if (this.closed || !this.iso) throw connectionError("not connected");
    const p = this.s.encodeRequest(fn, payload, tail);
    try {
      this.sendFrame(p.frame);
    } catch (e) {
      this.closeTransport();
      throw e;
    }
    this.s.requestSent(p);
    return p;
  }

  /** The checked reply to p. */
  private async receiveReply(p: Pending, timeout: number): Promise<Reply> {
    let raw: Uint8Array;
    try {
      [, raw] = await this.awaitReply(p, Date.now() + timeout);
    } catch (e) {
      this.closeTransport();
      throw e;
    }
    const header = this.lastHeader!;
    const r: Reply = { header, body: raw, raw, integrity: ReplyIntegrity.None };
    if (header.function === P.FunctionError) throw genericErrorReply();
    if (this.s.usesIntegrityID()) {
      let fill: number;
      if (this.s.sessionKey)
        [r.integrity, fill] = responseIntegrity(this.r.o.emulator ?? false, this.s.family, p.function);
      else [r.integrity, fill] = tlsResponseIntegrity(p.function);
      try {
        r.body = stripIntegrity(r.integrity, fill, raw);
      } catch (e) {
        this.closeTransport();
        throw e;
      }
    }
    return r;
  }

  private exchange(fn: number, payload: Uint8Array, tail: number): Promise<Reply> {
    return this.exchangeLocked(
      fn,
      payload,
      tail,
      fn === P.FunctionExplore ? this.r.exploreTimeout : this.r.requestTimeout,
    );
  }

  /**
   * Sends read requests, up to maxParallel of them before the first reply, and hands each reply to HANDLE in order. A PLC
   * answers requests in the order it got them. After a refusal, or an error of HANDLE, no more are sent, but the replies
   * on their way are read, so that the session stays usable.
   */
  private async exchangeReads(
    fn: number,
    payloads: Uint8Array[],
    tail: number,
    handle: (i: number, r: Reply) => void,
  ): Promise<void> {
    const waiting: Pending[] = [];
    let failure: { error: unknown } | undefined;
    let next = 0;
    for (let done = 0; ; done++) {
      while (!failure && next < payloads.length && waiting.length < this.r.maxParallel) {
        waiting.push(this.sendRequest(fn, payloads[next++]!, tail));
      }
      const p = waiting.shift();
      if (!p) break;
      try {
        const r = await this.receiveReply(p, this.r.requestTimeout);
        if (!failure) handle(done, r);
      } catch (error) {
        failure ??= { error };
        if (this.closed) break;
      }
    }
    if (failure) throw failure.error;
  }

  private closeTransport(): void {
    if (this.renewTimer) {
      clearTimeout(this.renewTimer);
      this.renewTimer = undefined;
    }
    this.link?.close();
    this.link = undefined;
    this.iso?.close();
    this.iso = undefined;
    this.closed = true;
    this.source?.fail(connectionError("not connected")); // ends the waits for a notification
  }

  /** Deletes the session and closes the connection. */
  close(): Promise<void> {
    return this.mu.run(async () => {
      this.userClosed = true;
      if (!this.iso) {
        this.closed = true;
        return;
      }
      this.deleteSessionLocked();
      this.closeTransport();
    });
  }

  /** Closes the client at the end of an `await using` block. */
  [Symbol.asyncDispose](): Promise<void> {
    return this.close();
  }

  private deleteSessionLocked(): void {
    try {
      this.sendFrame(this.s.encodeDeleteSession());
    } catch {
      // closing anyway
    }
  }

  /** Runs op under the lock; with auto-reconnect, reconnects once and retries after a dropped connection. */
  private async autoRetry<T>(op: () => Promise<T>): Promise<T> {
    const enabled = this.autoReconnect_;
    const generation = this.generation_;
    try {
      return await op();
    } catch (e) {
      if (!enabled || !(e instanceof ConnectionError)) throw e;
      if (!(await this.recoverDroppedConnection(generation, e))) throw e;
      return op();
    }
  }

  private recoverDroppedConnection(generation: number, dropped: Error): Promise<boolean> {
    return this.reconnectMu.run(async () => {
      if (this.generation_ !== generation) return true;
      if (this.userClosed) return false;
      if (this.subscriptions.size > 0 || this.pendingRestore.length > 0 || this.alarmSubscriptions.size > 0) {
        throw connectionError(`${errAutoReconnectStandDown} (${dropped.message})`);
      }
      if (this.lastAutoReconnect !== 0 && Date.now() - this.lastAutoReconnect < this.r.autoReconnectMinInterval)
        return false;
      try {
        await this.reconnect();
      } finally {
        this.lastAutoReconnect = Date.now();
      }
      return true;
    });
  }

  /** Whether operations reconnect and retry once after the connection dropped. */
  get autoReconnect(): boolean {
    return this.autoReconnect_;
  }

  set autoReconnect(enabled: boolean) {
    this.autoReconnect_ = enabled;
  }

  /** Counts reconnects: it changes whenever the session is a new one. */
  get connectionGeneration(): number {
    return this.generation_;
  }

  // Session information.

  get protocolVersion(): number {
    return this.s.version;
  }

  get sessionID(): number {
    return this.s.id;
  }

  /** The effective protection level the PLC reported, or undefined. */
  get protectionLevel(): number | undefined {
    return this.protectionLevel_;
  }

  /** The legitimation the connection made with the password option. */
  get legitimation(): LegitimationReport | undefined {
    return this.legitimation_;
  }

  /** The legitimation exchange the PLC firmware expects. */
  get legitimationMode(): LegitimationMode {
    const text = sessionVersionString(this.s.serverSessionVersion);
    return text === undefined ? LegitimationMode.None : decideLegitimationMode(text);
  }

  /** Whether the PLC marks the session as secured (ServerSessionRole). */
  get securedSession(): boolean {
    return this.s.role !== undefined && (this.s.role & ServerSessionRoleSecuredBit) !== 0;
  }

  get serverSessionRoles(): number | undefined {
    return this.s.roles;
  }

  /** The public key a V1 SessionKey session used. */
  get sessionKeyFingerprint(): string | undefined {
    if (!this.s.sessionKey || this.s.tls || this.s.keyFingerprint === "") return undefined;
    return this.s.keyFingerprint;
  }

  get sessionOMSVersion(): OMSVersion | undefined {
    return sessionOMSVersion(this.s.serverSessionVersion);
  }

  /** The device string of the ServerSessionVersion, such as "1;6ES7 512-1SK01-0AB0 ;V1.8". */
  get deviceString(): string | undefined {
    return sessionVersionString(this.s.serverSessionVersion);
  }

  /** What the PLC's ServerSessionVersion says about it. No request is made. */
  get deviceInfo(): DeviceInfo | undefined {
    const text = this.deviceString;
    return text === undefined ? undefined : parseDeviceString(text);
  }

  /** The TLS version and cipher suite, e.g. "TLSv1.3 TLS_AES_128_GCM_SHA256", or "" without TLS. */
  get tlsVersion(): string {
    return this.link ? `${this.link.version} ${this.link.cipher}` : "";
  }

  get peerCertificateFingerprint(): Uint8Array | undefined {
    return this.link?.peerFingerprint;
  }

  /** The error of the last scheduled SessionKey renewal, if it failed. */
  get renewalError(): Error | undefined {
    return this.renewErr;
  }

  /** Takes the notifications that arrived while waiting for replies and that no subscription claimed. */
  takeNotifications(): Uint8Array[] {
    const out = this.queued;
    this.queued = [];
    return out;
  }

  // Legitimation.

  /** Legitimates a TLS session with a password (and a user for the new exchange). */
  authenticate(password: string, username = ""): Promise<LegitimationReport | undefined> {
    return this.mu.run(() => this.authenticateLocked(password, username));
  }

  private async authenticateLocked(password: string, username: string): Promise<LegitimationReport | undefined> {
    if (this.closed || !this.iso) throw connectionError("not connected");
    if (!this.s.tls) throw connectionError("legitimation requires TLS: connect with the tls option");
    if (this.protectionLevel_ === undefined) {
      throw connectionError("PLC does not report a protection level, so legitimation cannot be verified");
    }
    const before = this.protectionLevel_;
    if (before <= 1 || password === "") return undefined;
    const mode = this.legitimationMode;
    if (mode === LegitimationMode.None) throw connectionError("PLC firmware version does not support legitimation");
    if (mode === LegitimationMode.Legacy && username !== "") {
      throw connectionError(
        "PLC firmware supports only the legacy legitimation, which has no user name; log in with the access-level password and no username",
      );
    }
    if (mode === LegitimationMode.New && !this.omsSecret) {
      throw connectionError("new legitimation requires the TLS OMS exporter secret, which only a TLS 1.3 session has");
    }
    let r: Reply;
    let challenge: Uint8Array;
    try {
      r = await this.exchangeLocked(
        P.FunctionGetVarSubstreamed,
        buildGetVarSubstreamedPayload(this.s.id, P.IDServerSessionRequest, false),
        4,
        this.r.requestTimeout,
      );
      challenge = decodeLegitimationChallenge(r.body);
    } catch (e) {
      throw wrap(e, "legitimation challenge");
    }
    const payload =
      mode === LegitimationMode.Legacy
        ? buildLegacyLegitimationPayload(this.s.id, legacyLegitimationResponse(password, challenge))
        : buildNewLegitimationPayload(
            this.s.id,
            newLegitimationResponse(password, username, challenge, this.omsSecret!),
          );
    try {
      r = await this.exchangeLocked(P.FunctionSetVariable, payload, 4, this.r.requestTimeout);
    } catch (e) {
      if (e instanceof GenericErrorReply)
        throw connectionError("legitimation answered with the generic error function");
      throw e;
    } finally {
      if (mode === LegitimationMode.New)
        this.omsSecret = new Uint8Array(createHash("sha256").update(this.omsSecret!).digest());
    }
    checkTLSLegitimationReply(r.body);
    await this.readProtectionLevel();
    if (this.protectionLevel_ === undefined) {
      throw connectionError("legitimation outcome is unverifiable: the PLC stopped reporting its protection level");
    }
    const after = this.protectionLevel_;
    if (after >= before) {
      throw authenticationError(
        `legitimation failed, protection level unchanged at ${after}: the password was refused (wrong password)`,
      );
    }
    return { mode, before, after };
  }

  // SessionKey renewal.

  /** Renews the session key of a V1 SessionKey session now. */
  renewSessionKey(): Promise<void> {
    return this.mu.run(() => this.renewLocked());
  }

  private async renewLocked(): Promise<void> {
    if (this.closed || !this.iso) throw connectionError("not connected");
    if (!this.s.sessionKey) throw connectionError("renewal needs a V1 SessionKey session");
    if (this.s.family !== FamilyS71200 && this.s.family !== FamilyS71500) {
      // PLCSIM Advanced resets the connection on a new key (s7commplus#83).
      throw connectionError("S7-PLCSIM (key family 03) does not accept a session key renewal");
    }
    let challenge: Uint8Array;
    try {
      const r = await this.exchangeLocked(
        P.FunctionGetVarSubstreamed,
        buildGetVarSubstreamedPayload(this.s.id, P.IDServerSessionRequest, false),
        4,
        this.r.requestTimeout,
      );
      challenge = decodeLegitimationChallenge(r.body);
    } catch (e) {
      throw wrap(e, "renewal challenge");
    }
    if (challenge.length !== 20) throw protocolError(`renewal challenge of ${challenge.length} bytes, expected 20`);
    const { blob, sessionKey } = this.sessionKeyBlob(challenge, this.s.publicKey!, this.s.family);
    const payload = buildSetVariablePayload(
      this.s.id,
      P.IDSessionSetupLegitimation,
      encodeSecurityKey(this.s.publicKey!, this.s.family, blob, sessionKey),
    );
    let refused: boolean;
    try {
      const r = await this.exchangeLocked(P.FunctionSetVariable, payload, 4, this.r.requestTimeout);
      try {
        refused = (returnValueOf(r.body) & 0x8000n) !== 0n;
      } catch {
        refused = true;
      }
    } catch (e) {
      if (!(e instanceof GenericErrorReply)) throw e;
      refused = true;
    }
    if (refused) {
      if (this.s.family === FamilyS71500) refusedRenewals.add(this.peer);
      this.closeTransport();
      throw connectionError("the controller did not accept the renewed SessionKey; connection closed");
    }
    this.s.sessionKey = sessionKey;
  }

  private scheduleRenewal(): void {
    let interval = this.r.o.sessionKeyRenewal ?? 0;
    if (interval < 0 || !this.s.sessionKey || (this.s.family !== FamilyS71200 && this.s.family !== FamilyS71500))
      return;
    if (interval === 0) interval = defaultSessionKeyRenewal;
    if (refusedRenewals.has(this.peer)) return;
    this.renewTimer = setTimeout(() => {
      void this.mu.run(async () => {
        if (this.closed) return;
        try {
          await this.renewLocked();
        } catch (e) {
          // Whatever failed, no later renewal is scheduled: close the session so that callers see it end rather
          // than keep a session whose key no longer renews (s7commplus-go#21).
          this.renewErr = e as Error;
          if (this.iso) this.closeTransport();
          return;
        }
        this.scheduleRenewal();
      });
    }, interval);
    this.renewTimer.unref();
  }

  // Reads and writes.

  private planRequests(
    n: number,
    build: (start: number, end: number) => Uint8Array,
  ): [[number, number][], Uint8Array[]] {
    return planRequests(n, this.r.maxItems, this.r.maxRequestBytes, this.s.requestFrameOverhead(), build);
  }

  /** Reads several addresses, batched by the limits; an item the PLC refuses has an error. */
  readMulti(addresses: Address[]): Promise<ItemResult[]> {
    return this.autoRetry(() => this.mu.run(() => this.readMultiLocked(addresses)));
  }

  private async readMultiLocked(addresses: Address[]): Promise<ItemResult[]> {
    const fixed = this.s.fixedQualifier();
    const [ranges, payloads] = this.planRequests(addresses.length, (start, end) =>
      buildReadPayload(addresses.slice(start, end), fixed),
    );
    const out: ItemResult[] = [];
    await this.exchangeReads(P.FunctionGetMultiVariables, payloads, 4, (i, rep) => {
      let decoded;
      try {
        decoded = decodeReadReply(rep.body);
      } catch (e) {
        this.closeTransport();
        throw wrap(e, "read reply");
      }
      const count = ranges[i]![1] - ranges[i]![0];
      try {
        const results = decoded.results(count, "GetMultiVariables");
        out.push(...results.map((result, j) => checkSize(addresses[ranges[i]![0] + j]!, result)));
      } catch (e) {
        if (!(e instanceof ReturnValueError)) throw e;
        for (let j = 0; j < count; j++) out.push({ error: e });
      }
    });
    return out;
  }

  /** Reads one address; throws the PLC's error for it. */
  read(address: Address): Promise<Value> {
    return this.autoRetry(() => this.mu.run(() => this.readLocked(address)));
  }

  private async readLocked(address: Address): Promise<Value> {
    const [result] = await this.readMultiLocked([address]);
    if (result!.error) throw result!.error;
    return result!.value;
  }

  /** Reads size bytes at start of data block db. */
  async readDB(db: number, start: number, size: number): Promise<Uint8Array> {
    return (await this.read(dbAddress(db, start, size))).bytes();
  }

  /** Reads size bytes at start of an area (I 80, Q 81, M 82). */
  async readArea(area: number, start: number, size: number): Promise<Uint8Array> {
    return (await this.read(areaAddress(area, start, size))).bytes();
  }

  /** Writes several items, batched by the limits; throws a WriteError naming the items the PLC refused. */
  writeMulti(items: WriteItem[]): Promise<void> {
    return this.mu.run(() => this.writeMultiLocked(items));
  }

  private async writeMultiLocked(items: WriteItem[]): Promise<void> {
    const fixed = this.s.fixedQualifier();
    const [ranges, payloads] = this.planRequests(items.length, (start, end) =>
      buildWritePayload(items.slice(start, end), fixed),
    );
    const refused = new Map<number, bigint>();
    for (let i = 0; i < ranges.length; i++) {
      const rep = await this.exchange(P.FunctionSetMultiVariables, payloads[i]!, 4);
      let errs: Map<number, bigint>;
      try {
        errs = decodeWriteReply(rep.body, ranges[i]![1] - ranges[i]![0], rep.integrity === ReplyIntegrity.AfterBody);
      } catch (e) {
        this.closeTransport();
        throw wrap(e, "write reply");
      }
      for (const [item, code] of errs) refused.set(ranges[i]![0] + item - 1, code);
    }
    if (refused.size > 0) throw new WriteError(refused);
  }

  /** Writes one value; throws the PLC's error for it. */
  async write(address: Address, value: Value): Promise<void> {
    try {
      await this.writeMulti([{ address, value }]);
    } catch (e) {
      if (e instanceof WriteError) throw new ReturnValueError("write", e.refused.get(0)!);
      throw e;
    }
  }

  writeDB(db: number, start: number, data: Uint8Array): Promise<void> {
    return this.write(dbAddress(db, start, data.length), blobValue(data));
  }

  writeArea(area: number, start: number, data: Uint8Array): Promise<void> {
    return this.write(areaAddress(area, start, data.length), blobValue(data));
  }

  // Exploring.

  /** EXPLOREs an object for the given attributes (none: all) and decodes its object trees. */
  explore(object: number, attributes: number[] = []): Promise<Item[]> {
    return this.mu.run(() => this.exploreLocked(object, attributes));
  }

  private async exploreLocked(object: number, attributes: number[]): Promise<Item[]> {
    const r = await this.exchange(P.FunctionExplore, buildExplorePayload(object, attributes), 5);
    return exploreItems(r.body, this.r.o.exploreHeader, this.s.usesIntegrityID());
  }

  /** EXPLOREs an object (0: the PLC program) and returns the reply payload after its return value is checked. */
  exploreRaw(object: number, attributes: number[] = []): Promise<Uint8Array> {
    return this.mu.run(async () => {
      const id = object === 0 ? P.IDNativeThePLCProgram : object;
      const r = await this.exchange(P.FunctionExplore, buildExplorePayload(id, attributes), 5);
      let rv: bigint;
      try {
        rv = new Cursor(r.body).vu64();
      } catch (e) {
        throw wrap(e, "EXPLORE reply");
      }
      if (rv !== 0n) throw new ReturnValueError(`EXPLORE of 0x${id.toString(16).toUpperCase().padStart(8, "0")}`, rv);
      return r.body;
    });
  }

  /**
   * Explores an object (0: the PLC program) and decompresses the first zlib stream of the reply with dicts;
   * undefined when none decodes. Experimental, as in s7commplus.
   */
  async exploreXML(object: number, attributes: number[], dicts: ZlibDictionaries): Promise<string | undefined> {
    return findAndDecompress(await this.exploreRaw(object, attributes), dicts);
  }

  /** The data blocks of the PLC program. */
  async listDataBlocks(): Promise<DataBlock[]> {
    return collectDataBlocks(
      await this.explore(P.IDNativeThePLCProgram, [P.IDObjectVariableTypeName, P.IDBlockBlockNumber]),
    );
  }

  /** Every object of the PLC program, children before their parent. */
  async programObjects(): Promise<ProgramObject[]> {
    return collectProgramObjects(
      await this.explore(P.IDNativeThePLCProgram, [P.IDObjectVariableTypeName, P.IDBlockBlockNumber]),
    );
  }

  /** The properties of a block, by its RelationId. */
  async blockProperties(relationID: number): Promise<BlockProperties> {
    return decodeBlockProperties(relationID, await this.explore(relationID, BlockPropertyAttributes));
  }

  /**
   * The comments typed in TIA Portal for every data block and process area, keyed by the names browse returns.
   * Experimental, as in s7commplus; documents decompress with dicts (see loadZlibDictionaries).
   */
  async getComments(dicts: ZlibDictionaries, maxComments = 1_000_000, maxDepth = 64): Promise<Comments> {
    const payload = await this.exploreRaw(P.IDNativeThePLCProgram, CommentAttributes);
    const collector = new CommentCollector(dicts);
    collector.add(payload);
    return collector.resolve(maxComments, maxDepth);
  }

  // Symbols.

  /** The type objects of the PLC's type-info container. */
  async typeInformation(): Promise<TypeObject[]> {
    return collectTypeObjects(await this.explore(P.IDObjectOMSTypeInfoContainer));
  }

  /** The type-info id (LID 1) of an access area, such as a data block's RelationId. */
  typeInfoID(area: number): Promise<number> {
    return this.mu.run(() => this.typeInfoIDLocked(area));
  }

  private async typeInfoIDLocked(area: number): Promise<number> {
    return typeIDOf(area, await this.readLocked({ area, lids: [1], symbolCRC: 0 }));
  }

  /** Reads the tag catalog's contents from the PLC. */
  private tagSource(): TagSource {
    return {
      dataBlocks: () => this.listDataBlocks(),
      typeObjects: async () => {
        const items = await this.explore(P.IDObjectOMSTypeInfoContainer);
        return { types: collectTypeObjects(items), times: typeTimes(items) };
      },
      typeIDs: (areas) => this.mu.run(() => this.typeIDsLocked(areas)),
      typeTime: async (typeID) => {
        try {
          return typeTimes(await this.explore(typeID, [idTypeModificationTime])).get(typeID);
        } catch (e) {
          // Refused, or answered with something else.
          if ((e instanceof PLCError || e instanceof ProtocolError) && !this.closed) return undefined;
          throw e;
        }
      },
    };
  }

  private async typeIDsLocked(areas: number[]): Promise<(number | Error)[]> {
    const results = await this.readMultiLocked(areas.map((area) => ({ area, lids: [1], symbolCRC: 0 })));
    const out: (number | Error)[] = [];
    for (const [i, area] of areas.entries()) {
      const r = results[i]!;
      try {
        if (!r.error) out.push(typeIDOf(area, r.value));
        // A request refused as a whole does not say which block it was.
        else if (areas.length > 1 && r.error instanceof ReturnValueError) out.push(await this.typeInfoIDLocked(area));
        else out.push(r.error);
      } catch (e) {
        if (this.closed || !(e instanceof Error)) throw e;
        out.push(e);
      }
    }
    return out;
  }

  /** Finds tags in the catalog; before a write, it is always compared with the PLC program. */
  private findTags<T>(write: boolean, match: (root: TagRoot) => boolean, find: (roots: TagRoot[]) => T): Promise<T> {
    const interval = this.r.tagCheckInterval;
    const maxAge = write && interval > 0 ? 0 : interval;
    return this.tagsMu.run(() => this.tags.find(() => this.generation_, maxAge, match, find));
  }

  /**
   * Reads the data-block list and the type information again. The client keeps them to resolve tag names and compares
   * them with the PLC by itself (see ClientOptions.tagCheckInterval); call this after a download that it may not
   * notice.
   */
  refreshTagCatalog(): Promise<void> {
    return this.autoRetry(() =>
      this.tagsMu.run(async () => {
        this.tags.clear();
        await this.tags.use(this.generation_, 0, () => false);
      }),
    );
  }

  /**
   * Every tag of every data block, then of the process areas (inputs, outputs, markers, timers and counters), as
   * s7commplus browse() lists them. A block whose LID 1 the PLC does not give is left out.
   */
  symbols(): Promise<SymbolInfo[]> {
    return this.autoRetry(() =>
      this.tagsMu.run(async () => {
        this.tags.clear();
        const { roots } = await this.tags.use(this.generation_, 0, () => true);
        return roots.flatMap((r) => this.tags.symbolsOf(r));
      }),
    );
  }

  /**
   * Resolves "BLOCK.member[1].field" tags to addresses. A block name that names no data block may name a process
   * area, such as MArea.Start.
   *
   * The data-block list and the type information are read once and kept; see ClientOptions.tagCheckInterval. An address
   * is only good for the program it was resolved in: resolve again after a download.
   */
  resolveTags(tags: string[]): Promise<Address[]> {
    return this.resolveTagsFor(tags, false);
  }

  private resolveTagsFor(tags: string[], write: boolean): Promise<Address[]> {
    const named = new Set(tags.map((tag) => splitTag(tag)[0]));
    return this.findTags(
      write,
      (r) => named.has(r.name),
      (roots) =>
        tags.map((tag) => {
          const [block, name] = splitTag(tag);
          const r = roots.find((x) => x.name === block);
          if (!r) throw new S7CommPlusError(`no data block ${block}`);
          if (typeof r.typeID !== "number") throw r.typeID;
          return { area: r.area, lids: resolveName(this.tags.types, r.typeID, name), symbolCRC: 0 };
        }),
    );
  }

  readTag(tag: string): Promise<Value> {
    return this.autoRetry(async () => {
      const [address] = await this.resolveTags([tag]);
      return this.mu.run(() => this.readLocked(address!));
    });
  }

  readTags(tags: string[]): Promise<ItemResult[]> {
    return this.autoRetry(async () => {
      const addresses = await this.resolveTags(tags);
      return this.mu.run(() => this.readMultiLocked(addresses));
    });
  }

  async writeTags(tags: string[], values: Value[]): Promise<void> {
    if (tags.length !== values.length) throw new S7CommPlusError(`${tags.length} tags and ${values.length} values`);
    const addresses = await this.resolveTagsFor(tags, true);
    await this.writeMulti(addresses.map((address, i) => ({ address, value: values[i]! })));
  }

  // Typed values.

  private planValues(names: string[], write: boolean): Promise<ValuePlan[]> {
    return this.findTags(
      write,
      (r) => names.some((name) => inRoot(name, r.name)),
      (roots) =>
        names.map((name) => {
          const symbols = roots.filter((r) => inRoot(name, r.name)).flatMap((r) => this.tags.symbolsOf(r));
          const exact = symbols.find((s) => s.name === name);
          if (exact) return { name, leaf: true, leaves: [exact] };
          const leaves = symbols.filter((s) => isMember(name, s.name));
          if (leaves.length === 0) {
            throw new S7CommPlusError(
              `s7commplus: ${JSON.stringify(name)} is neither a tag nor a struct or array of the PLC program`,
            );
          }
          return { name, leaf: false, leaves };
        }),
    );
  }

  /**
   * Reads tags, structs or arrays by name as JavaScript values, all their leaves in one
   * batch (split over several requests when large): a leaf gives decodeTagValue's value,
   * a struct an object, an array an array (see assembleValue). A PLC error for any leaf
   * fails the call.
   */
  readValues(names: string[]): Promise<TagValue[]> {
    return this.autoRetry(async () => {
      const plans = await this.planValues(names, false);
      const addresses = plans.flatMap((p) => p.leaves.map(symbolAddress));
      const results = await this.mu.run(() => this.readMultiLocked(addresses));
      let at = 0;
      return plans.map((p) => {
        const leaves: LeafValue[] = p.leaves.map((s) => {
          const r = results[at++]!;
          if (r.error) throw new PLCError(`${s.name}: ${r.error.message}`);
          return { name: s.name, value: decodeTagValue(s.softDatatype, r.value.bytes()) };
        });
        return p.leaf ? leaves[0]!.value : assembleValue(p.name, leaves);
      });
    });
  }

  /** Reads one tag, struct or array by name; see readValues. */
  async readValue(name: string): Promise<TagValue> {
    return (await this.readValues([name]))[0]!;
  }

  /**
   * Writes JavaScript values to tags, structs or arrays by name. It takes what
   * readValues returns; an object for a struct may give only some members. Every leaf is
   * encoded before anything is sent; the leaves then go as one batch, split over several
   * requests when large, so a large batch is not atomic.
   */
  async writeValues(values: Map<string, unknown> | { [name: string]: unknown }): Promise<void> {
    const entries = values instanceof Map ? new Map(values) : new Map(Object.entries(values));
    const names = [...entries.keys()].sort();
    const plans = await this.planValues(names, true);
    const items: WriteItem[] = [];
    for (const p of plans) {
      const assigned = p.leaf
        ? new Map([[p.name, entries.get(p.name)]])
        : splitValue(
            p.name,
            entries.get(p.name),
            p.leaves.map((s) => s.name),
          );
      for (const s of p.leaves) {
        if (!assigned.has(s.name)) continue;
        let raw: Uint8Array;
        try {
          raw = encodeTagValue(s.softDatatype, assigned.get(s.name), s.stringLength);
        } catch (e) {
          if (e instanceof Error) e.message = `${s.name}: ${e.message}`;
          throw e;
        }
        items.push({ address: symbolAddress(s), value: tagPValue(s.softDatatype, raw) });
      }
    }
    await this.writeMulti(items);
  }

  /** Writes one tag, struct or array by name; see writeValues. */
  writeValue(name: string, v: unknown): Promise<void> {
    return this.writeValues(new Map([[name, v]]));
  }

  // CPU state, identification, clock.

  /** The CPU's operating state. */
  cpuState(): Promise<CPUState> {
    return this.autoRetry(async () => {
      const items = await this.explore(P.IDNativeTheCPUExecUnit);
      if (!items.some((it) => it.kind === ItemKind.ObjectStart && it.relationID === P.IDNativeTheCPUExecUnit)) {
        throw protocolError("EXPLORE reply holds no CPU execution unit");
      }
      return cpuStateOf(items);
    });
  }

  /** The CPU's I&M records and module name; a record the PLC refuses or leaves empty stays undefined. */
  readIdentification(): Promise<Identification> {
    return this.autoRetry(() =>
      this.mu.run(async () => {
        const id: Identification = {};
        const reads: [number, number][] = [
          [IDNativeTheIMData, IDIM0Data],
          [IDNativeTheIMData, IDIM1Data],
          [IDNativeTheIMData, IDIM2Data],
          [IDNativeTheIMData, IDIM3Data],
          [IDNativeTheCPUCommon, P.IDObjectVariableTypeName],
        ];
        for (const [object, address] of reads) {
          const what =
            address === P.IDObjectVariableTypeName ? "Read of the module name" : `Read of the I&M record ${address}`;
          const r = await this.exchange(
            P.FunctionGetVarSubstreamed,
            buildGetVarSubstreamedPayload(object, address, false),
            4,
          );
          let v: Value;
          try {
            v = variableReply(r.body, what);
          } catch (e) {
            if (e instanceof ReturnValueError) continue;
            throw e;
          }
          if (address === P.IDObjectVariableTypeName) {
            if (v.kind !== ValueKind.Scalar || v.datatype !== P.TypeWString) {
              throw protocolError(
                `malformed identification reply: the module name is datatype 0x${hex2(v.datatype)}, not a WString`,
              );
            }
            id.moduleName = pythonUTF8(v.raw);
            continue;
          }
          if (v.kind !== ValueKind.Scalar || v.datatype !== P.TypeBlob) {
            throw protocolError(
              `malformed identification reply: I&M record ${address} is datatype 0x${hex2(v.datatype)}, not a BLOB`,
            );
          }
          try {
            decodeIMRecord(id, address, v.raw);
          } catch (e) {
            throw protocolError(`malformed identification reply: ${(e as Error).message}`);
          }
        }
        return id;
      }),
    );
  }

  /** The PLC clock in nanoseconds since 1970 UTC. */
  plcTimeNanos(): Promise<bigint> {
    return this.autoRetry(() =>
      this.mu.run(async () => {
        const r = await this.exchange(
          P.FunctionGetVarSubstreamed,
          buildGetVarSubstreamedPayload(IDNativeTheCPUCommon, IDCPUCommonTime, false),
          4,
        );
        const v = variableReply(r.body, "Read of the PLC time");
        if (v.kind !== ValueKind.Scalar || v.datatype !== P.TypeTimestamp || v.raw.length !== 8) {
          throw protocolError(`malformed PLC time reply: datatype 0x${hex2(v.datatype)} with ${v.raw.length} bytes`);
        }
        return v.uint()!;
      }),
    );
  }

  /** The PLC clock (millisecond precision; see plcTimeNanos). */
  async plcTime(): Promise<Date> {
    return new Date(Number((await this.plcTimeNanos()) / 1_000_000n));
  }

  /** Sets the PLC clock: a Date, or nanoseconds since 1970 UTC. */
  setPLCTime(t: Date | bigint): Promise<void> {
    const ns = typeof t === "bigint" ? t : BigInt(t.getTime()) * 1_000_000n;
    const payload = buildClockWritePayload(ns);
    return this.mu.run(async () => {
      const r = await this.exchange(P.FunctionSetVariable, payload, 4);
      let rv: bigint;
      try {
        rv = returnValueOf(r.body);
      } catch (e) {
        throw protocolError(`PLC time write reply: ${(e as Error).message}`);
      }
      if (rv !== 0n) throw new ReturnValueError("Write of the PLC time", rv);
    });
  }

  /**
   * Asks the CPU to switch to STOP or RUN. With a timeout (ms) it waits until the CPU reports the state, unless it
   * reports none.
   */
  async setOperatingState(state: OperatingStateRequest, timeout = 0): Promise<void> {
    let target: CPUState;
    if (state === OperatingStateRequest.Stop) target = CPUState.Stop;
    else if (state === OperatingStateRequest.Run) target = CPUState.Run;
    else
      throw new S7CommPlusError(
        `s7commplus: operating-state request ${state} has not been validated on a PLC; only STOP and RUN are`,
      );
    let reportsState = false;
    if (timeout > 0) reportsState = (await this.cpuState()) !== CPUState.Unknown;
    const r = await this.mu.run(() => this.exchange(P.FunctionSetVariable, buildOperatingStatePayload(state), 4));
    let rv: bigint;
    try {
      rv = returnValueOf(r.body);
    } catch (e) {
      throw protocolError(`operating-state reply: ${(e as Error).message}`);
    }
    if (rv !== 0n)
      throw new ReturnValueError(
        `operating-state request ${state === OperatingStateRequest.Stop ? "STOP" : "RUN"}`,
        rv,
      );
    if (timeout <= 0) return;
    const deadline = Date.now() + timeout;
    for (;;) {
      const reached = await this.cpuState();
      if (reached === target || (reached === CPUState.Unknown && !reportsState)) return;
      if (Date.now() > deadline) {
        throw timeoutError(`the CPU reports ${reached}, not ${target}, ${timeout} ms after the request was accepted`);
      }
      await new Promise((r) => setTimeout(r, 200));
    }
  }

  // Data subscriptions.

  /** Subscribes to items; returns the subscription id notifications carry. */
  subscribe(items: SubscriptionItem[], options: SubscribeOptions = {}): Promise<number> {
    return this.mu.run(() => this.subscribeLocked(items, options));
  }

  private async subscribeLocked(items: SubscriptionItem[], requested: SubscribeOptions): Promise<number> {
    const cycle = requested.cycle && requested.cycle > 0 ? Math.floor(requested.cycle) : 100;
    const creditLimit = requested.creditLimit || 10;
    const creditStep = requested.creditStep || 5;
    if (creditLimit < -1 || creditLimit > 0x7fff || creditStep < -1 || creditStep > 255) {
      throw new S7CommPlusError("s7commplus: creditLimit must be -1 to 32767 and creditStep -1 to 255");
    }
    if (cycle > 0xffffffff) throw new S7CommPlusError("s7commplus: the subscription cycle is too long");
    if (this.s.subscriptionID === 0) throw protocolError("PLC did not provide a subscription container object");
    if (this.subscriptionCounter === 0) {
      this.subscriptionCounter = 1;
      this.subscriptionRelation = 0x7fffc001;
    }
    const [payload, tail] = buildSubscriptionPayload(
      this.s.subscriptionID,
      items,
      cycle,
      creditLimit,
      this.subscriptionCounter,
      this.subscriptionRelation,
    );
    const limit = this.r.maxRequestBytes;
    if (limit > 0 && payload.length + this.s.requestFrameOverhead() > limit) {
      throw new S7CommPlusError(
        `s7commplus: the subscription request needs ${payload.length + this.s.requestFrameOverhead()} bytes, over max_request_bytes=${limit}; subscribe fewer items`,
      );
    }
    const r = await this.exchange(P.FunctionCreateObject, payload, tail);
    let rv: bigint;
    let ids: number[];
    try {
      [rv, ids] = objectIDsOf(r.body);
    } catch (e) {
      this.closeTransport();
      throw wrap(e, "subscription reply");
    }
    if (rv !== 0n || ids.length === 0) throw new ReturnValueError("subscription", rv);
    this.subscriptions.set(ids[0]!, {
      items: [...items],
      options: requested,
      changeCounter: this.subscriptionCounter,
      creditLimit,
      creditStep: Math.max(0, creditStep),
      nextCreditLimit: creditLimit,
    });
    this.subscriptionCounter = (this.subscriptionCounter % 0xff) + 1;
    this.subscriptionRelation = (this.subscriptionRelation + 1) >>> 0;
    return ids[0]!;
  }

  private writeDeleteFixedQualifier(): boolean {
    return this.s.version === P.VersionV1 && !this.s.sessionKey;
  }

  /** Deletes a data subscription. */
  unsubscribe(id: number): Promise<void> {
    return this.mu.run(async () => {
      if (!this.subscriptions.has(id))
        throw new S7CommPlusError(`s7commplus: unknown subscription 0x${id.toString(16).toUpperCase()}`);
      const r = await this.exchange(
        P.FunctionDeleteObject,
        buildDeleteSubscriptionPayload(id, this.writeDeleteFixedQualifier()),
        4,
      );
      let rv: bigint | undefined;
      try {
        rv = returnValueOf(r.body);
      } catch {
        rv = undefined;
      }
      if (rv !== undefined && (rv & 0x8000n) !== 0n) throw new ReturnValueError("subscription delete", rv);
      this.subscriptions.delete(id);
    });
  }

  private sendCredit(id: number, limit: number): void {
    const value = Uint8Array.from([0x00, P.TypeInt, (limit >> 8) & 0xff, limit & 0xff]);
    const p = this.s.encodeRequestFlags(
      P.FunctionSetVariable,
      buildSetVariablePayload(id, idSubscriptionCreditLimit, value),
      4,
      0x74,
    );
    try {
      this.sendFrame(p.frame);
    } catch (e) {
      this.closeTransport();
      throw e;
    }
    this.s.requestSent(p);
  }

  /**
   * The notifications of the data subscriptions, one after another, for as long as there is a subscription:
   *
   *     for await (const n of client.notifications()) console.log(n.items);
   *
   * Other operations can run in between and while it waits, however long the PLC stays quiet. The loop ends when
   * close() is called or the last subscription is deleted. It throws a ConnectionError when the connection drops or
   * the client reconnects, and the signal's reason when the signal aborts. Use one loop at a time: two would share the
   * notifications between them.
   */
  notifications(options: { signal?: AbortSignal } = {}): AsyncGenerator<Notification, void, undefined> {
    return this.receiveAll(this.subscriptionsNow, () => this.nextData(), options.signal);
  }

  /** The alarm notifications, as notifications() gives those of the data subscriptions. */
  alarmEvents(
    options: { languages?: number[]; signal?: AbortSignal } = {},
  ): AsyncGenerator<AlarmEvent, void, undefined> {
    return this.receiveAll(this.alarmSubscriptionsNow, () => this.nextAlarms(options.languages), options.signal);
  }

  private readonly subscriptionsNow = () => this.subscriptions.size;
  private readonly alarmSubscriptionsNow = () => this.alarmSubscriptions.size;

  private async *receiveAll<T>(
    count: () => number,
    take: () => T | undefined,
    signal: AbortSignal | undefined,
  ): AsyncGenerator<T, void, undefined> {
    signal?.throwIfAborted();
    const generation = this.generation_;
    if (!this.closed && count() === 0) throw new S7CommPlusError("s7commplus: there is no subscription to wait for");
    for (;;) {
      let found: T;
      try {
        if (this.generation_ !== generation) {
          throw connectionError("the client reconnected during the wait; its subscriptions ended");
        }
        // In turns of a second, to notice that the last subscription was deleted.
        found = await this.nextNotification(1000, take, signal);
      } catch (e) {
        signal?.throwIfAborted();
        if (this.userClosed && e instanceof ConnectionError) return;
        if (!(e instanceof TimeoutError) || this.closed) throw e;
        if (count() === 0) return;
        continue;
      }
      yield found;
      signal?.throwIfAborted();
    }
  }

  /**
   * Waits for the next notification of a data subscription (timeout in ms; default the request timeout). Other
   * operations run while it waits.
   */
  receiveNotification(timeout = 0): Promise<Notification> {
    return this.nextNotification(timeout, () => this.nextData());
  }

  private nextData(): Notification | undefined {
    for (;;) {
      const message = this.takeNotification((id) => this.subscriptions.has(id));
      if (!message) return undefined;
      let n: Notification;
      try {
        [n] = decodeNotification(message);
      } catch (e) {
        throw wrap(e, "notification");
      }
      const state = this.subscriptions.get(n.subscriptionID)!;
      if (n.changeCounter !== state.changeCounter) continue; // one from before a re-subscription
      if (state.creditLimit > 0 && state.creditStep > 0 && n.creditTick >= state.nextCreditLimit - 1) {
        state.nextCreditLimit = (state.nextCreditLimit + state.creditStep) % 255;
        if (state.nextCreditLimit === 0) state.nextCreditLimit = state.creditStep;
        this.sendCredit(n.subscriptionID, state.nextCreditLimit);
      }
      return n;
    }
  }

  /** Waits until take finds a notification. It holds the lock only to read what has arrived. */
  private async nextNotification<T>(timeout: number, take: () => T | undefined, signal?: AbortSignal): Promise<T> {
    const deadline = Date.now() + (timeout > 0 ? timeout : this.r.requestTimeout);
    let source: ChunkQueue | undefined;
    for (;;) {
      signal?.throwIfAborted();
      const found = await this.mu.run(async () => {
        for (let reads = 0; ; reads++) {
          const n = take();
          if (n !== undefined) return n;
          if (this.closed || !this.iso) throw connectionError("not connected");
          if (source && source !== this.source) {
            throw connectionError("the client reconnected during the wait; its subscriptions ended");
          }
          source = this.source!;
          if (this.stream!.buf.length === 0 && source.idle()) return undefined;
          if (reads > 0 && Date.now() >= deadline) throw timeoutError("no notification within the timeout");
          await this.awaitNotification();
        }
      });
      if (found !== undefined) return found;
      try {
        await source!.wait(deadline, signal);
      } catch {
        throw timeoutError("no notification within the timeout");
      }
    }
  }

  /** Reads the message that has begun to arrive and queues it if it is a notification. */
  private async awaitNotification(): Promise<void> {
    let version: number;
    let message: Uint8Array;
    try {
      [version, message] = await this.stream!.next(Date.now() + this.r.requestTimeout, this.fragments());
    } catch (e) {
      this.closeTransport();
      throw e;
    }
    if (version === P.VersionSystemEvent) {
      try {
        checkSystemEvent(message);
      } catch (e) {
        this.closeTransport();
        throw e;
      }
      return;
    }
    if (message.length > 0 && (message[0] === P.OpcodeResponse || message[0] === P.OpcodeResponse2)) return;
    if (message.length === 0 || message[0] !== P.OpcodeNotification) {
      this.closeTransport();
      throw protocolError("unexpected message while waiting for a notification");
    }
    if (this.queued.length < maxQueuedNotifications) this.queued.push(message);
  }

  private takeNotification(match: (id: number) => boolean): Uint8Array | undefined {
    const kept: Uint8Array[] = [];
    let found: Uint8Array | undefined;
    for (const m of this.queued) {
      const id = notificationSubscription(m);
      if (!found && match(id)) found = m;
      else if (this.subscriptions.has(id) || this.alarmSubscriptions.has(id)) kept.push(m);
    }
    this.queued = kept;
    return found;
  }

  /** Re-creates the data subscriptions a reconnect dropped; returns old id to new id. */
  resubscribe(): Promise<Map<number, number>> {
    return this.mu.run(async () => {
      const renewed = new Map<number, number>();
      let firstErr: Error | undefined;
      const still: typeof this.pendingRestore = [];
      for (const p of this.pendingRestore) {
        try {
          renewed.set(p.oldID, await this.subscribeLocked(p.state.items, p.state.options));
        } catch (e) {
          firstErr ??= wrap(e, `subscription 0x${p.oldID.toString(16).toUpperCase()}`);
          still.push(p);
        }
      }
      this.pendingRestore = still;
      if (firstErr) throw firstErr;
      return renewed;
    });
  }

  // Alarms.

  /** The pending alarms, with texts in the given languages (LCIDs). */
  readAlarms(languages?: number[]): Promise<Alarm[]> {
    return this.mu.run(async () => {
      const r = await this.exchange(P.FunctionExplore, buildAlarmExplorePayload(), 5);
      return decodeAlarmExplore(r.body, languages);
    });
  }

  private alarmTextsAndDomainFilter(): boolean {
    if (this.s.sessionKey && this.s.family === 0x01) return false;
    const text = sessionVersionString(this.s.serverSessionVersion);
    return !(text !== undefined && s71200OrderNumber.test(text));
  }

  /** Subscribes to alarms; returns the subscription id. */
  subscribeAlarms(options: AlarmSubscribeOptions = {}): Promise<number> {
    return this.mu.run(async () => {
      if (this.s.subscriptionID === 0) throw protocolError("PLC did not provide a subscription container object");
      const payload = buildAlarmSubscriptionPayload(
        this.s.subscriptionID,
        options.languages,
        options.domains,
        options.creditLimit || 10,
        this.alarmTextsAndDomainFilter(),
      );
      const r = await this.exchange(P.FunctionCreateObject, payload, payload.length - 11);
      let rv: bigint;
      let ids: number[];
      try {
        [rv, ids] = objectIDsOf(r.body);
      } catch (e) {
        this.closeTransport();
        throw wrap(e, "alarm subscription reply");
      }
      if (rv !== 0n || ids.length === 0) throw new ReturnValueError("alarm subscription", rv);
      this.alarmSubscriptions.add(ids[0]!);
      return ids[0]!;
    });
  }

  unsubscribeAlarms(id: number): Promise<void> {
    return this.mu.run(async () => {
      if (!this.alarmSubscriptions.has(id)) {
        throw new S7CommPlusError(`s7commplus: unknown alarm subscription 0x${id.toString(16).toUpperCase()}`);
      }
      const r = await this.exchange(
        P.FunctionDeleteObject,
        buildDeleteSubscriptionPayload(id, this.writeDeleteFixedQualifier()),
        4,
      );
      let rv: bigint | undefined;
      try {
        rv = returnValueOf(r.body);
      } catch {
        rv = undefined;
      }
      if (rv !== undefined && (rv & 0x8000n) !== 0n) throw new ReturnValueError("alarm subscription delete", rv);
      this.alarmSubscriptions.delete(id);
      this.queued = this.queued.filter((m) => notificationSubscription(m) !== id);
    });
  }

  /**
   * Waits for the next alarm notification (timeout in ms; default the request timeout). Other operations run while
   * it waits.
   */
  receiveAlarms(timeout = 0, languages?: number[]): Promise<AlarmEvent> {
    return this.nextNotification(timeout, () => this.nextAlarms(languages));
  }

  private nextAlarms(languages?: number[]): AlarmEvent | undefined {
    const message = this.takeNotification((id) => this.alarmSubscriptions.has(id));
    if (!message) return undefined;
    try {
      return decodeAlarmEvent(message, languages);
    } catch (e) {
      throw wrap(e, "alarm notification");
    }
  }
}

function hex2(v: number): string {
  return v.toString(16).toUpperCase().padStart(2, "0");
}

/** The type-info id in the value of an access area's LID 1. */
function typeIDOf(area: number, v: Value): number {
  const id = v.uint();
  if (v.kind !== ValueKind.Scalar || v.datatype !== P.TypeRID || id === undefined) {
    throw protocolError(`LID 1 of access area ${area} is not a RID`);
  }
  return Number(id & 0xffffffffn);
}

/** The leaves of a tag (one), struct or array by name. */
interface ValuePlan {
  name: string;
  leaf: boolean;
  leaves: SymbolInfo[];
}

function splitTag(tag: string): [string, string] {
  const i = tag.indexOf(".");
  return i < 0 ? [tag, ""] : [tag.slice(0, i), tag.slice(i + 1)];
}

/** An error with a prefix, keeping its class. */
function wrap(e: unknown, prefix: string): Error {
  if (e instanceof Error) {
    e.message = `${prefix}: ${e.message}`;
    return e;
  }
  return new S7CommPlusError(`${prefix}: ${String(e)}`);
}

/** The data blocks an EXPLORE of the program lists. */
/** The address of a symbol. */
export function symbolAddress(s: SymbolInfo): Address {
  return { area: s.area, lids: s.lids, symbolCRC: 0 };
}

export function collectDataBlocks(items: Item[]): DataBlock[] {
  const out: DataBlock[] = [];
  let depth = 0;
  let level = -1;
  let cur: DataBlock = { relationID: 0, name: "", number: 0 };
  for (const it of items) {
    switch (it.kind) {
      case ItemKind.ObjectStart:
        depth++;
        if (level < 0 && P.isDataBlockClass(it.classID)) {
          level = depth;
          cur = { relationID: it.relationID, name: "", number: 0 };
        }
        break;
      case ItemKind.ObjectEnd:
        if (depth === level) {
          out.push(cur);
          level = -1;
        }
        depth--;
        break;
      case ItemKind.Attribute:
        if (depth !== level || it.value.kind !== ValueKind.Scalar) break;
        if (it.id === P.IDObjectVariableTypeName && it.value.datatype === P.TypeWString)
          cur.name = decodeObjectName(it.value.raw);
        else if (
          it.id === P.IDBlockBlockNumber &&
          (it.value.datatype === P.TypeUDInt || it.value.datatype === P.TypeUInt)
        ) {
          cur.number = Number((it.value.uint() ?? 0n) & 0xffffffffn);
        }
        break;
      default:
        break;
    }
  }
  return out;
}

/**
 * Splits n items into requests within maxItems and maxRequestBytes (0: off), each a range and its payload; throws
 * for an item that alone is over the byte limit.
 */
export function planRequests(
  n: number,
  maxItems: number,
  maxRequestBytes: number,
  overhead: number,
  build: (start: number, end: number) => Uint8Array,
): [[number, number][], Uint8Array[]] {
  const ranges: [number, number][] = [];
  const payloads: Uint8Array[] = [];
  if (n === 0) return [ranges, payloads];
  if (maxRequestBytes <= 0) {
    const size = maxItems > 0 ? maxItems : n;
    for (let start = 0; start < n; start += size) {
      const end = Math.min(start + size, n);
      ranges.push([start, end]);
      payloads.push(build(start, end));
    }
    return [ranges, payloads];
  }
  const budget = maxRequestBytes - overhead;
  const single = Array.from({ length: n }, (_, i) => build(i, i + 1).length);
  const fixed = n > 1 ? single[0]! + single[1]! - build(0, 2).length : 0;
  const limit = maxItems > 0 ? maxItems : n;
  for (let start = 0; start < n;) {
    let end = start + 1;
    let estimate = single[start]!;
    while (end < n && end - start < limit && estimate + single[end]! - fixed <= budget) {
      estimate += single[end]! - fixed;
      end++;
    }
    let payload = build(start, end);
    while (payload.length > budget && end - start > 1) {
      end--;
      payload = build(start, end);
    }
    if (payload.length > budget) {
      throw new S7CommPlusError(
        `s7commplus: item ${start + 1} alone needs a ${payload.length + overhead}-byte request, over max_request_bytes=${maxRequestBytes}; split the value or raise the limit`,
      );
    }
    ranges.push([start, end]);
    payloads.push(payload);
    start = end;
  }
  return [ranges, payloads];
}
