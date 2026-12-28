import { ContractError } from "@foundation/sdk-core";

import { contractError, errorName, isContractError, isDate } from "./errors.js";
import type { Clock, Numeric } from "../ports/contracts.js";
import { toBigInt } from "../ports/contracts.js";

const FUTURE_SKEW_MS = 5_000;
const CLOCK_FAILURES = new WeakSet<ContractError>();

function clockFailure(code: string, message: string): ContractError {
  const error = contractError(code, message);
  CLOCK_FAILURES.add(error);
  return error;
}

export function makeClockFailure(code: string, message: string): ContractError { return clockFailure(code, message); }

export function isClockFailure(error: unknown): boolean {
  return error instanceof ContractError && CLOCK_FAILURES.has(error);
}

function readClock<T>(method: string, read: () => T): T {
  try {
    return read();
  } catch (error) {
    if (isContractError(error)) throw error;
    if (errorName(error) === "TimeoutError") throw clockFailure("timeout", `Clock.${method} port raised TimeoutError`);
    throw clockFailure("unavailable", `Clock.${method} port raised ${errorName(error)}`);
  }
}

function timestampNs(value: unknown): bigint {
  if (!isDate(value)) throw contractError("invalid_request", "timestamp must be a Date");
  return BigInt(value.getTime()) * 1_000_000n;
}

function dateFromNs(ns: bigint): Date {
  const millis = Number(ns / 1_000_000n);
  if (!Number.isSafeInteger(millis)) throw contractError("clock_regression", "effective timestamp is outside Date range");
  const value = new Date(millis);
  if (Number.isNaN(value.getTime())) throw contractError("clock_regression", "effective timestamp is outside Date range");
  return value;
}

export class SystemClock implements Clock {
  wallTime(): Date { return new Date(); }
  monotonic(): bigint { return process.hrtime.bigint(); }
}

export class ReceivedAnchor {
  readonly receivedWall: Date;
  readonly receivedMonotonicNs: bigint;
  readonly token: number;

  constructor(receivedWall: Date, receivedMonotonicNs: Numeric, token: number) {
    if (!isDate(receivedWall)) throw contractError("invalid_request", "received_wall must be a Date");
    this.receivedWall = new Date(receivedWall.getTime());
    this.receivedMonotonicNs = toBigInt(receivedMonotonicNs);
    this.token = token;
    Object.freeze(this);
  }
}

interface AnchorState {
  anchor: ReceivedAnchor;
  highWaterNs: bigint | null;
  rejectedCode: string | null;
  rejectedMessage: string | null;
  rejectedClock: boolean;
}

export class AnchoredClock {
  private readonly _clock: Clock;
  private _nextToken = 1;
  private readonly _anchors = new Map<number, AnchorState>();

  constructor(clock: Clock) {
    if (clock === null || typeof clock !== "object" || typeof (clock as Clock).wallTime !== "function" || typeof (clock as Clock).monotonic !== "function") {
      throw contractError("invalid_request", "clock must provide wallTime() and monotonic()");
    }
    this._clock = clock;
  }

  capture(receivedWall?: Date): ReceivedAnchor {
    const wall = receivedWall === undefined
      ? readClock("wallTime", () => this._clock.wallTime())
      : receivedWall;
    if (!isDate(wall)) throw contractError("invalid_request", "received_wall must be a Date");
    const monotonicNow = readClock("monotonic", () => this._clock.monotonic());
    if (typeof monotonicNow === "number" && (!Number.isInteger(monotonicNow) || monotonicNow < 0)) {
      throw contractError("invalid_request", "clock.monotonic() must return a non-negative integer nanosecond value");
    }
    if (typeof monotonicNow === "bigint" && monotonicNow < 0n) throw contractError("invalid_request", "clock.monotonic() must return a non-negative integer nanosecond value");
    if (typeof monotonicNow !== "number" && typeof monotonicNow !== "bigint") throw contractError("invalid_request", "clock.monotonic() must return a non-negative integer nanosecond value");
    const token = this._nextToken++;
    const anchor = new ReceivedAnchor(wall, monotonicNow, token);
    this._anchors.set(token, { anchor, highWaterNs: null, rejectedCode: null, rejectedMessage: null, rejectedClock: false });
    return anchor;
  }

  private registered(anchor: ReceivedAnchor): AnchorState {
    if (!(anchor instanceof ReceivedAnchor)) throw contractError("anchor_missing", "effective time requires a ReceivedAnchor");
    const state = this._anchors.get(anchor.token);
    if (state === undefined || state.anchor !== anchor) {
      throw contractError("anchor_missing", "monotonic anchor is absent or belongs to another process lifetime");
    }
    return state;
  }

  private reject(state: AnchorState, error: ContractError): void {
    if (state.rejectedCode === null) {
      state.rejectedCode = error.error_code;
      state.rejectedMessage = error.message;
      state.rejectedClock = isClockFailure(error);
    }
  }

  private rejectedError(state: AnchorState): ContractError {
    const code = state.rejectedCode ?? "invalid_request";
    const message = state.rejectedMessage ?? "anchor was rejected and cannot be reused";
    return state.rejectedClock ? clockFailure(code, message) : contractError(code, message);
  }

  private readMonotonic(): bigint {
    const value = readClock("monotonic", () => this._clock.monotonic());
    if (typeof value === "number") {
      if (!Number.isInteger(value) || value < 0) throw contractError("invalid_request", "clock.monotonic() must return a non-negative integer nanosecond value");
      return BigInt(value);
    }
    if (typeof value !== "bigint" || value < 0n) throw contractError("invalid_request", "clock.monotonic() must return a non-negative integer nanosecond value");
    return value;
  }

  effectiveNowNs(anchor: ReceivedAnchor): bigint {
    const state = this.registered(anchor);
    if (state.rejectedCode !== null && (state.rejectedCode === "clock_regression" || state.rejectedClock)) {
      throw this.rejectedError(state);
    }
    try {
      const wallNow = readClock("wallTime", () => this._clock.wallTime());
      if (!isDate(wallNow)) throw contractError("invalid_request", "wall_time must be a Date");
      const monotonicNow = this.readMonotonic();
      if (monotonicNow < state.anchor.receivedMonotonicNs) {
        throw contractError("clock_regression", "monotonic clock moved before the received-material anchor");
      }
      const elapsedNs = monotonicNow - state.anchor.receivedMonotonicNs;
      const anchoredWallNs = timestampNs(state.anchor.receivedWall) + elapsedNs;
      const observedNs = maxBig(timestampNs(wallNow), anchoredWallNs);
      if (state.highWaterNs === null || observedNs > state.highWaterNs) state.highWaterNs = observedNs;
      return state.highWaterNs;
    } catch (error) {
      if (error instanceof ContractError) this.reject(state, error);
      throw error;
    }
  }

  effectiveNow(anchor: ReceivedAnchor): Date { return dateFromNs(this.effectiveNowNs(anchor)); }

  effectiveNowAndAgeMs(anchor: ReceivedAnchor, issuedAt: Date): [Date, number] {
    const effectiveNs = this.effectiveNowNs(anchor);
    const issuedNs = timestampNs(issuedAt);
    return [dateFromNs(effectiveNs), Number(maxBig(0n, (effectiveNs - issuedNs) / 1_000_000n))];
  }

  ageMs(anchor: ReceivedAnchor, issuedAt: Date): number {
    const effectiveNs = this.effectiveNowNs(anchor);
    return Number(maxBig(0n, (effectiveNs - timestampNs(issuedAt)) / 1_000_000n));
  }

  ensureFresh(anchor: ReceivedAnchor, options: { issuedAt: Date; validUntil: Date; maxStaleMs: number }): Date {
    const state = this.registered(anchor);
    if (state.rejectedCode !== null) throw this.rejectedError(state);
    try {
      if (!Number.isInteger(options.maxStaleMs) || options.maxStaleMs < 0) throw contractError("invalid_request", "max_stale_ms must be a non-negative integer");
      const effectiveNs = this.effectiveNowNs(anchor);
      const issuedNs = timestampNs(options.issuedAt);
      const validNs = timestampNs(options.validUntil);
      if (issuedNs - effectiveNs > BigInt(FUTURE_SKEW_MS) * 1_000_000n) throw contractError("snapshot_stale", "issued_at is too far in the future");
      const ageMs = Number(maxBig(0n, (effectiveNs - issuedNs) / 1_000_000n));
      if (ageMs >= options.maxStaleMs) throw contractError("snapshot_stale", "material age reached max_stale at effective_now");
      if (effectiveNs >= validNs) throw contractError("snapshot_stale", "effective_now reached valid_until");
      return dateFromNs(effectiveNs);
    } catch (error) {
      if (error instanceof ContractError) this.reject(state, error);
      throw error;
    }
  }

  clear(): void { this._anchors.clear(); }

  discard(anchor: ReceivedAnchor): void {
    if (!(anchor instanceof ReceivedAnchor)) return;
    const state = this._anchors.get(anchor.token);
    if (state !== undefined && state.anchor === anchor) this._anchors.delete(anchor.token);
  }
}

function maxBig(a: bigint, b: bigint): bigint { return a > b ? a : b; }

export type { Numeric };
