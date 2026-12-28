import { contractError } from "./errors.js";

export enum RuntimeState {
  EMPTY = "EMPTY",
  BOOTSTRAPPING = "BOOTSTRAPPING",
  READY = "READY",
  DEGRADED = "DEGRADED",
  STALE = "STALE",
  BLOCKED = "BLOCKED",
}

export class CapabilitySet {
  readonly #values: Set<string>;

  constructor(values: Iterable<string>) {
    if (values instanceof Set || Array.isArray(values) || typeof (values as Iterable<string>)[Symbol.iterator] === "function") {
      const set = new Set(values);
      for (const value of set) if (typeof value !== "string") throw contractError("invalid_request", "capability values must be strings");
      this.#values = set;
    } else {
      throw contractError("invalid_request", "capability values must be a set of strings");
    }
    Object.freeze(this);
  }

  static empty(): CapabilitySet { return new CapabilitySet([]); }
  get values(): ReadonlySet<string> { return new Set(this.#values); }
  has(value: string): boolean { return this.#values.has(value); }
  get size(): number { return this.#values.size; }
  [Symbol.iterator](): Iterator<string> { return this.#values[Symbol.iterator](); }
}

export class HealthSnapshot {
  readonly state: RuntimeState;
  readonly readiness: boolean;
  readonly liveness: boolean;
  readonly generation: number;
  readonly reasonCode: string;
  readonly reasonMessage: string;
  readonly capabilities: CapabilitySet;

  constructor(state: RuntimeState, readiness: boolean, liveness: boolean, generation: number, reasonCode: string, reasonMessage: string, capabilities: CapabilitySet) {
    if (!(state in RuntimeState)) throw contractError("invalid_request", "health state must be RuntimeState");
    if (typeof readiness !== "boolean" || typeof liveness !== "boolean") throw contractError("invalid_request", "readiness and liveness must be booleans");
    if (readiness !== (state === RuntimeState.READY)) throw contractError("invalid_request", "readiness must be true only in READY");
    if (!Number.isInteger(generation) || generation < 0) throw contractError("invalid_request", "generation must be a non-negative integer");
    if (typeof reasonCode !== "string" || reasonCode.length === 0) throw contractError("invalid_request", "reason_code must be non-empty");
    if (typeof reasonMessage !== "string") throw contractError("invalid_request", "reason_message must be a string");
    if (!(capabilities instanceof CapabilitySet)) throw contractError("invalid_request", "capabilities must be CapabilitySet");
    this.state = state; this.readiness = readiness; this.liveness = liveness; this.generation = generation;
    this.reasonCode = reasonCode; this.reasonMessage = reasonMessage; this.capabilities = capabilities;
    Object.freeze(this);
  }
}

const ALLOWED_TRANSITIONS: Record<RuntimeState, ReadonlySet<RuntimeState>> = {
  [RuntimeState.EMPTY]: new Set([RuntimeState.BOOTSTRAPPING, RuntimeState.EMPTY]),
  [RuntimeState.BOOTSTRAPPING]: new Set([RuntimeState.READY, RuntimeState.STALE, RuntimeState.BLOCKED, RuntimeState.EMPTY]),
  [RuntimeState.READY]: new Set([RuntimeState.DEGRADED, RuntimeState.STALE, RuntimeState.BLOCKED, RuntimeState.EMPTY]),
  [RuntimeState.DEGRADED]: new Set([RuntimeState.READY, RuntimeState.STALE, RuntimeState.BLOCKED, RuntimeState.EMPTY]),
  [RuntimeState.STALE]: new Set([RuntimeState.BOOTSTRAPPING, RuntimeState.BLOCKED, RuntimeState.EMPTY]),
  [RuntimeState.BLOCKED]: new Set([RuntimeState.BOOTSTRAPPING, RuntimeState.EMPTY]),
};

export function requireTransition(source: RuntimeState, target: RuntimeState): void {
  if (!(source in RuntimeState) || !(target in RuntimeState)) throw contractError("invalid_request", "state transition endpoints must be RuntimeState");
  if (!ALLOWED_TRANSITIONS[source].has(target)) throw contractError("invalid_transition", `runtime transition ${source} -> ${target} is not allowed`);
}
