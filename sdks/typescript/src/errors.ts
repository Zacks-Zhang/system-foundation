import type { ErrorCode } from "./_generated/index.js";

export class ContractError extends Error {
  readonly error_code: ErrorCode;

  constructor(errorCode: ErrorCode, message: string) {
    super(message);
    this.name = "ContractError";
    this.error_code = errorCode;
  }
}

export function invalidRequest(message: string): ContractError {
  return new ContractError("invalid_request", message);
}
