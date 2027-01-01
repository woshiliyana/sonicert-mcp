// Thin HTTP client for Sonicert paid-credit API v1 (/api/v1/detect, /api/v1/upload-ticket)
// and pinned official HMAC receipt verifier (/api/receipt/verify).
// Security invariants (Codex P0 #4, #5 & Round 2 P0 #1):
//   - Production origin is strictly pinned to https://sonicert.com (zero env override).
//   - R2 PUT targets are restricted to https://*.r2.cloudflarestorage.com/**/api-v1/**.
//   - Every fetch uses `redirect: "error"` so redirects cannot leak Bearer keys or audio.
//   - Caller AbortSignal propagates through ticket, R2 PUT, detect, and polling sleeps.
//   - Direct POST, ticket POST, and GET 200 responses are strictly validated for valid JSON,
//     complete terminal fields, AND exact `file_sha256 === local file.sha256`:
//       * Malformed/truncated 200 on POST -> recovers via GET with SAME Idempotency-Key.
//       * Digest mismatch -> rejects with `IDEMPOTENCY_DIGEST_MISMATCH` (never delivers old file).
//       * Only explicit HTTP 410 sets `retryWithNewKeyAllowed: true`.
//   - `verifySonicertReceipt` never misreports malformed/truncated 200 JSON as a tampered receipt:
//     network failures and corrupted responses explicitly report `signature_verified: "unverified_offline"`.
import { inflateRawSync } from "node:zlib";
import {
  DIRECT_UPLOAD_MAX_BYTES,
  sha256Hex,
  type ValidatedLocalAudioFile,
} from "./security.js";

export const OFFICIAL_SONICERT_ORIGIN = "https://sonicert.com";
const USER_AGENT = "sonicert-mcp/0.1.0";
const SHA256_RE = /^[a-f0-9]{64}$/i;
const VALID_VERDICTS = new Set(["ai", "human", "inconclusive"]);

export type FetchLike = typeof fetch;

export type RecoveryErrorCode =
  | "OPERATION_RELEASED"
  | "IDEMPOTENCY_DIGEST_MISMATCH"
  | "RECOVERY_UNCERTAIN"
  | "POLL_TIMEOUT";

export class SonicertRecoveryError extends Error {
  readonly code: RecoveryErrorCode;
  readonly idempotencyKey: string;
  readonly retryWithNewKeyAllowed: boolean;
  readonly httpStatus?: number;

  constructor(
    code: RecoveryErrorCode,
    message: string,
    opts: { idempotencyKey: string; retryWithNewKeyAllowed: boolean; httpStatus?: number },
  ) {
    super(message);
    this.name = "SonicertRecoveryError";
    this.code = code;
    this.idempotencyKey = opts.idempotencyKey;
    this.retryWithNewKeyAllowed = opts.retryWithNewKeyAllowed;
    this.httpStatus = opts.httpStatus;
  }
}

/**
 * Resolves the API origin. NEVER reads `process.env` — production CLI ALWAYS
 * uses the pinned official origin `https://sonicert.com`. Explicit `baseUrl`
 * argument is intended strictly for programmatic unit tests.
 */
export function resolveApiBaseUrl(explicitOverride?: string): string {
  if (!explicitOverride) return OFFICIAL_SONICERT_ORIGIN;
  const parsed = new URL(explicitOverride.trim());
  if (parsed.username || parsed.password) {
    throw new Error("Base URL must not embed credentials.");
  }
  const isLocalTest =
    parsed.protocol === "http:" &&
    (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost");
  if (parsed.protocol !== "https:" && !isLocalTest) {
    throw new Error("API base URL must use https:// (except localhost for unit tests).");
  }
  return parsed.origin;
}

/**
 * Validates presigned R2 upload URL returned by /api/v1/upload-ticket before
 * transmitting audio bytes: HTTPS only, Cloudflare R2 host suffix, `/api-v1/`
 * path prefix, and zero embedded credentials.
 */
export function assertAllowedR2UploadUrl(
  rawUrl: string,
  allowedTestOrigin?: string,
): URL {
  const parsed = new URL(rawUrl);
  if (parsed.username || parsed.password) {
    throw new Error("Refused upload URL with embedded credentials.");
  }
  if (!parsed.pathname.includes("/api-v1/")) {
    throw new Error("Refused upload URL outside /api-v1/ prefix.");
  }
  if (allowedTestOrigin && parsed.origin === allowedTestOrigin) {
    return parsed;
  }
  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol !== "https:" || !host.endsWith(".r2.cloudflarestorage.com")) {
    throw new Error(
      `Refused untrusted upload destination host (${parsed.origin}). Only Cloudflare R2 HTTPS endpoints are permitted.`,
    );
  }
  return parsed;
}

export function defaultIdempotencyKey(fileSha256: string): string {
  return `mcp_${sha256Hex(`${fileSha256}:600`).slice(0, 32)}`;
}

function combineSignal(signal: AbortSignal | undefined, timeoutMs: number): AbortSignal {
  const timer = AbortSignal.timeout(timeoutMs);
  return signal ? AbortSignal.any([signal, timer]) : timer;
}

function abortableSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.reject(signal.reason ?? new DOMException("Aborted", "AbortError"));
  }
  return new Promise<void>((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason ?? new DOMException("Aborted", "AbortError"));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function isAbortError(err: unknown, signal?: AbortSignal): boolean {
  if (signal?.aborted) return true;
  return (
    err instanceof Error &&
    (err.name === "AbortError" || err.name === "TimeoutError")
  );
}

type ParsedTerminalDetect =
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; reason: "malformed" }
  | { ok: false; reason: "digest_mismatch"; returnedSha256: string };

/**
 * Strictly parses and validates a 200 terminal detection response against the
 * expected local file SHA-256 (Codex Round 2 P0 #1). Never accepts empty `{}`
 * from broken JSON or a report belonging to a different file SHA-256.
 */
async function parseAndValidateDetectTerminalBody(
  res: Response,
  expectedSha256: string,
): Promise<ParsedTerminalDetect> {
  let rawText: string;
  try {
    rawText = await res.text();
  } catch {
    return { ok: false, reason: "malformed" };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return { ok: false, reason: "malformed" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, reason: "malformed" };
  }
  const obj = parsed as Record<string, unknown>;
  if (
    obj.status !== "completed" ||
    typeof obj.verdict !== "string" ||
    !VALID_VERDICTS.has(obj.verdict) ||
    typeof obj.file_sha256 !== "string" ||
    !SHA256_RE.test(obj.file_sha256) ||
    typeof obj.credit_charged !== "boolean" ||
    typeof obj.credits_remaining !== "number" ||
    !Number.isFinite(obj.credits_remaining)
  ) {
    return { ok: false, reason: "malformed" };
  }
  if (obj.file_sha256.toLowerCase() !== expectedSha256.toLowerCase()) {
    return {
      ok: false,
      reason: "digest_mismatch",
      returnedSha256: obj.file_sha256.toLowerCase(),
    };
  }
  return { ok: true, data: obj };
}

/**
 * Recovers an in-flight, 5xx, corrupted-200, or network-interrupted detection
 * using the EXACT same Idempotency-Key (`GET /api/v1/detect?idempotency_key=...`).
 * Always verifies returned `file_sha256 === expectedSha256`.
 * NEVER silently generates a fresh key; only marks `retryWithNewKeyAllowed=true`
 * when the server explicitly returns 410 confirming the prior credit was released.
 */
async function pollOperationResult(params: {
  baseUrl: string;
  apiKey: string;
  idempotencyKey: string;
  expectedSha256: string;
  fetchImpl: FetchLike;
  signal?: AbortSignal;
  maxPolls?: number;
  pollIntervalMs?: number;
}): Promise<Record<string, unknown>> {
  const maxPolls = params.maxPolls ?? 15;
  const interval = params.pollIntervalMs ?? 2000;

  for (let i = 0; i < maxPolls; i++) {
    if (params.signal?.aborted) {
      throw params.signal.reason ?? new DOMException("Aborted", "AbortError");
    }
    let res: Response;
    try {
      res = await params.fetchImpl(
        `${params.baseUrl}/api/v1/detect?idempotency_key=${encodeURIComponent(params.idempotencyKey)}`,
        {
          method: "GET",
          redirect: "error",
          signal: combineSignal(params.signal, 30_000),
          headers: {
            Authorization: `Bearer ${params.apiKey}`,
            "User-Agent": USER_AGENT,
          },
        },
      );
    } catch (err) {
      if (params.signal?.aborted) throw err;
      throw new SonicertRecoveryError(
        "RECOVERY_UNCERTAIN",
        `Network error while polling status for idempotency_key=${params.idempotencyKey}. Do NOT retry with a new idempotency key until status is confirmed.`,
        { idempotencyKey: params.idempotencyKey, retryWithNewKeyAllowed: false },
      );
    }

    if (res.status === 200) {
      const checked = await parseAndValidateDetectTerminalBody(res, params.expectedSha256);
      if (checked.ok) return checked.data;
      if (checked.reason === "digest_mismatch") {
        throw new SonicertRecoveryError(
          "IDEMPOTENCY_DIGEST_MISMATCH",
          `Idempotency key "${params.idempotencyKey}" belongs to a different audio file (server returned sha256=${checked.returnedSha256}, local file is ${params.expectedSha256}). Refusing to deliver mismatched report.`,
          {
            idempotencyKey: params.idempotencyKey,
            retryWithNewKeyAllowed: false,
            httpStatus: 409,
          },
        );
      }
      throw new SonicertRecoveryError(
        "RECOVERY_UNCERTAIN",
        `Status poll for idempotency_key=${params.idempotencyKey} returned a malformed or incomplete 200 response body. Do NOT switch to a new idempotency key automatically.`,
        {
          idempotencyKey: params.idempotencyKey,
          retryWithNewKeyAllowed: false,
          httpStatus: 200,
        },
      );
    }

    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (res.status === 202) {
      if (i + 1 < maxPolls) {
        await abortableSleep(interval, params.signal);
        continue;
      }
      break;
    }
    if (res.status === 410) {
      throw new SonicertRecoveryError(
        "OPERATION_RELEASED",
        `Operation ${params.idempotencyKey} was confirmed released (0 credits charged). You may ask the user to authorize a retry with a new idempotency_key.`,
        {
          idempotencyKey: params.idempotencyKey,
          retryWithNewKeyAllowed: true,
          httpStatus: 410,
        },
      );
    }
    throw new SonicertRecoveryError(
      "RECOVERY_UNCERTAIN",
      `Status poll for idempotency_key=${params.idempotencyKey} returned HTTP ${res.status}: ${JSON.stringify(data)}. Do NOT switch to a new idempotency key automatically.`,
      {
        idempotencyKey: params.idempotencyKey,
        retryWithNewKeyAllowed: false,
        httpStatus: res.status,
      },
    );
  }

  throw new SonicertRecoveryError(
    "POLL_TIMEOUT",
    `Operation ${params.idempotencyKey} is still in progress after polling timeout. Re-poll with the same idempotency_key before creating a new request.`,
    { idempotencyKey: params.idempotencyKey, retryWithNewKeyAllowed: false, httpStatus: 202 },
  );
}

export async function runSonicertDetect(params: {
  file: ValidatedLocalAudioFile;
  apiKey: string;
  idempotencyKey?: string;
  baseUrl?: string;
  allowedUploadOriginForTests?: string;
  fetchImpl?: FetchLike;
  signal?: AbortSignal;
  maxPolls?: number;
  pollIntervalMs?: number;
}): Promise<Record<string, unknown>> {
  const fetchImpl = params.fetchImpl ?? fetch;
  const baseUrl = resolveApiBaseUrl(params.baseUrl);
  const idemKey = params.idempotencyKey?.trim() || defaultIdempotencyKey(params.file.sha256);

  if (params.signal?.aborted) {
    throw params.signal.reason ?? new DOMException("Aborted", "AbortError");
  }

  const recoverSameKey = () =>
    pollOperationResult({
      baseUrl,
      apiKey: params.apiKey,
      idempotencyKey: idemKey,
      expectedSha256: params.file.sha256,
      fetchImpl,
      signal: params.signal,
      maxPolls: params.maxPolls,
      pollIntervalMs: params.pollIntervalMs,
    });

  const handleDetectPostResponse = async (res: Response): Promise<Record<string, unknown>> => {
    if (res.status === 200) {
      const checked = await parseAndValidateDetectTerminalBody(res, params.file.sha256);
      if (checked.ok) return checked.data;
      if (checked.reason === "digest_mismatch") {
        throw new SonicertRecoveryError(
          "IDEMPOTENCY_DIGEST_MISMATCH",
          `Server returned report for sha256=${checked.returnedSha256}, which does not match local file sha256=${params.file.sha256}.`,
          { idempotencyKey: idemKey, retryWithNewKeyAllowed: false, httpStatus: 409 },
        );
      }
      // Corrupted or truncated 200 response body -> recover authoritatively via GET with SAME key
      return await recoverSameKey();
    }

    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (res.status >= 500 || (res.status === 409 && data.error === "REQUEST_IN_PROGRESS")) {
      return await recoverSameKey();
    }
    if (res.status === 410) {
      throw new SonicertRecoveryError(
        "OPERATION_RELEASED",
        `Operation ${idemKey} was already released (0 credits charged). Authorize a retry with a new idempotency_key if needed.`,
        { idempotencyKey: idemKey, retryWithNewKeyAllowed: true, httpStatus: 410 },
      );
    }
    throw new Error(`Sonicert API detect failed (${res.status}): ${JSON.stringify(data)}`);
  };

  if (params.file.sizeBytes <= DIRECT_UPLOAD_MAX_BYTES) {
    const form = new FormData();
    form.append(
      "file",
      new Blob([new Uint8Array(params.file.bytes)], { type: "application/octet-stream" }),
      params.file.filename,
    );
    let res: Response;
    try {
      res = await fetchImpl(`${baseUrl}/api/v1/detect`, {
        method: "POST",
        redirect: "error",
        signal: combineSignal(params.signal, 180_000),
        headers: {
          Authorization: `Bearer ${params.apiKey}`,
          "Idempotency-Key": idemKey,
          "User-Agent": USER_AGENT,
        },
        body: form,
      });
    } catch (err) {
      if (params.signal?.aborted) throw err;
      return await recoverSameKey();
    }
    return await handleDetectPostResponse(res);
  }

  // > 4 MiB up to 50 MiB: authenticated private R2 one-time upload ticket flow
  let ticketRes: Response;
  try {
    ticketRes = await fetchImpl(`${baseUrl}/api/v1/upload-ticket`, {
      method: "POST",
      redirect: "error",
      signal: combineSignal(params.signal, 30_000),
      headers: {
        Authorization: `Bearer ${params.apiKey}`,
        "Idempotency-Key": idemKey,
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
      },
      body: JSON.stringify({
        filename: params.file.filename,
        content_length: params.file.sizeBytes,
        sha256: params.file.sha256,
      }),
    });
  } catch (err) {
    if (params.signal?.aborted) throw err;
    return await recoverSameKey();
  }

  const ticketData = (await ticketRes.json().catch(() => ({}))) as Record<string, unknown>;
  if (
    ticketRes.status >= 500 ||
    (ticketRes.status === 409 &&
      (ticketData.error === "ALREADY_COMPLETED_USE_GET" ||
        ticketData.error === "REQUEST_IN_PROGRESS"))
  ) {
    return await recoverSameKey();
  }
  if (ticketRes.status === 410) {
    throw new SonicertRecoveryError(
      "OPERATION_RELEASED",
      `Operation ${idemKey} was already released (0 credits charged). Authorize a retry with a new idempotency_key if needed.`,
      { idempotencyKey: idemKey, retryWithNewKeyAllowed: true, httpStatus: 410 },
    );
  }
  if (
    !ticketRes.ok ||
    typeof ticketData.ticket_id !== "string" ||
    typeof ticketData.upload_url !== "string"
  ) {
    throw new Error(
      `Sonicert upload-ticket failed (${ticketRes.status}): ${JSON.stringify(ticketData)}`,
    );
  }

  // Strictly validate R2 upload URL host & prefix before sending any audio bytes
  const validatedUploadUrl = assertAllowedR2UploadUrl(
    ticketData.upload_url,
    params.allowedUploadOriginForTests,
  );

  // Upload bytes directly to signed private R2 URL with exact Content-Length, NO redirects, NO Authorization
  const putRes = await fetchImpl(validatedUploadUrl.toString(), {
    method: "PUT",
    redirect: "error",
    signal: combineSignal(params.signal, 120_000),
    headers: {
      "Content-Length": String(params.file.sizeBytes),
      "Content-Type": "application/octet-stream",
    },
    body: new Uint8Array(params.file.bytes),
  });
  if (!putRes.ok) {
    throw new Error(`Private R2 upload failed (${putRes.status})`);
  }

  let detectRes: Response;
  try {
    detectRes = await fetchImpl(`${baseUrl}/api/v1/detect`, {
      method: "POST",
      redirect: "error",
      signal: combineSignal(params.signal, 180_000),
      headers: {
        Authorization: `Bearer ${params.apiKey}`,
        "Idempotency-Key": idemKey,
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
      },
      body: JSON.stringify({ ticket_id: ticketData.ticket_id }),
    });
  } catch (err) {
    if (params.signal?.aborted) throw err;
    return await recoverSameKey();
  }

  return await handleDetectPostResponse(detectRes);
}

export function extractReceiptToken(input: string): string | null {
  const trimmed = input.trim();
  if (!trimmed || trimmed.length > 2500) return null;
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      const match = /^\/r\/([^/?#]+)$/.exec(parsed.pathname);
      if (!match) return null;
      const decoded = decodeURIComponent(match[1]);
      return decoded.length <= 2048 ? decoded : null;
    } catch {
      return null;
    }
  }
  return trimmed.length <= 2048 ? trimmed : null;
}

function decodeUnverifiedPayloadSha256(token: string): string | null {
  const dot = token.lastIndexOf(".");
  if (dot <= 0) return null;
  try {
    const raw = inflateRawSync(Buffer.from(token.slice(0, dot), "base64url"), {
      maxOutputLength: 16_384,
    });
    const wire = JSON.parse(raw.toString("utf8")) as { sh?: unknown };
    if (typeof wire.sh !== "string") return null;
    if (/^[a-f0-9]{64}$/.test(wire.sh)) return wire.sh;
    if (/^[A-Za-z0-9_-]{43}$/.test(wire.sh)) {
      const buf = Buffer.from(wire.sh, "base64url");
      if (buf.length === 32) return buf.toString("hex");
    }
    return null;
  } catch {
    return null;
  }
}

export type VerifyReceiptToolOutput = {
  signature_verified: true | false | "unverified_offline";
  verification_endpoint: string | null;
  receipt_sha256: string | null;
  local_file_sha256: string | null;
  local_file_hash_matched: boolean | null;
  receipt_details: Record<string, unknown> | null;
  warning?: string;
};

/**
 * Verifies a Sonicert receipt token against the pinned official HMAC verification
 * endpoint (`POST https://sonicert.com/api/receipt/verify`) — NEVER uploads audio.
 * Explicitly returns `signature_verified: "unverified_offline"` when `offline: true`,
 * when the network fails, OR when the HTTP 200 body is malformed/truncated (never
 * misreporting transport corruption as a tampered receipt — Codex Round 2 P0 #1).
 */
export async function verifySonicertReceipt(params: {
  receipt: string;
  localFileSha256?: string | null;
  offline?: boolean;
  baseUrl?: string;
  fetchImpl?: FetchLike;
  signal?: AbortSignal;
}): Promise<VerifyReceiptToolOutput> {
  const token = extractReceiptToken(params.receipt);
  if (!token) {
    throw new Error("Invalid receipt token or https://sonicert.com/r/<token> URL.");
  }
  const localSha = params.localFileSha256 ?? null;

  if (params.offline) {
    const payloadSha = decodeUnverifiedPayloadSha256(token);
    return {
      signature_verified: "unverified_offline",
      verification_endpoint: null,
      receipt_sha256: payloadSha,
      local_file_sha256: localSha,
      local_file_hash_matched: payloadSha && localSha ? payloadSha === localSha : null,
      receipt_details: null,
      warning:
        "Offline mode: HMAC-SHA256 signature was NOT verified because the signing key lives exclusively on Sonicert servers. Only the unauthenticated token payload hash was inspected.",
    };
  }

  const fetchImpl = params.fetchImpl ?? fetch;
  const baseUrl = resolveApiBaseUrl(params.baseUrl);
  const endpoint = `${baseUrl}/api/receipt/verify`;

  let res: Response;
  try {
    res = await fetchImpl(endpoint, {
      method: "POST",
      redirect: "error",
      signal: combineSignal(params.signal, 20_000),
      headers: {
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
      },
      body: JSON.stringify({ token }),
    });
  } catch (err) {
    if (isAbortError(err, params.signal) && params.signal?.aborted) {
      throw err;
    }
    const payloadSha = decodeUnverifiedPayloadSha256(token);
    return {
      signature_verified: "unverified_offline",
      verification_endpoint: endpoint,
      receipt_sha256: payloadSha,
      local_file_sha256: localSha,
      local_file_hash_matched: payloadSha && localSha ? payloadSha === localSha : null,
      receipt_details: null,
      warning:
        "Network failure reaching https://sonicert.com/api/receipt/verify: HMAC-SHA256 signature is UNVERIFIED OFFLINE. Re-run when online to verify authenticity.",
    };
  }

  let rawText: string;
  try {
    rawText = await res.text();
  } catch {
    const payloadSha = decodeUnverifiedPayloadSha256(token);
    return {
      signature_verified: "unverified_offline",
      verification_endpoint: endpoint,
      receipt_sha256: payloadSha,
      local_file_sha256: localSha,
      local_file_hash_matched: payloadSha && localSha ? payloadSha === localSha : null,
      receipt_details: null,
      warning:
        "Truncated response stream from https://sonicert.com/api/receipt/verify: HMAC-SHA256 signature is UNVERIFIED (not tampered). Re-run to verify.",
    };
  }

  if (!res.ok) {
    throw new Error(`Official receipt verification failed (${res.status}): ${rawText.slice(0, 300)}`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    const payloadSha = decodeUnverifiedPayloadSha256(token);
    return {
      signature_verified: "unverified_offline",
      verification_endpoint: endpoint,
      receipt_sha256: payloadSha,
      local_file_sha256: localSha,
      local_file_hash_matched: payloadSha && localSha ? payloadSha === localSha : null,
      receipt_details: null,
      warning:
        "Malformed JSON response from https://sonicert.com/api/receipt/verify: HMAC-SHA256 signature is UNVERIFIED (do not treat as tampered). Re-run to verify.",
    };
  }

  if (
    !parsed ||
    typeof parsed !== "object" ||
    Array.isArray(parsed) ||
    typeof (parsed as Record<string, unknown>).signature_valid !== "boolean"
  ) {
    const payloadSha = decodeUnverifiedPayloadSha256(token);
    return {
      signature_verified: "unverified_offline",
      verification_endpoint: endpoint,
      receipt_sha256: payloadSha,
      local_file_sha256: localSha,
      local_file_hash_matched: payloadSha && localSha ? payloadSha === localSha : null,
      receipt_details: null,
      warning:
        "Incomplete verification payload from https://sonicert.com/api/receipt/verify (missing boolean signature_valid): HMAC-SHA256 signature is UNVERIFIED.",
    };
  }

  const data = parsed as Record<string, unknown>;
  const valid = data.signature_valid === true;
  if (valid && (typeof data.sha256 !== "string" || !SHA256_RE.test(data.sha256))) {
    const payloadSha = decodeUnverifiedPayloadSha256(token);
    return {
      signature_verified: "unverified_offline",
      verification_endpoint: endpoint,
      receipt_sha256: payloadSha,
      local_file_sha256: localSha,
      local_file_hash_matched: payloadSha && localSha ? payloadSha === localSha : null,
      receipt_details: null,
      warning:
        "Incomplete verification payload from https://sonicert.com/api/receipt/verify (missing verified sha256): HMAC-SHA256 signature is UNVERIFIED.",
    };
  }

  const receiptSha = valid && typeof data.sha256 === "string" ? data.sha256.toLowerCase() : null;
  return {
    signature_verified: valid,
    verification_endpoint: endpoint,
    receipt_sha256: receiptSha,
    local_file_sha256: localSha,
    local_file_hash_matched:
      valid && receiptSha && localSha ? receiptSha === localSha.toLowerCase() : null,
    receipt_details: valid ? data : null,
    ...(!valid
      ? { warning: "Official HMAC-SHA256 signature check FAILED. This receipt is invalid or tampered." }
      : {}),
  };
}
