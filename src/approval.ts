// Atomic cross-process human-bound upload approvals for MCP hosts without
// interactive elicitation (Codex Round 2 P0 #3).
// Security invariants:
//   - Every approval binds strictly to ONE `(sha256, destination, idempotency_key, max_credits=1)`.
//   - Local file approvals use one file per grant and consume via atomic POSIX `rename(2)`:
//     under concurrent multi-process races, strictly ONE process wins and the rest get ENOENT.
//   - `SONICERT_MCP_APPROVED_SHA256` ONLY authorizes the single deterministic
//     `defaultIdempotencyKey(sha256)` (never arbitrary/alternate keys) and records an
//     atomic `O_CREAT | O_EXCL` (`flag: "wx"`) single-use consumption marker on disk.
import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const OFFICIAL_APPROVAL_DESTINATION = "https://sonicert.com";
export const DEFAULT_APPROVAL_TTL_SECONDS = 600; // 10 minutes
const SHA256_RE = /^[a-f0-9]{64}$/;
const IDEM_RE = /^[a-zA-Z0-9_.:-]{8,80}$/;

export type LocalUploadApprovalRecord = {
  sha256: string;
  destination: string;
  idempotency_key: string;
  max_credits: number;
  expires_at: string;
};

export function resolveApprovalDirPath(override?: string): string {
  const fromArg = (
    override ??
    process.env.SONICERT_MCP_APPROVAL_DIR ??
    process.env.SONICERT_MCP_APPROVAL_FILE ??
    ""
  ).trim();
  if (fromArg) {
    // If a legacy `.json` path is passed, map it deterministically to a dedicated directory
    return fromArg.endsWith(".json")
      ? path.resolve(`${fromArg}.d`)
      : path.resolve(fromArg);
  }
  return path.join(os.homedir(), ".config", "sonicert-mcp", "approvals");
}

function grantDigest(sha256: string, destination: string, idempotencyKey: string): string {
  return createHash("sha256")
    .update(`${sha256.toLowerCase()}\0${destination}\0${idempotencyKey}`, "utf8")
    .digest("hex");
}

function ensurePrivateDir(dirPath: string): void {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dirPath, 0o700);
  } catch {
    // Ignore on non-POSIX filesystems
  }
}

export function writeLocalApproval(params: {
  sha256: string;
  idempotencyKey: string;
  destination?: string;
  maxCredits?: number;
  ttlSeconds?: number;
  approvalDirPath?: string;
  nowMs?: number;
}): LocalUploadApprovalRecord {
  const sha = params.sha256.trim().toLowerCase();
  const idem = params.idempotencyKey.trim();
  if (!SHA256_RE.test(sha)) {
    throw new Error("Invalid SHA-256 digest for upload approval.");
  }
  if (!IDEM_RE.test(idem)) {
    throw new Error("Invalid idempotency_key for upload approval.");
  }
  const destination = params.destination ?? OFFICIAL_APPROVAL_DESTINATION;
  const now = params.nowMs ?? Date.now();
  const ttl = params.ttlSeconds ?? DEFAULT_APPROVAL_TTL_SECONDS;
  const record: LocalUploadApprovalRecord = {
    sha256: sha,
    destination,
    idempotency_key: idem,
    max_credits: params.maxCredits ?? 1,
    expires_at: new Date(now + ttl * 1000).toISOString(),
  };

  const dirPath = resolveApprovalDirPath(params.approvalDirPath);
  ensurePrivateDir(dirPath);
  const key = grantDigest(sha, destination, idem);
  const grantPath = path.join(dirPath, `grant_${key}.json`);
  const tmpPath = path.join(dirPath, `.tmp_${key}.${process.pid}.${randomUUID()}`);

  fs.writeFileSync(tmpPath, `${JSON.stringify(record, null, 2)}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });
  try {
    fs.chmodSync(tmpPath, 0o600);
  } catch {
    // Ignore on non-POSIX filesystems
  }
  fs.renameSync(tmpPath, grantPath);
  return record;
}

/**
 * Atomically consumes a single-use human approval bound to the EXACT
 * `(sha256, destination, idempotencyKey, credits)` tuple:
 *   1. Local grant file: atomically claimed via `fs.renameSync(grantPath, claimedPath)`
 *      so concurrent processes can NEVER double-consume the same grant.
 *   2. Env digest (`SONICERT_MCP_APPROVED_SHA256`): permitted ONLY for the single
 *      deterministic `expectedDefaultIdempotencyKey` (rejects alternate keys!) and
 *      atomically claimed once via `O_CREAT | O_EXCL` (`flag: "wx"`).
 */
export function consumeLocalApproval(params: {
  sha256: string;
  idempotencyKey: string;
  expectedDefaultIdempotencyKey: string;
  destination: string;
  credits: number;
  approvalDirPath?: string;
  envApprovedSha256?: string;
  nowMs?: number;
}): { approved: boolean; source?: "env_sha256" | "local_approval_file"; reason?: string } {
  const sha = params.sha256.trim().toLowerCase();
  const idem = params.idempotencyKey.trim();
  if (!SHA256_RE.test(sha) || !IDEM_RE.test(idem)) {
    return { approved: false, reason: "INVALID_GRANT_FIELDS" };
  }
  const now = params.nowMs ?? Date.now();
  const dirPath = resolveApprovalDirPath(params.approvalDirPath);
  const key = grantDigest(sha, params.destination, idem);

  // 1. Atomic single-use local grant file via POSIX rename(2)
  const grantPath = path.join(dirPath, `grant_${key}.json`);
  const claimedPath = path.join(dirPath, `claimed_${key}.${process.pid}.${randomUUID()}.json`);
  let renamed = false;
  try {
    fs.renameSync(grantPath, claimedPath);
    renamed = true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code !== "ENOENT") {
      return { approved: false, reason: "APPROVAL_CLAIM_FAILED" };
    }
  }

  if (renamed) {
    try {
      const raw = fs.readFileSync(claimedPath, "utf8");
      const parsed = JSON.parse(raw) as Partial<LocalUploadApprovalRecord>;
      const expMs = typeof parsed.expires_at === "string" ? Date.parse(parsed.expires_at) : NaN;
      const valid =
        typeof parsed.sha256 === "string" &&
        parsed.sha256.toLowerCase() === sha &&
        parsed.destination === params.destination &&
        parsed.idempotency_key === idem &&
        typeof parsed.max_credits === "number" &&
        parsed.max_credits >= params.credits &&
        Number.isFinite(expMs) &&
        expMs > now;
      if (valid) {
        return { approved: true, source: "local_approval_file" };
      }
      return { approved: false, reason: "APPROVAL_EXPIRED_OR_MISMATCHED" };
    } catch {
      return { approved: false, reason: "APPROVAL_CORRUPTED" };
    } finally {
      try {
        fs.unlinkSync(claimedPath);
      } catch {
        // Best-effort cleanup of claimed temp file
      }
    }
  }

  // 2. Env var `SONICERT_MCP_APPROVED_SHA256`: strictly pinned to ONE deterministic
  //    idempotency key (`expectedDefaultIdempotencyKey`) and atomically claimed via `wx`!
  const rawEnv = params.envApprovedSha256 ?? process.env.SONICERT_MCP_APPROVED_SHA256 ?? "";
  if (
    rawEnv.trim() &&
    params.destination === OFFICIAL_APPROVAL_DESTINATION &&
    params.credits <= 1
  ) {
    const envDigests = rawEnv
      .split(/[\s,;]+/)
      .map((s) => s.trim().toLowerCase())
      .filter((s) => SHA256_RE.test(s));
    if (envDigests.includes(sha)) {
      if (idem !== params.expectedDefaultIdempotencyKey) {
        return {
          approved: false,
          reason: "ENV_APPROVAL_REQUIRES_DEFAULT_IDEMPOTENCY_KEY",
        };
      }
      ensurePrivateDir(dirPath);
      const envMarkerPath = path.join(dirPath, `env_used_${key}.lock`);
      try {
        fs.writeFileSync(
          envMarkerPath,
          `${JSON.stringify({ sha256: sha, idempotency_key: idem, claimed_at: new Date(now).toISOString() })}\n`,
          { encoding: "utf8", mode: 0o600, flag: "wx" },
        );
        return { approved: true, source: "env_sha256" };
      } catch (err) {
        const code = (err as NodeJS.ErrnoException | undefined)?.code;
        if (code === "EEXIST") {
          return { approved: false, reason: "ENV_APPROVAL_ALREADY_CONSUMED" };
        }
        return { approved: false, reason: "ENV_APPROVAL_CLAIM_FAILED" };
      }
    }
  }

  return { approved: false };
}
