// Filesystem allowlist, symlink-safe path resolution, SHA-256 hashing, and audio header checks.
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const DIRECT_UPLOAD_MAX_BYTES = 4 * 1024 * 1024; // 4 MiB
export const MAX_UPLOAD_BYTES = 50 * 1024 * 1024; // 50 MiB
export const ALLOWED_AUDIO_EXT_RE = /\.(mp3|wav|m4a|flac|ogg|aac)$/i;

export class AllowlistError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "AllowlistError";
    this.code = code;
  }
}

export function parseAllowedDirs(rawEnv: string | undefined): string[] {
  if (!rawEnv || !rawEnv.trim()) return [];
  const parts = rawEnv
    .split(/[,:;]/)
    .map((p) => p.trim())
    .filter(Boolean);
  const resolved: string[] = [];
  for (const part of parts) {
    const expanded = part.startsWith("~/")
      ? path.join(process.env.HOME ?? "", part.slice(2))
      : part;
    try {
      const real = fs.realpathSync(path.resolve(expanded));
      if (fs.statSync(real).isDirectory()) {
        resolved.push(real);
      }
    } catch {
      // Ignore non-existent allowlist entries cleanly
    }
  }
  return Array.from(new Set(resolved));
}

export function isPathInsideDir(realFilePath: string, realDirPath: string): boolean {
  const rel = path.relative(realDirPath, realFilePath);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

export function sniffAudioMagic(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 12) return false;
  if (bytes[0] === 0x49 && bytes[1] === 0x44 && bytes[2] === 0x33) return true; // ID3
  if (
    bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
    bytes[8] === 0x57 && bytes[9] === 0x41 && bytes[10] === 0x56 && bytes[11] === 0x45
  ) return true; // WAV
  if (bytes[0] === 0x66 && bytes[1] === 0x4c && bytes[2] === 0x61 && bytes[3] === 0x43) return true; // FLAC
  if (bytes[0] === 0x4f && bytes[1] === 0x67 && bytes[2] === 0x67 && bytes[3] === 0x53) return true; // OGG
  if (bytes[4] === 0x66 && bytes[5] === 0x74 && bytes[6] === 0x79 && bytes[7] === 0x70) return true; // M4A/MP4
  if (bytes[0] === 0xff && (bytes[1] & 0xe0) === 0xe0 && bytes[1] !== 0xff) return true; // MPEG/ADTS
  return false;
}

export type ValidatedLocalAudioFile = {
  realPath: string;
  filename: string;
  sizeBytes: number;
  sha256: string;
  bytes: Buffer;
};

/**
 * Strictly validates that `rawFilePath` resolves (after following symlinks) inside
 * one of `allowedDirs`, is a regular audio file <= 50 MiB, and carries valid audio magic bytes.
 */
export function readValidatedAudioFile(
  rawFilePath: string,
  allowedDirs: string[],
  opts?: { requireAudioMagic?: boolean },
): ValidatedLocalAudioFile {
  if (allowedDirs.length === 0) {
    throw new AllowlistError(
      "ALLOWED_DIRS_NOT_CONFIGURED",
      "SONICERT_MCP_ALLOWED_DIRS is not configured. Set SONICERT_MCP_ALLOWED_DIRS to one or more local directories before reading audio files.",
    );
  }
  const expanded = rawFilePath.startsWith("~/")
    ? path.join(process.env.HOME ?? "", rawFilePath.slice(2))
    : rawFilePath;
  let realPath: string;
  try {
    realPath = fs.realpathSync(path.resolve(expanded));
  } catch {
    throw new AllowlistError("FILE_NOT_FOUND", `Audio file not found: ${rawFilePath}`);
  }

  const permitted = allowedDirs.some((dir) => isPathInsideDir(realPath, dir));
  if (!permitted) {
    throw new AllowlistError(
      "PATH_OUTSIDE_ALLOWED_DIRS",
      `Refused to access file outside SONICERT_MCP_ALLOWED_DIRS: ${path.basename(realPath)}`,
    );
  }

  const stat = fs.statSync(realPath);
  if (!stat.isFile()) {
    throw new AllowlistError("NOT_A_FILE", "Target path is not a regular file.");
  }
  if (stat.size <= 0) {
    throw new AllowlistError("EMPTY_FILE", "Target audio file is empty.");
  }
  if (stat.size > MAX_UPLOAD_BYTES) {
    throw new AllowlistError(
      "FILE_TOO_LARGE",
      `File exceeds the 50 MiB API maximum (${stat.size} bytes).`,
    );
  }
  const filename = path.basename(realPath);
  if (!ALLOWED_AUDIO_EXT_RE.test(filename)) {
    throw new AllowlistError(
      "UNSUPPORTED_EXTENSION",
      "Supported extensions: .mp3, .wav, .m4a, .flac, .ogg, .aac.",
    );
  }

  const bytes = fs.readFileSync(realPath);
  if ((opts?.requireAudioMagic ?? true) && !sniffAudioMagic(bytes)) {
    throw new AllowlistError(
      "INVALID_AUDIO_FORMAT",
      "File header does not match a supported audio container.",
    );
  }

  const sha256 = createHash("sha256").update(bytes).digest("hex");
  return { realPath, filename, sizeBytes: bytes.byteLength, sha256, bytes };
}

export function sha256Hex(input: string | Uint8Array): string {
  return createHash("sha256").update(input).digest("hex");
}
