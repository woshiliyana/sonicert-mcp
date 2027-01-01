#!/usr/bin/env node
// Unconditional CLI binary entrypoint (`bin.sonicert-mcp` -> `./dist/cli.js`, Codex P0 #6).
// Works reliably when invoked via symlinked `node_modules/.bin/sonicert-mcp` or `npx -y @sonicert/mcp`.
import readline from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import {
  DEFAULT_APPROVAL_TTL_SECONDS,
  OFFICIAL_APPROVAL_DESTINATION,
  writeLocalApproval,
} from "./approval.js";
import { defaultIdempotencyKey } from "./client.js";
import { startServer } from "./index.js";
import { parseAllowedDirs, readValidatedAudioFile } from "./security.js";

async function runApproveCli(args: string[]): Promise<void> {
  const autoYes = args.includes("--yes") || args.includes("-y");
  let explicitIdem: string | undefined;
  let filePath: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--yes" || a === "-y") continue;
    if (a === "--idempotency-key" && args[i + 1]) {
      explicitIdem = args[++i];
      continue;
    }
    if (a.startsWith("--idempotency-key=")) {
      explicitIdem = a.slice("--idempotency-key=".length);
      continue;
    }
    if (!a.startsWith("-") && !filePath) {
      filePath = a;
    }
  }

  if (!filePath) {
    console.error("Usage: sonicert-mcp approve <file_path> [--idempotency-key <key>] [--yes]");
    process.exit(2);
  }
  const allowedDirs = parseAllowedDirs(process.env.SONICERT_MCP_ALLOWED_DIRS);
  const file = readValidatedAudioFile(filePath, allowedDirs, { requireAudioMagic: true });
  const idempotencyKey = (explicitIdem ?? defaultIdempotencyKey(file.sha256)).trim();

  console.log("Sonicert local upload approval");
  console.log(`  File:            ${file.filename} (${file.sizeBytes} bytes)`);
  console.log(`  SHA-256:         ${file.sha256}`);
  console.log(`  Idempotency-Key: ${idempotencyKey}`);
  console.log(`  Destination:     ${OFFICIAL_APPROVAL_DESTINATION}`);
  console.log("  Cost:            1 paid credit if conclusive (0 credits if inconclusive/failed)");
  console.log(`  TTL:             ${DEFAULT_APPROVAL_TTL_SECONDS}s (atomic single-use)`);

  if (!autoYes) {
    if (!input.isTTY) {
      console.error("Refused non-interactive approval without --yes.");
      process.exit(1);
    }
    const rl = readline.createInterface({ input, output });
    try {
      const answer = (
        await rl.question(`Type the first 8 SHA-256 chars (${file.sha256.slice(0, 8)}) to approve: `)
      )
        .trim()
        .toLowerCase();
      if (answer !== file.sha256.slice(0, 8)) {
        console.error("Approval cancelled: SHA-256 prefix did not match.");
        process.exit(1);
      }
    } finally {
      rl.close();
    }
  }

  const record = writeLocalApproval({
    sha256: file.sha256,
    idempotencyKey,
    destination: OFFICIAL_APPROVAL_DESTINATION,
    maxCredits: 1,
    ttlSeconds: DEFAULT_APPROVAL_TTL_SECONDS,
  });
  console.log(`Approved until ${record.expires_at}. You may now re-run detect_ai_music.`);
}

async function runCli(): Promise<void> {
  const subcommand = process.argv[2];
  if (subcommand === "approve") {
    await runApproveCli(process.argv.slice(3));
    return;
  }
  await startServer();
}

runCli().catch((err) => {
  console.error("[sonicert-mcp] fatal:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
