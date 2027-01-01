import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { consumeLocalApproval } from "./approval.js";
import {
  defaultIdempotencyKey,
  OFFICIAL_SONICERT_ORIGIN,
  runSonicertDetect,
  SonicertRecoveryError,
  verifySonicertReceipt,
  type FetchLike,
} from "./client.js";
import {
  DIRECT_UPLOAD_MAX_BYTES,
  parseAllowedDirs,
  readValidatedAudioFile,
} from "./security.js";

const BENCHMARK_SUMMARY = {
  published_date: "2026-12-31",
  engine_version: "v2.4",
  total_entries: 211,
  unique_sha256_hashes: 206,
  cross_partition_duplicate_pairs: 5,
  dev_overlapping_entries: 180,
  sealed_blind_entries: 31,
  baselines_compared: {
    external_open_source: 4,
    sonicert_versions: 2,
    operating_point_columns: 7,
  },
  sonicert_v2_4_results: {
    retained_manifest_ai: "25/25",
    codec_stress_ai: "44/45 across 15 AI source tracks (1 inconclusive)",
    sealed_blind_weak_ai: "4/20 detected; 16/20 misclassified as human (Riffusion & Stable Audio v1, ~10s clips)",
    human_false_positives: "0/121 observed false positives",
    human_cleared_vs_withheld: "60/121 cleared as human; 61/121 withheld as inconclusive (53 heavy-transcode + 8 manifest)",
  },
  standalone_comparisons: {
    genuinote_strict: { codec_stress_ai: "1/45", human_fp: "0/121" },
    sonics_spectttra_120s: { codec_stress_ai: "21/45", sealed_blind_weak_ai: "13/20", human_fp: "16/121" },
    prototypr_full: { codec_stress_ai: "36/45", sealed_blind_weak_ai: "2/20", human_fp: "2/121" },
    shoegazer_ensemble: { codec_stress_ai: "22/45", sealed_blind_weak_ai: "0/20", human_fp: "0/121" },
  },
  urls: {
    report: "https://sonicert.com/research/open-source-benchmark-2026-12",
    huggingface_dataset: "https://huggingface.co/datasets/woshiliyana/ai-music-detector-benchmark-2026-12",
    methodology: "https://sonicert.com/methodology",
    web_detector: "https://sonicert.com/is-this-song-ai",
  },
  caveat: "Scores are uncalibrated screening signals, not population accuracy percentages or proof of authorship.",
};

export type SonicertMcpServerOptions = {
  /** Programmatic test overrides ONLY; CLI always pins https://sonicert.com */
  baseUrlOverrideForTests?: string;
  allowedUploadOriginForTests?: string;
  fetchImpl?: FetchLike;
  approvalDirPathOverride?: string;
};

export function createSonicertMcpServer(opts: SonicertMcpServerOptions = {}) {
  const server = new McpServer({
    name: "sonicert",
    version: "0.1.0",
  });

  server.registerTool(
    "detect_ai_music",
    {
      title: "Detect AI Music (Sonicert Paid-Credit API)",
      description:
        "Screen a local audio file (.mp3/.wav/.m4a/.flac/.ogg/.aac, <= 50 MiB) from SONICERT_MCP_ALLOWED_DIRS via Sonicert v2.4 at https://sonicert.com. Uploads audio and consumes 1 paid credit on conclusive verdicts (inconclusive results are not charged). Requires host-side human confirmation (MCP elicitation or digest-bound `sonicert-mcp approve <file>` / SONICERT_MCP_APPROVED_SHA256) bound to the exact file SHA-256, destination, and 1-credit cost.",
      inputSchema: {
        file_path: z.string().min(1).describe("Absolute or ~/ path inside SONICERT_MCP_ALLOWED_DIRS"),
        idempotency_key: z
          .string()
          .regex(/^[a-zA-Z0-9_.:-]{8,80}$/)
          .optional()
          .describe("Optional idempotency key (8-80 chars). Defaults to deterministic file SHA-256 key."),
      },
      annotations: {
        title: "Detect AI Music (Sonicert Paid-Credit API)",
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ file_path, idempotency_key }, extra) => {
      const allowedDirs = parseAllowedDirs(process.env.SONICERT_MCP_ALLOWED_DIRS);
      // Single immutable read: binds SHA-256 & byte length before confirmation & upload (zero TOCTOU)
      const file = readValidatedAudioFile(file_path, allowedDirs, { requireAudioMagic: true });
      const defaultIdem = defaultIdempotencyKey(file.sha256);
      const resolvedIdem = idempotency_key?.trim() || defaultIdem;
      const transport =
        file.sizeBytes <= DIRECT_UPLOAD_MAX_BYTES
          ? "direct_multipart_<=4MiB"
          : "private_r2_ticket_<=50MiB";
      const destinationDetail =
        file.sizeBytes <= DIRECT_UPLOAD_MAX_BYTES
          ? `${OFFICIAL_SONICERT_ORIGIN}/api/v1/detect`
          : `${OFFICIAL_SONICERT_ORIGIN}/api/v1/upload-ticket + Cloudflare R2 (api-v1/) + ${OFFICIAL_SONICERT_ORIGIN}/api/v1/detect`;

      // Real host-side human confirmation bound to exact SHA-256, destination,
      // stable idempotency_key, and 1-credit cost (Codex Round 2 P0 #3).
      const clientCaps = server.server.getClientCapabilities();
      if (clientCaps?.elicitation) {
        const expectedPrefix = file.sha256.slice(0, 8);
        const elicit = await server.server.elicitInput(
          {
            mode: "form",
            message:
              `Confirm uploading local audio file to Sonicert?\n` +
              `• File: ${file.filename} (${file.sizeBytes} bytes)\n` +
              `• SHA-256: ${file.sha256}\n` +
              `• Idempotency-Key: ${resolvedIdem}\n` +
              `• Destination: ${destinationDetail}\n` +
              `• Cost: 1 paid credit if conclusive (0 credits if inconclusive or failed)\n` +
              `• Enter SHA-256 prefix "${expectedPrefix}" to bind confirmation to this exact file & request.`,
            requestedSchema: {
              type: "object",
              properties: {
                approve_upload: {
                  type: "boolean",
                  title: "Approve audio upload and 1-credit paid API charge",
                  description: `Uploads ${file.filename} (${file.sizeBytes} bytes) to ${OFFICIAL_SONICERT_ORIGIN} under Idempotency-Key ${resolvedIdem}.`,
                },
                confirm_sha256_prefix: {
                  type: "string",
                  title: `Confirm SHA-256 prefix (${expectedPrefix})`,
                  description: `Type ${expectedPrefix} to confirm this exact audio digest.`,
                },
              },
              required: ["approve_upload", "confirm_sha256_prefix"],
            },
          },
          { signal: extra.signal },
        );

        const content = (elicit.content ?? {}) as Record<string, unknown>;
        const approved =
          elicit.action === "accept" &&
          content.approve_upload === true &&
          typeof content.confirm_sha256_prefix === "string" &&
          content.confirm_sha256_prefix.trim().toLowerCase() === expectedPrefix;

        if (!approved) {
          return {
            content: [
              {
                type: "text" as const,
                text: JSON.stringify(
                  {
                    status: "upload_cancelled_by_user",
                    reason:
                      elicit.action === "accept"
                        ? "SHA-256 prefix or approval checkbox did not match."
                        : `User ${elicit.action}ed confirmation prompt.`,
                    filename: file.filename,
                    file_sha256: file.sha256,
                    idempotency_key: resolvedIdem,
                    destination: OFFICIAL_SONICERT_ORIGIN,
                  },
                  null,
                  2,
                ),
              },
            ],
          };
        }
      } else {
        // Host does not advertise MCP elicitation: require atomic out-of-band human
        // approval bound strictly to (file.sha256, destination, resolvedIdem, 1 credit).
        const localApproval = consumeLocalApproval({
          sha256: file.sha256,
          idempotencyKey: resolvedIdem,
          expectedDefaultIdempotencyKey: defaultIdem,
          destination: OFFICIAL_SONICERT_ORIGIN,
          credits: 1,
          approvalDirPath: opts.approvalDirPathOverride,
        });
        if (!localApproval.approved) {
          const approveCmd =
            resolvedIdem === defaultIdem
              ? `npx -y @sonicert/mcp approve "${file.realPath}"`
              : `npx -y @sonicert/mcp approve "${file.realPath}" --idempotency-key "${resolvedIdem}"`;
          return {
            content: [
              {
                type: "text" as const,
                text: JSON.stringify(
                  {
                    status: "human_confirmation_required",
                    reason: localApproval.reason ?? "NO_APPROVAL",
                    message:
                      "Your MCP host does not support interactive elicitation. Approve this exact file digest and idempotency key out-of-band in your terminal, then retry.",
                    filename: file.filename,
                    size_bytes: file.sizeBytes,
                    transport,
                    file_sha256: file.sha256,
                    idempotency_key: resolvedIdem,
                    destination: destinationDetail,
                    cost_credits: 1,
                    how_to_approve: [
                      `Option 1 (recommended, 10-min atomic single-use grant): run \`${approveCmd}\` in your terminal`,
                      ...(resolvedIdem === defaultIdem
                        ? [
                            `Option 2 (single-use default-key env): set SONICERT_MCP_APPROVED_SHA256=${file.sha256}`,
                          ]
                        : []),
                    ],
                  },
                  null,
                  2,
                ),
              },
            ],
          };
        }
      }

      const apiKey = (process.env.SONICERT_API_KEY ?? "").trim();
      if (!apiKey) {
        return {
          isError: true,
          content: [
            {
              type: "text" as const,
              text: "SONICERT_API_KEY is not set. Create a pilot paid-credit API key in https://sonicert.com/dashboard#developer-api.",
            },
          ],
        };
      }

      try {
        const result = await runSonicertDetect({
          file,
          apiKey,
          idempotencyKey: resolvedIdem,
          baseUrl: opts.baseUrlOverrideForTests,
          allowedUploadOriginForTests: opts.allowedUploadOriginForTests,
          fetchImpl: opts.fetchImpl,
          signal: extra.signal,
        });

        return {
          content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }],
        };
      } catch (err) {
        if (err instanceof SonicertRecoveryError) {
          return {
            isError: true,
            content: [
              {
                type: "text" as const,
                text: JSON.stringify(
                  {
                    error: err.code,
                    message: err.message,
                    idempotency_key: err.idempotencyKey,
                    retry_with_new_key_allowed: err.retryWithNewKeyAllowed,
                    http_status: err.httpStatus ?? null,
                  },
                  null,
                  2,
                ),
              },
            ],
          };
        }
        throw err;
      }
    },
  );

  server.registerTool(
    "verify_sonicert_receipt",
    {
      title: "Verify Sonicert Screening Receipt",
      description:
        "Verify a Sonicert signed receipt token or https://sonicert.com/r/<token> URL via the pinned official HMAC verification endpoint (https://sonicert.com/api/receipt/verify) without uploading audio. Optionally compares against an allowlisted local file's SHA-256 hash on disk.",
      inputSchema: {
        receipt: z.string().min(10).describe("Signed receipt token or full https://sonicert.com/r/<token> URL"),
        file_path: z
          .string()
          .min(1)
          .optional()
          .describe("Optional local audio path inside SONICERT_MCP_ALLOWED_DIRS to verify SHA-256 locally (audio is never uploaded)."),
        offline: z
          .boolean()
          .default(false)
          .describe("If true, skips official HMAC server verification and explicitly returns signature_verified='unverified_offline'."),
      },
      annotations: {
        title: "Verify Sonicert Screening Receipt",
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ receipt, file_path, offline }, extra) => {
      let localSha: string | null = null;
      if (file_path) {
        const allowedDirs = parseAllowedDirs(process.env.SONICERT_MCP_ALLOWED_DIRS);
        const file = readValidatedAudioFile(file_path, allowedDirs, { requireAudioMagic: false });
        localSha = file.sha256;
      }

      const verification = await verifySonicertReceipt({
        receipt,
        localFileSha256: localSha,
        offline,
        baseUrl: opts.baseUrlOverrideForTests,
        fetchImpl: opts.fetchImpl,
        signal: extra.signal,
      });

      return {
        content: [{ type: "text" as const, text: JSON.stringify(verification, null, 2) }],
      };
    },
  );

  server.registerTool(
    "get_benchmark_summary",
    {
      title: "Get Sonicert 211-Entry Open Benchmark Summary",
      description:
        "Returns Sonicert v2.4's public 211-entry (206 unique SHA-256) open-source AI music detector benchmark summary and dataset links. Requires no API key or network calls.",
      inputSchema: {},
      annotations: {
        title: "Get Sonicert 211-Entry Open Benchmark Summary",
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async () => ({
      content: [{ type: "text" as const, text: JSON.stringify(BENCHMARK_SUMMARY, null, 2) }],
    }),
  );

  return server;
}

export async function startServer(): Promise<void> {
  const server = createSonicertMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
