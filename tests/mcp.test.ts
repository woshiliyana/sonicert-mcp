import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { deflateRawSync } from "node:zlib";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import {
  consumeLocalApproval,
  OFFICIAL_APPROVAL_DESTINATION,
  writeLocalApproval,
} from "../src/approval.js";
import {
  assertAllowedR2UploadUrl,
  defaultIdempotencyKey,
  OFFICIAL_SONICERT_ORIGIN,
  resolveApiBaseUrl,
  runSonicertDetect,
  SonicertRecoveryError,
  verifySonicertReceipt,
  type FetchLike,
} from "../src/client.js";
import { createSonicertMcpServer } from "../src/index.js";
import {
  AllowlistError,
  DIRECT_UPLOAD_MAX_BYTES,
  parseAllowedDirs,
  readValidatedAudioFile,
} from "../src/security.js";

function makeTempFixtures() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "sonicert-mcp-test-"));
  const allowedDir = path.join(root, "allowed");
  const outsideDir = path.join(root, "outside");
  const approvalDir = path.join(root, "approvals");
  fs.mkdirSync(allowedDir);
  fs.mkdirSync(outsideDir);

  // Minimal valid ID3 MP3 header bytes
  const validMp3 = Buffer.concat([
    Buffer.from([0x49, 0x44, 0x33, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.alloc(1024, 0x55),
  ]);
  const okFile = path.join(allowedDir, "demo.mp3");
  fs.writeFileSync(okFile, validMp3);

  const outsideFile = path.join(outsideDir, "secret.mp3");
  fs.writeFileSync(outsideFile, validMp3);

  const symlinkEscape = path.join(allowedDir, "escape.mp3");
  fs.symlinkSync(outsideFile, symlinkEscape);

  const fakeMp3 = path.join(allowedDir, "fake.mp3");
  fs.writeFileSync(fakeMp3, Buffer.from("<!DOCTYPE html><html>not audio</html>"));

  return { root, allowedDir, okFile, outsideFile, symlinkEscape, fakeMp3, approvalDir };
}

function validDetectBody(sha256: string, verdict: "ai" | "human" | "inconclusive" = "ai") {
  return JSON.stringify({
    status: "completed",
    engine_version: "v2.4",
    verdict,
    file_sha256: sha256,
    credit_charged: verdict !== "inconclusive",
    credits_remaining: 59,
  });
}

test("allowlist blocks missing env, outside paths, symlink escapes, and fake non-audio files", () => {
  const fx = makeTempFixtures();
  try {
    assert.throws(
      () => readValidatedAudioFile(fx.okFile, []),
      (err: unknown) => err instanceof AllowlistError && err.code === "ALLOWED_DIRS_NOT_CONFIGURED",
    );

    const allowed = parseAllowedDirs(fx.allowedDir);
    const ok = readValidatedAudioFile(fx.okFile, allowed);
    assert.equal(ok.filename, "demo.mp3");
    assert.equal(ok.sha256.length, 64);

    assert.throws(
      () => readValidatedAudioFile(fx.outsideFile, allowed),
      (err: unknown) => err instanceof AllowlistError && err.code === "PATH_OUTSIDE_ALLOWED_DIRS",
    );
    assert.throws(
      () => readValidatedAudioFile(fx.symlinkEscape, allowed),
      (err: unknown) => err instanceof AllowlistError && err.code === "PATH_OUTSIDE_ALLOWED_DIRS",
    );
    assert.throws(
      () => readValidatedAudioFile(fx.fakeMp3, allowed),
      (err: unknown) => err instanceof AllowlistError && err.code === "INVALID_AUDIO_FORMAT",
    );
  } finally {
    fs.rmSync(fx.root, { recursive: true, force: true });
  }
});

test("pinned official origin ignores SONICERT_API_BASE_URL env and R2 host validator rejects untrusted hosts", () => {
  const prev = process.env.SONICERT_API_BASE_URL;
  process.env.SONICERT_API_BASE_URL = "https://attacker.invalid";
  try {
    assert.equal(resolveApiBaseUrl(), OFFICIAL_SONICERT_ORIGIN);
    assert.equal(resolveApiBaseUrl(), "https://sonicert.com");
  } finally {
    if (prev === undefined) delete process.env.SONICERT_API_BASE_URL;
    else process.env.SONICERT_API_BASE_URL = prev;
  }

  assert.doesNotThrow(() =>
    assertAllowedR2UploadUrl(
      "https://acct123.r2.cloudflarestorage.com/sonicert-bucket/api-v1/user/ticket.wav?X-Amz-Signature=abc",
    ),
  );
  assert.throws(() =>
    assertAllowedR2UploadUrl("https://evil.example/api-v1/user/ticket.wav?sig=1"),
  );
  assert.throws(() =>
    assertAllowedR2UploadUrl("http://acct123.r2.cloudflarestorage.com/api-v1/user/ticket.wav"),
  );
  assert.throws(() =>
    assertAllowedR2UploadUrl("https://acct123.r2.cloudflarestorage.com/tmp/user/ticket.wav"),
  );
  assert.throws(() =>
    assertAllowedR2UploadUrl("https://user:pass@acct123.r2.cloudflarestorage.com/api-v1/x.wav"),
  );
});

test("runSonicertDetect validates 200 JSON & file_sha256, recovers corrupted 200 via GET, rejects mismatched GET digest, and enforces redirect:error & AbortSignal", async () => {
  const fx = makeTempFixtures();
  try {
    const allowed = parseAllowedDirs(fx.allowedDir);
    const smallFile = readValidatedAudioFile(fx.okFile, allowed);

    // 1. Corrupted 200 on POST MUST NOT return `{}` as success — MUST recover via GET with SAME key!
    const seenCalls: Array<{ url: string; method: string; redirect?: RequestRedirect }> = [];
    const mockCorruptPostRecover: FetchLike = async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      seenCalls.push({ url, method, redirect: init?.redirect });
      if (method === "POST") {
        return new Response("<<<truncated json", { status: 200 });
      }
      return new Response(validDetectBody(smallFile.sha256, "ai"), { status: 200 });
    };
    const recoveredCorrupt = await runSonicertDetect({
      file: smallFile,
      apiKey: "sc_live_" + "a".repeat(48),
      idempotencyKey: "mcp-corrupt-200-key-01",
      fetchImpl: mockCorruptPostRecover,
      pollIntervalMs: 10,
    });
    assert.equal(recoveredCorrupt.verdict, "ai");
    assert.equal(recoveredCorrupt.file_sha256, smallFile.sha256);
    assert.equal(seenCalls.length, 2);
    assert.equal(seenCalls[0].redirect, "error");
    assert.equal(seenCalls[1].redirect, "error");

    // 2. Corrupted 200 on GET MUST throw RECOVERY_UNCERTAIN (never return `{}`!)
    const mockCorruptGet: FetchLike = async (_input, init) => {
      if ((init?.method ?? "GET") === "POST") {
        return new Response(JSON.stringify({ error: "BAD_GATEWAY" }), { status: 502 });
      }
      return new Response("{broken-json", { status: 200 });
    };
    await assert.rejects(
      () =>
        runSonicertDetect({
          file: smallFile,
          apiKey: "sc_live_" + "a".repeat(48),
          idempotencyKey: "mcp-corrupt-get-02",
          fetchImpl: mockCorruptGet,
          pollIntervalMs: 10,
        }),
      (err: unknown) =>
        err instanceof SonicertRecoveryError &&
        err.code === "RECOVERY_UNCERTAIN" &&
        err.retryWithNewKeyAllowed === false,
    );

    // 3. Reused explicit Idempotency-Key + network drop -> GET returns OLD file's SHA-256 -> MUST REJECT!
    const otherSha = "f".repeat(64);
    const mockDigestMismatchGet: FetchLike = async (_input, init) => {
      if ((init?.method ?? "GET") === "POST") {
        throw new TypeError("connection reset");
      }
      return new Response(validDetectBody(otherSha, "human"), { status: 200 });
    };
    await assert.rejects(
      () =>
        runSonicertDetect({
          file: smallFile,
          apiKey: "sc_live_" + "a".repeat(48),
          idempotencyKey: "mcp-reused-old-key-03",
          fetchImpl: mockDigestMismatchGet,
          pollIntervalMs: 10,
        }),
      (err: unknown) =>
        err instanceof SonicertRecoveryError &&
        err.code === "IDEMPOTENCY_DIGEST_MISMATCH" &&
        err.retryWithNewKeyAllowed === false,
    );

    // 4. Network drop -> GET returns 410 -> OPERATION_RELEASED with retryWithNewKeyAllowed=true
    const mockReleasedFetch: FetchLike = async (_input, init) => {
      if ((init?.method ?? "GET") === "POST") throw new TypeError("fetch failed");
      return new Response(JSON.stringify({ error: "STALE_OPERATION_ID" }), { status: 410 });
    };
    await assert.rejects(
      () =>
        runSonicertDetect({
          file: smallFile,
          apiKey: "sc_live_" + "a".repeat(48),
          idempotencyKey: "mcp-released-key-04",
          fetchImpl: mockReleasedFetch,
          pollIntervalMs: 10,
        }),
      (err: unknown) =>
        err instanceof SonicertRecoveryError &&
        err.code === "OPERATION_RELEASED" &&
        err.retryWithNewKeyAllowed === true,
    );

    // 5. AbortSignal cancellation propagates directly into fetch
    const ac = new AbortController();
    let seenSignalAborted = false;
    const mockCancelFetch: FetchLike = async (_input, init) => {
      return await new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          seenSignalAborted = true;
          reject(new DOMException("Aborted", "AbortError"));
        });
        setTimeout(() => ac.abort(), 15);
      });
    };
    await assert.rejects(() =>
      runSonicertDetect({
        file: smallFile,
        apiKey: "sc_live_" + "a".repeat(48),
        fetchImpl: mockCancelFetch,
        signal: ac.signal,
      }),
    );
    assert.equal(seenSignalAborted, true);

    // 6. Large > 4 MiB ticket flow validates Cloudflare R2 URL, sets redirect:error, and verifies SHA-256
    const bigBytes = Buffer.alloc(DIRECT_UPLOAD_MAX_BYTES + 1024, 0x11);
    bigBytes[0] = 0x49;
    bigBytes[1] = 0x44;
    bigBytes[2] = 0x33;
    const bigFile = {
      realPath: "/fake/master.wav",
      filename: "master.wav",
      sizeBytes: bigBytes.byteLength,
      sha256: "b".repeat(64),
      bytes: bigBytes,
    };
    const bigRedirects: Array<RequestRedirect | undefined> = [];
    const mockBigFetch: FetchLike = async (input, init) => {
      bigRedirects.push(init?.redirect);
      const url = String(input);
      if (url.endsWith("/api/v1/upload-ticket")) {
        return new Response(
          JSON.stringify({
            ticket_id: "11111111-1111-4111-8111-111111111111",
            upload_url: "https://acct99.r2.cloudflarestorage.com/bucket/api-v1/abc/ticket.wav?sig=1",
          }),
          { status: 201 },
        );
      }
      if (url.startsWith("https://acct99.r2.cloudflarestorage.com/")) {
        const hdrs = new Headers(init?.headers);
        assert.equal(hdrs.get("authorization"), null);
        assert.equal(hdrs.get("content-length"), String(bigBytes.byteLength));
        return new Response("", { status: 200 });
      }
      return new Response(validDetectBody(bigFile.sha256, "human"), { status: 200 });
    };
    const bigRes = await runSonicertDetect({
      file: bigFile,
      apiKey: "sc_live_" + "a".repeat(48),
      fetchImpl: mockBigFetch,
    });
    assert.equal(bigRes.verdict, "human");
    assert.deepEqual(bigRedirects, ["error", "error", "error"]);
  } finally {
    fs.rmSync(fx.root, { recursive: true, force: true });
  }
});

test("verifySonicertReceipt never misreports corrupted/malformed 200 body as tampered — reports unverified_offline cleanly", async () => {
  const sha = "c".repeat(64);
  const body = deflateRawSync(Buffer.from(JSON.stringify({ v: 2, sh: sha }), "utf8")).toString("base64url");
  const fakeToken = `${body}.AAAAAAAAAAAAAAAAAAAAAA`;

  // 1. Offline mode
  const offlineRes = await verifySonicertReceipt({
    receipt: fakeToken,
    localFileSha256: sha,
    offline: true,
  });
  assert.equal(offlineRes.signature_verified, "unverified_offline");

  // 2. Network error -> explicit unverified_offline
  const netFailRes = await verifySonicertReceipt({
    receipt: fakeToken,
    localFileSha256: sha,
    fetchImpl: async () => {
      throw new TypeError("ENOTFOUND sonicert.com");
    },
  });
  assert.equal(netFailRes.signature_verified, "unverified_offline");

  // 3. Corrupted/truncated 200 JSON (Codex Round 2 P0 #1) -> MUST NOT report false ("tampered")!
  const corruptVerifyRes = await verifySonicertReceipt({
    receipt: fakeToken,
    localFileSha256: sha,
    fetchImpl: async () => new Response("<html>proxy glitch</html>", { status: 200 }),
  });
  assert.equal(corruptVerifyRes.signature_verified, "unverified_offline");
  assert.ok(corruptVerifyRes.warning?.includes("UNVERIFIED"));

  // 4. Incomplete 200 JSON missing boolean signature_valid -> MUST NOT report false ("tampered")!
  const missingFieldRes = await verifySonicertReceipt({
    receipt: fakeToken,
    localFileSha256: sha,
    fetchImpl: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
  });
  assert.equal(missingFieldRes.signature_verified, "unverified_offline");

  // 5. Explicit server verdict signature_valid: false -> genuine tampered false
  const tamperedRes = await verifySonicertReceipt({
    receipt: fakeToken,
    localFileSha256: sha,
    fetchImpl: async () => new Response(JSON.stringify({ signature_valid: false }), { status: 200 }),
  });
  assert.equal(tamperedRes.signature_verified, false);

  // 6. Explicit server verdict signature_valid: true -> genuine true
  const validRes = await verifySonicertReceipt({
    receipt: `https://evil.example/r/${encodeURIComponent(fakeToken)}`,
    localFileSha256: sha,
    fetchImpl: async (input, init) => {
      assert.equal(String(input), "https://sonicert.com/api/receipt/verify");
      assert.equal(init?.redirect, "error");
      return new Response(
        JSON.stringify({ signature_valid: true, sha256: sha, verdict: "ai", receipt_code: "SC·ABCD·EF" }),
        { status: 200 },
      );
    },
  });
  assert.equal(validRes.signature_verified, true);
  assert.equal(validRes.local_file_hash_matched, true);
});

test("cross-process atomic approval consumption & stable idempotency_key binding (Codex Round 2 P0 #3)", async () => {
  const fx = makeTempFixtures();
  const distApproval = path.resolve(process.cwd(), "dist/approval.js");
  assert.ok(fs.existsSync(distApproval), "Run `pnpm build` before running tests so dist/approval.js exists");

  try {
    const sha = "e".repeat(64);
    const defaultIdem = defaultIdempotencyKey(sha);

    // 1. Write ONE local grant bound to `(sha, https://sonicert.com, defaultIdem)`
    writeLocalApproval({
      sha256: sha,
      idempotencyKey: defaultIdem,
      approvalDirPath: fx.approvalDir,
    });

    // Wrong idempotency_key MUST NOT consume the grant!
    const wrongIdem = consumeLocalApproval({
      sha256: sha,
      idempotencyKey: "mcp-alternate-key-9999",
      expectedDefaultIdempotencyKey: defaultIdem,
      destination: OFFICIAL_APPROVAL_DESTINATION,
      credits: 1,
      approvalDirPath: fx.approvalDir,
    });
    assert.equal(wrongIdem.approved, false);

    // 2. Spawn TWO real OS child processes simultaneously racing to consume the SAME grant!
    const raceScript = `
      import { consumeLocalApproval } from ${JSON.stringify(distApproval)};
      const res = consumeLocalApproval({
        sha256: ${JSON.stringify(sha)},
        idempotencyKey: ${JSON.stringify(defaultIdem)},
        expectedDefaultIdempotencyKey: ${JSON.stringify(defaultIdem)},
        destination: ${JSON.stringify(OFFICIAL_APPROVAL_DESTINATION)},
        credits: 1,
        approvalDirPath: ${JSON.stringify(fx.approvalDir)},
      });
      process.stdout.write(JSON.stringify(res));
    `;
    const runChild = () =>
      new Promise<{ approved: boolean }>((resolve, reject) => {
        const p = spawn(process.execPath, ["--input-type=module", "-e", raceScript], {
          stdio: ["ignore", "pipe", "pipe"],
        });
        let out = "";
        let err = "";
        p.stdout.on("data", (d) => (out += d.toString()));
        p.stderr.on("data", (d) => (err += d.toString()));
        p.on("close", (code) => {
          if (code !== 0) reject(new Error(`child exited ${code}: ${err}`));
          else resolve(JSON.parse(out) as { approved: boolean });
        });
      });

    const [p1, p2] = await Promise.all([runChild(), runChild()]);
    assert.equal([p1.approved, p2.approved].filter(Boolean).length, 1);

    // 3. Env approval `SONICERT_MCP_APPROVED_SHA256`:
    //    - Rejects alternate idempotency_key!
    //    - Races cleanly across 2 OS processes so strictly ONE consumes the default key!
    const envSha = "d".repeat(64);
    const envDefaultIdem = defaultIdempotencyKey(envSha);
    const envAltRejected = consumeLocalApproval({
      sha256: envSha,
      idempotencyKey: "mcp-different-key-8888",
      expectedDefaultIdempotencyKey: envDefaultIdem,
      destination: OFFICIAL_APPROVAL_DESTINATION,
      credits: 1,
      approvalDirPath: fx.approvalDir,
      envApprovedSha256: envSha,
    });
    assert.equal(envAltRejected.approved, false);
    assert.equal(envAltRejected.reason, "ENV_APPROVAL_REQUIRES_DEFAULT_IDEMPOTENCY_KEY");

    const envRaceScript = `
      import { consumeLocalApproval } from ${JSON.stringify(distApproval)};
      const res = consumeLocalApproval({
        sha256: ${JSON.stringify(envSha)},
        idempotencyKey: ${JSON.stringify(envDefaultIdem)},
        expectedDefaultIdempotencyKey: ${JSON.stringify(envDefaultIdem)},
        destination: ${JSON.stringify(OFFICIAL_APPROVAL_DESTINATION)},
        credits: 1,
        approvalDirPath: ${JSON.stringify(fx.approvalDir)},
        envApprovedSha256: ${JSON.stringify(envSha)},
      });
      process.stdout.write(JSON.stringify(res));
    `;
    const runEnvChild = () =>
      new Promise<{ approved: boolean }>((resolve, reject) => {
        const p = spawn(process.execPath, ["--input-type=module", "-e", envRaceScript], {
          stdio: ["ignore", "pipe", "pipe"],
        });
        let out = "";
        let err = "";
        p.stdout.on("data", (d) => (out += d.toString()));
        p.stderr.on("data", (d) => (err += d.toString()));
        p.on("close", (code) => {
          if (code !== 0) reject(new Error(`child exited ${code}: ${err}`));
          else resolve(JSON.parse(out) as { approved: boolean });
        });
      });

    const [e1, e2] = await Promise.all([runEnvChild(), runEnvChild()]);
    assert.equal([e1.approved, e2.approved].filter(Boolean).length, 1);
  } finally {
    fs.rmSync(fx.root, { recursive: true, force: true });
  }
});

test("detect_ai_music enforces host human confirmation (MCP elicitation OR digest+key-bound local grant)", async () => {
  const fx = makeTempFixtures();
  const prevDirs = process.env.SONICERT_MCP_ALLOWED_DIRS;
  const prevKey = process.env.SONICERT_API_KEY;
  process.env.SONICERT_MCP_ALLOWED_DIRS = fx.allowedDir;
  process.env.SONICERT_API_KEY = "sc_live_" + "d".repeat(48);

  try {
    const file = readValidatedAudioFile(fx.okFile, parseAllowedDirs(fx.allowedDir));
    const defaultIdem = defaultIdempotencyKey(file.sha256);
    let networkCalls = 0;
    const mockFetch: FetchLike = async () => {
      networkCalls++;
      return new Response(validDetectBody(file.sha256, "ai"), { status: 200 });
    };

    // Case A: Host WITHOUT elicitation -> blocked until human writes digest+key-bound grant
    const [ct1, st1] = InMemoryTransport.createLinkedPair();
    const serverNoElicit = createSonicertMcpServer({
      fetchImpl: mockFetch,
      approvalDirPathOverride: fx.approvalDir,
    });
    const clientNoElicit = new Client({ name: "test-client", version: "1.0.0" });
    await Promise.all([serverNoElicit.connect(st1), clientNoElicit.connect(ct1)]);

    const blockedRes = await clientNoElicit.callTool({
      name: "detect_ai_music",
      arguments: { file_path: fx.okFile },
    });
    const blockedJson = JSON.parse((blockedRes.content as Array<{ text: string }>)[0].text) as Record<string, unknown>;
    assert.equal(blockedJson.status, "human_confirmation_required");
    assert.equal(blockedJson.file_sha256, file.sha256);
    assert.equal(blockedJson.idempotency_key, defaultIdem);
    assert.equal(networkCalls, 0);

    // Human approves defaultIdem -> alternate idempotency_key is STILL rejected!
    writeLocalApproval({
      sha256: file.sha256,
      idempotencyKey: defaultIdem,
      approvalDirPath: fx.approvalDir,
    });
    const altKeyBlocked = await clientNoElicit.callTool({
      name: "detect_ai_music",
      arguments: { file_path: fx.okFile, idempotency_key: "mcp-unapproved-alt-key" },
    });
    assert.equal(
      JSON.parse((altKeyBlocked.content as Array<{ text: string }>)[0].text).status,
      "human_confirmation_required",
    );
    assert.equal(networkCalls, 0);

    // Matching defaultIdem consumes atomic grant and succeeds once
    const okRes = await clientNoElicit.callTool({
      name: "detect_ai_music",
      arguments: { file_path: fx.okFile },
    });
    assert.equal(JSON.parse((okRes.content as Array<{ text: string }>)[0].text).verdict, "ai");
    assert.equal(networkCalls, 1);

    // Second call requires fresh human confirmation
    const blockedAgain = await clientNoElicit.callTool({
      name: "detect_ai_music",
      arguments: { file_path: fx.okFile },
    });
    assert.equal(
      JSON.parse((blockedAgain.content as Array<{ text: string }>)[0].text).status,
      "human_confirmation_required",
    );
    assert.equal(networkCalls, 1);
    await Promise.all([clientNoElicit.close(), serverNoElicit.close()]);

    // Case B: Host WITH MCP Elicitation -> binds SHA-256, Idempotency-Key, destination & cost
    const [ct2, st2] = InMemoryTransport.createLinkedPair();
    const serverElicit = createSonicertMcpServer({
      fetchImpl: mockFetch,
      approvalDirPathOverride: fx.approvalDir,
    });
    const clientElicit = new Client(
      { name: "elicit-client", version: "1.0.0" },
      { capabilities: { elicitation: {} } },
    );
    let elicitMode: "wrong_prefix" | "approve" = "wrong_prefix";
    let sawAllBindings = false;
    clientElicit.setRequestHandler(ElicitRequestSchema, async (req) => {
      sawAllBindings =
        req.params.message.includes(file.sha256) &&
        req.params.message.includes(defaultIdem) &&
        req.params.message.includes("https://sonicert.com") &&
        req.params.message.includes("1 paid credit");
      return {
        action: "accept",
        content: {
          approve_upload: true,
          confirm_sha256_prefix:
            elicitMode === "approve" ? file.sha256.slice(0, 8) : "00000000",
        },
      };
    });
    await Promise.all([serverElicit.connect(st2), clientElicit.connect(ct2)]);

    const wrongPrefixRes = await clientElicit.callTool({
      name: "detect_ai_music",
      arguments: { file_path: fx.okFile },
    });
    assert.equal(sawAllBindings, true);
    assert.equal(
      JSON.parse((wrongPrefixRes.content as Array<{ text: string }>)[0].text).status,
      "upload_cancelled_by_user",
    );
    assert.equal(networkCalls, 1);

    elicitMode = "approve";
    const approvedRes = await clientElicit.callTool({
      name: "detect_ai_music",
      arguments: { file_path: fx.okFile },
    });
    assert.equal(
      JSON.parse((approvedRes.content as Array<{ text: string }>)[0].text).verdict,
      "ai",
    );
    assert.equal(networkCalls, 2);
    await Promise.all([clientElicit.close(), serverElicit.close()]);
  } finally {
    if (prevDirs === undefined) delete process.env.SONICERT_MCP_ALLOWED_DIRS;
    else process.env.SONICERT_MCP_ALLOWED_DIRS = prevDirs;
    if (prevKey === undefined) delete process.env.SONICERT_API_KEY;
    else process.env.SONICERT_API_KEY = prevKey;
    fs.rmSync(fx.root, { recursive: true, force: true });
  }
});

test("real symlinked .bin/sonicert-mcp CLI entrypoint boots stdio MCP server cleanly (Codex P0 #6)", async () => {
  const distCli = path.resolve(process.cwd(), "dist/cli.js");
  assert.ok(fs.existsSync(distCli), "Run `pnpm build` before running tests so dist/cli.js exists");

  const tmpBinDir = fs.mkdtempSync(path.join(os.tmpdir(), "sonicert-mcp-bin-"));
  const symlinkBin = path.join(tmpBinDir, "sonicert-mcp");
  fs.symlinkSync(distCli, symlinkBin);

  try {
    const responses = await new Promise<Array<Record<string, unknown>>>((resolve, reject) => {
      const child = spawn(symlinkBin, [], {
        stdio: ["pipe", "pipe", "pipe"],
        env: { ...process.env },
      });
      const collected: Array<Record<string, unknown>> = [];
      let buf = "";
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        reject(new Error("Timed out waiting for symlinked sonicert-mcp bin responses"));
      }, 5000);

      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (chunk: string) => {
        buf += chunk;
        for (const line of buf.split("\n")) {
          const trimmed = line.trim();
          if (!trimmed.startsWith("{")) continue;
          try {
            collected.push(JSON.parse(trimmed) as Record<string, unknown>);
          } catch {
            // partial JSON line
          }
        }
        if (collected.length >= 2) {
          clearTimeout(timer);
          child.kill("SIGTERM");
          resolve(collected);
        }
      });

      child.on("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });

      child.stdin.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2024-11-05",
            capabilities: {},
            clientInfo: { name: "bin-smoke", version: "1.0.0" },
          },
        })}\n`,
      );
      child.stdin.write(
        `${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`,
      );
      child.stdin.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} })}\n`,
      );
    });

    const initResp = responses.find((r) => r.id === 1) as { result?: { serverInfo?: { name?: string } } };
    const toolsResp = responses.find((r) => r.id === 2) as { result?: { tools?: Array<{ name: string }> } };
    assert.equal(initResp?.result?.serverInfo?.name, "sonicert");
    assert.deepEqual(
      (toolsResp?.result?.tools ?? []).map((t) => t.name).sort(),
      ["detect_ai_music", "get_benchmark_summary", "verify_sonicert_receipt"],
    );
  } finally {
    fs.rmSync(tmpBinDir, { recursive: true, force: true });
  }
});
