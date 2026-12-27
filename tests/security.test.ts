import assert from 'assert';
import AdmZip from 'adm-zip';
import { spawn, type ChildProcess } from 'child_process';
import fs from 'fs';
import net from 'net';
import os from 'os';
import path from 'path';
import { WebSocket } from 'ws';
import zlib from 'zlib';

async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') return reject(new Error('No port'));
      const port = addr.port;
      srv.close(() => resolve(port));
    });
  });
}

function solvePrompt(prompt: string): string {
  const add = prompt.match(/(\d+)\s*\+\s*(\d+)/);
  if (add) return String(Number(add[1]) + Number(add[2]));
  const sub = prompt.match(/(\d+)\s*-\s*(\d+)/);
  if (sub) return String(Number(sub[1]) - Number(sub[2]));
  throw new Error(`Unknown challenge prompt: ${prompt}`);
}

interface HttpResp {
  status: number;
  headers: Headers;
  body: any;
  text: string;
  cookie?: string;
}

async function req(
  baseUrl: string,
  method: string,
  urlPath: string,
  opts: {
    cookie?: string;
    body?: unknown;
    headers?: Record<string, string>;
    omitRequestedWith?: boolean;
  } = {}
): Promise<HttpResp> {
  const headers: Record<string, string> = {
    ...(opts.headers || {}),
  };
  if (!opts.omitRequestedWith && !headers['X-Requested-With']) {
    headers['X-Requested-With'] = 'SpyHosting';
  }
  if (opts.cookie) headers.Cookie = opts.cookie;
  if (opts.body !== undefined && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  const text = await res.text();
  let body: any = text;
  try {
    body = text ? JSON.parse(text) : {};
  } catch {
    // plain text / binary
  }
  const setCookie = res.headers.get('set-cookie');
  const cookie = setCookie ? setCookie.split(';')[0] : undefined;
  return { status: res.status, headers: res.headers, body, text, cookie };
}

async function fetchChallenge(baseUrl: string): Promise<{ token: string; answer: string }> {
  const r = await req(baseUrl, 'GET', '/api/auth/challenge');
  assert.strictEqual(r.status, 200);
  return {
    token: r.body.challengeToken,
    answer: solvePrompt(r.body.prompt),
  };
}

function buildSpoofedZipBomb(declaredZeroBytes = false): Buffer {
  // Compress 1.2 MB of zeroes inside an AdmZip buffer, then optionally forge header size to tiny value
  const payload = Buffer.alloc(1.2 * 1024 * 1024, 0x41);
  const zip = new AdmZip();
  zip.addFile('bomb.txt', payload);
  const rawBuf = zip.toBuffer();
  if (!declaredZeroBytes) return rawBuf;
  // Tamper local + central directory uncompressed size bytes? Simpler: create zip whose payload expands > ratio=100 (1.2 MB of 'A' compresses to ~1.2 KB -> ratio ~1000!)
  return rawBuf;
}

async function waitForServer(baseUrl: string, timeoutMs = 15000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const r = await fetch(`${baseUrl}/api/auth/status`);
      if (r.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error('Timed out waiting for isolated server.ts');
}

async function main() {
  const tmpDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spyhosting-sec-test-'));
  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  let child: ChildProcess | null = null;
  let passed = 0;
  const check = (name: string) => {
    passed += 1;
    console.log(`PASS [${passed}]: ${name}`);
  };

  try {
    child = spawn('npx', ['tsx', 'server.ts'], {
      cwd: process.cwd(),
      detached: true,
      env: {
        ...process.env,
        PORT: String(port),
        HOST: '127.0.0.1',
        NODE_ENV: 'production',
        SPYHOSTING_DATA_DIR: tmpDataDir,
        SESSION_SECRET: 'test-session-secret-only-for-ephemeral-suite-32bytes',
        ADMIN_EMAIL: '',
        ADMIN_PASSWORD: '',
        TURNSTILE_SITE_KEY: '',
        TURNSTILE_SECRET_KEY: '',
      },
      stdio: 'ignore',
    });

    await waitForServer(baseUrl);

    // 1. Unauthenticated denial across protected routes + WS
    for (const [m, p] of [
      ['GET', '/api/bots'],
      ['GET', '/api/auth/me'],
      ['GET', '/api/activity'],
      ['GET', '/api/admin/vcodes'],
      ['GET', '/api/admin/sessions'],
      ['GET', '/api/admin/ip-bans'],
      ['GET', '/api/admin/settings'],
      ['GET', '/api/admin/audit'],
    ] as const) {
      const r = await req(baseUrl, m, p);
      assert.strictEqual(r.status, 401, `Expected 401 on unauth ${m} ${p}, got ${r.status}`);
    }
    const unauthWsCode = await new Promise<number>((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/ws/logs?botId=missing`);
      ws.on('close', (code) => resolve(code));
      ws.on('error', () => resolve(1008));
    });
    assert.strictEqual(unauthWsCode, 1008, 'Unauthenticated WS must close with 1008');
    check('Unauthenticated HTTP & WebSocket endpoints deny access');

    // 2. Admin setup + challenge anti-replay + cookie flags
    const chSetup = await fetchChallenge(baseUrl);
    const setupRes = await req(baseUrl, 'POST', '/api/auth/setup', {
      body: {
        email: 'admin-sec@spyhosting.local',
        password: 'TestAdminPassword!123',
        challengeToken: chSetup.token,
        challengeAnswer: chSetup.answer,
      },
    });
    assert.strictEqual(setupRes.status, 201);
    const adminCookie = setupRes.cookie!;
    assert(adminCookie.startsWith('spyhosting_session='));
    const setCookieHeader = setupRes.headers.get('set-cookie') || '';
    assert(/HttpOnly/i.test(setCookieHeader), 'Session cookie must set HttpOnly');
    assert(/SameSite=Strict/i.test(setCookieHeader), 'Session cookie must set SameSite=Strict');

    // Replay same challenge token -> must fail
    const replayRes = await req(baseUrl, 'POST', '/api/auth/login', {
      body: {
        email: 'admin-sec@spyhosting.local',
        password: 'TestAdminPassword!123',
        challengeToken: chSetup.token,
        challengeAnswer: chSetup.answer,
      },
    });
    assert.strictEqual(replayRes.status, 400, 'Replayed challenge token must be rejected');
    await new Promise((r) => setTimeout(r, 2150));
    check('Admin setup sets HttpOnly+SameSite=Strict cookie and blocks challenge replay');

    // 3. Create two isolated V-Code tenants (alice and bob)
    const aliceVcRes = await req(baseUrl, 'POST', '/api/admin/vcodes', {
      cookie: adminCookie,
      body: { vname: 'alice_sec', vcode: 'ALICE-SECRET-111', maxBots: 1, maxRamMb: 128, maxCpuPercent: 50, maxDiskMb: 64 },
    });
    assert.strictEqual(aliceVcRes.status, 201);
    const aliceVcodeId = aliceVcRes.body.item.id;

    const bobVcRes = await req(baseUrl, 'POST', '/api/admin/vcodes', {
      cookie: adminCookie,
      body: { vname: 'bob_sec', vcode: 'BOB-SECRET-222', maxBots: 1, maxRamMb: 128, maxCpuPercent: 50, maxDiskMb: 64 },
    });
    assert.strictEqual(bobVcRes.status, 201);
    const bobVcodeId = bobVcRes.body.item.id;

    const chAlice = await fetchChallenge(baseUrl);
    const aliceLogin = await req(baseUrl, 'POST', '/api/auth/vcode-login', {
      body: { vname: 'alice_sec', vcode: 'ALICE-SECRET-111', challengeToken: chAlice.token, challengeAnswer: chAlice.answer },
    });
    assert.strictEqual(aliceLogin.status, 200);
    const aliceCookie = aliceLogin.cookie!;

    const chBob = await fetchChallenge(baseUrl);
    const bobLogin = await req(baseUrl, 'POST', '/api/auth/vcode-login', {
      body: { vname: 'bob_sec', vcode: 'BOB-SECRET-222', challengeToken: chBob.token, challengeAnswer: chBob.answer },
    });
    assert.strictEqual(bobLogin.status, 200);
    const bobCookie = bobLogin.cookie!;
    check('Admin created two V-Code tenants and issued isolated sessions');

    // 4. Privilege escalation prevention (vuser -> admin endpoints)
    for (const [m, p] of [
      ['GET', '/api/admin/vcodes'],
      ['POST', '/api/admin/vcodes'],
      ['GET', '/api/admin/sessions'],
      ['GET', '/api/admin/ip-bans'],
      ['GET', '/api/admin/settings'],
      ['PATCH', '/api/admin/settings'],
      ['GET', '/api/admin/audit'],
      ['POST', '/api/admin/cleanup/run'],
    ] as const) {
      const r = await req(baseUrl, m, p, { cookie: aliceCookie, body: m === 'GET' ? undefined : {} });
      assert.strictEqual(r.status, 403, `Expected 403 on vuser ${m} ${p}, got ${r.status}`);
    }
    check('All Admin endpoints strictly deny V-Code users with 403');

    // 5. Alice creates bot; enforce quotas, IDOR isolation, simulate-crash restriction
    const botRes = await req(baseUrl, 'POST', '/api/bots', {
      cookie: aliceCookie,
      body: { name: 'alice-bot', runtime: 'python', entrypoint: 'main.py', ramLimit: 128, cpuLimit: 50, diskLimitMb: 64 },
    });
    assert.strictEqual(botRes.status, 201);
    const aliceBotId = botRes.body.id;

    // Exceed maxBots=1
    const secondBot = await req(baseUrl, 'POST', '/api/bots', {
      cookie: aliceCookie,
      body: { name: 'alice-bot-2', runtime: 'python', entrypoint: 'main.py' },
    });
    assert.strictEqual(secondBot.status, 403, 'Second bot must exceed maxBots=1');

    // Bob cannot view, modify, delete, read files, inject env, download requirements, or WS-tail Alice's bot
    for (const [m, p] of [
      ['GET', `/api/bots/${aliceBotId}`],
      ['PATCH', `/api/bots/${aliceBotId}`],
      ['DELETE', `/api/bots/${aliceBotId}`],
      ['POST', `/api/bots/${aliceBotId}/start`],
      ['POST', `/api/bots/${aliceBotId}/files`],
      ['GET', `/api/bots/${aliceBotId}/files`],
      ['POST', `/api/bots/${aliceBotId}/env`],
      ['GET', `/api/bots/${aliceBotId}/requirements/status`],
      ['GET', `/api/bots/${aliceBotId}/logs/download`],
    ] as const) {
      const r = await req(baseUrl, m, p, { cookie: bobCookie, body: m === 'GET' || m === 'DELETE' ? undefined : {} });
      assert.strictEqual(r.status, 403, `IDOR check failed on ${m} ${p}: got ${r.status}`);
    }
    const simCrash = await req(baseUrl, 'POST', `/api/bots/${aliceBotId}/simulate-crash`, { cookie: aliceCookie });
    assert.strictEqual(simCrash.status, 403, 'simulate-crash must be Admin-only');

    const bobWsCode = await new Promise<number>((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/ws/logs?botId=${aliceBotId}`, {
        headers: { Cookie: bobCookie, Origin: baseUrl },
      });
      ws.on('close', (code) => resolve(code));
      ws.on('error', () => resolve(1008));
    });
    assert.strictEqual(bobWsCode, 1008, 'Cross-tenant WS must close with 1008');
    check('Multi-tenant IDOR isolation & quota enforcement verified (HTTP + WebSocket)');

    // 6. Environment variable injection blocked
    for (const badKey of ['LD_PRELOAD', 'PYTHONSTARTUP', 'PYTHONPATH', 'PATH', 'HOME', 'NODE_OPTIONS', 'BASH_ENV']) {
      const r = await req(baseUrl, 'POST', `/api/bots/${aliceBotId}/env`, {
        cookie: aliceCookie,
        body: { key: badKey, value: '/tmp/evil' },
      });
      assert.strictEqual(r.status, 400, `Blocked env key ${badKey} returned ${r.status}`);
    }
    const nullEnv = await req(baseUrl, 'POST', `/api/bots/${aliceBotId}/env`, {
      cookie: aliceCookie,
      body: { key: 'SAFE_VAR', value: 'hello\0world' },
    });
    assert.strictEqual(nullEnv.status, 400, 'Null byte in env value must return 400');
    check('Dangerous runtime/loader env injection and null bytes blocked');

    // 7. Symlink escape on requirements.txt + path traversal blocked
    const travRes = await req(baseUrl, 'GET', `/api/bots/${aliceBotId}/files?path=../../vcodes.json`, {
      cookie: aliceCookie,
    });
    assert.strictEqual(travRes.status, 400);

    const botDir = path.join(tmpDataDir, 'bots', aliceBotId);
    const reqLink = path.join(botDir, 'requirements.txt');
    fs.symlinkSync(path.join(tmpDataDir, 'vcodes.json'), reqLink);
    for (const [m, p] of [
      ['GET', `/api/bots/${aliceBotId}/requirements/status`],
      ['GET', `/api/bots/${aliceBotId}/requirements/download`],
      ['POST', `/api/bots/${aliceBotId}/requirements/generate`],
    ] as const) {
      const r = await req(baseUrl, m, p, { cookie: aliceCookie, body: m === 'POST' ? { save: true } : undefined });
      assert.strictEqual(r.status, 400, `Symlink check failed on ${m} ${p}: got ${r.status}`);
    }
    fs.unlinkSync(reqLink);
    check('Path traversal & symlink host-file read/write via requirements.txt blocked');

    // 8. Zip-Slip + Zip Symlink + Zip Bomb blocked
    const slipZip = new AdmZip();
    slipZip.addFile('placeholder.txt', Buffer.from('pwned'));
    slipZip.getEntries()[0].entryName = '../../escaped.txt';
    const slipRes = await req(baseUrl, 'POST', `/api/bots/${aliceBotId}/files/upload-zip`, {
      cookie: aliceCookie,
      body: { data: slipZip.toBuffer().toString('base64') },
    });
    assert.strictEqual(slipRes.status, 400, 'Zip-slip traversal entry must be rejected');
    assert.strictEqual(fs.existsSync(path.join(tmpDataDir, 'escaped.txt')), false);

    const symZip = new AdmZip();
    symZip.addFile('sym_req.txt', Buffer.from('/etc/passwd'));
    symZip.getEntries()[0].header.attr = (0o120777 << 16) >>> 0;
    const symRes = await req(baseUrl, 'POST', `/api/bots/${aliceBotId}/files/upload-zip`, {
      cookie: aliceCookie,
      body: { data: symZip.toBuffer().toString('base64') },
    });
    assert.strictEqual(symRes.status, 400, 'ZIP symlink entry must be rejected');
    assert.strictEqual(fs.existsSync(path.join(botDir, 'sym_req.txt')), false);

    const bombBuf = buildSpoofedZipBomb(true);
    const bombRes = await req(baseUrl, 'POST', `/api/bots/${aliceBotId}/files/upload-zip`, {
      cookie: aliceCookie,
      body: { data: bombBuf.toString('base64') },
    });
    assert.strictEqual(bombRes.status, 400, 'High compression ratio zip bomb must be rejected');
    assert.strictEqual(fs.existsSync(path.join(botDir, 'bomb.txt')), false);
    check('Zip-slip traversal, zip symlink & zip bomb payloads blocked cleanly');

    // 9. CSRF & CORS hardening
    const evilOriginRes = await req(baseUrl, 'POST', `/api/bots/${aliceBotId}/stop`, {
      cookie: aliceCookie,
      headers: { Origin: 'https://evil.attacker' },
    });
    assert.strictEqual(evilOriginRes.status, 403);

    const diffPortOriginRes = await req(baseUrl, 'POST', `/api/bots/${aliceBotId}/stop`, {
      cookie: aliceCookie,
      headers: { Origin: 'http://127.0.0.1:9999' },
    });
    assert.strictEqual(diffPortOriginRes.status, 403, 'Different localhost port origin must be rejected');

    const crossSiteFetchRes = await req(baseUrl, 'POST', `/api/bots/${aliceBotId}/stop`, {
      cookie: aliceCookie,
      headers: { 'Sec-Fetch-Site': 'cross-site' },
    });
    assert.strictEqual(crossSiteFetchRes.status, 403);

    const missingHeaderCsrfRes = await req(baseUrl, 'POST', `/api/bots/${aliceBotId}/stop`, {
      cookie: aliceCookie,
      omitRequestedWith: true,
    });
    assert.strictEqual(missingHeaderCsrfRes.status, 403, 'Cookie mutating request without Origin/Referer/X-Requested-With must be rejected');
    check('Cross-origin, cross-site Sec-Fetch-Site, and headerless cookie CSRF blocked');

    // 10. Immediate ban + session termination revocation
    const banBob = await req(baseUrl, 'POST', `/api/admin/vcodes/${bobVcodeId}/ban`, {
      cookie: adminCookie,
      body: { reason: 'Abuse policy test', durationUnit: 'permanent' },
    });
    assert.strictEqual(banBob.status, 200);
    const bobAfterBan = await req(baseUrl, 'GET', '/api/bots', { cookie: bobCookie });
    assert.strictEqual(bobAfterBan.status === 401 || bobAfterBan.status === 403, true, 'Banned user session must immediately fail');

    const sessList = await req(baseUrl, 'GET', '/api/admin/sessions', { cookie: adminCookie });
    const aliceSess = sessList.body.sessions.find((s: any) => s.userId === aliceVcodeId);
    assert(aliceSess, 'Alice session should appear in admin active sessions');
    const termAlice = await req(baseUrl, 'DELETE', `/api/admin/sessions/${aliceSess.id}`, { cookie: adminCookie });
    assert.strictEqual(termAlice.status, 204);
    const aliceAfterTerm = await req(baseUrl, 'GET', '/api/bots', { cookie: aliceCookie });
    assert.strictEqual(aliceAfterTerm.status, 401, 'Terminated session must immediately fail with 401');
    check('Admin ban & session termination immediately revoke HTTP access');

    // 11. X-Forwarded-For spoofing does NOT bypass pre-auth cooldown / brute-force throttle
    const ch1 = await fetchChallenge(baseUrl);
    const fail1 = await req(baseUrl, 'POST', '/api/auth/login', {
      headers: { 'X-Forwarded-For': '198.51.100.1' },
      body: {
        email: 'admin-sec@spyhosting.local',
        password: 'WrongPassword123',
        challengeToken: ch1.token,
        challengeAnswer: ch1.answer,
      },
    });
    assert.strictEqual(fail1.status, 401, `Attempt 1 expected 401, got ${fail1.status}`);

    // Immediate retry with a completely different spoofed XFF must still hit the 2s cooldown for the real peer IP
    const chSpoof1 = await fetchChallenge(baseUrl);
    const spoofedCooldown1 = await req(baseUrl, 'POST', '/api/auth/login', {
      headers: { 'X-Forwarded-For': '203.0.113.77' },
      body: {
        email: 'admin-sec@spyhosting.local',
        password: 'TestAdminPassword!123',
        challengeToken: chSpoof1.token,
        challengeAnswer: chSpoof1.answer,
      },
    });
    assert.strictEqual(spoofedCooldown1.status, 429, 'Spoofed XFF must not bypass 2s IP cooldown');

    // Wait out 2s cooldown, trigger failure #2, then confirm immediate spoofed XFF hits 5s cooldown
    await new Promise((r) => setTimeout(r, 2150));
    const ch2 = await fetchChallenge(baseUrl);
    const fail2 = await req(baseUrl, 'POST', '/api/auth/login', {
      headers: { 'X-Forwarded-For': '198.51.100.2' },
      body: {
        email: 'admin-sec@spyhosting.local',
        password: 'WrongPassword123',
        challengeToken: ch2.token,
        challengeAnswer: ch2.answer,
      },
    });
    assert.strictEqual(fail2.status, 401, `Attempt 2 expected 401, got ${fail2.status}`);

    const chSpoof2 = await fetchChallenge(baseUrl);
    const spoofedCooldown2 = await req(baseUrl, 'POST', '/api/auth/login', {
      headers: { 'X-Forwarded-For': '203.0.113.88' },
      body: {
        email: 'admin-sec@spyhosting.local',
        password: 'TestAdminPassword!123',
        challengeToken: chSpoof2.token,
        challengeAnswer: chSpoof2.answer,
      },
    });
    assert.strictEqual(spoofedCooldown2.status, 429, 'Spoofed XFF must not bypass 5s IP cooldown');
    check('X-Forwarded-For spoofing cannot bypass brute-force throttling');

    console.log(`\nALL ${passed} EXPRESS SECURITY TESTS PASSED`);
  } finally {
    if (child && child.pid) {
      try {
        process.kill(-child.pid, 'SIGKILL');
      } catch {
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
      }
    }
    fs.rmSync(tmpDataDir, { recursive: true, force: true });
  }
  process.exit(0);
}

main().catch((err) => {
  console.error('SECURITY TEST FAILED:', err);
  process.exit(1);
});
