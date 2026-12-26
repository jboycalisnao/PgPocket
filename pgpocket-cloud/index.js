const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawn, execFileSync } = require('child_process');
const { URL } = require('url');

// Load local .env if present (without overriding existing process.env variables)
const DOTENV_PATH = path.join(__dirname, '.env');
if (fs.existsSync(DOTENV_PATH)) {
  for (const rawLine of fs.readFileSync(DOTENV_PATH, 'utf8').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx > 0) {
      const key = line.slice(0, eqIdx).trim();
      const val = line.slice(eqIdx + 1).trim();
      if (!(key in process.env)) process.env[key] = val;
    }
  }
}

const PORT = Number(process.env.PGPOCKET_CLOUD_PORT || 9000);
const PUBLIC_PORT = process.env.PGPOCKET_PUBLIC_PORT !== undefined ? process.env.PGPOCKET_PUBLIC_PORT : String(PORT);
const BASE_DOMAIN = process.env.PGPOCKET_CLOUD_DOMAIN || 'localhost';
const INSTANCE_DOMAIN = process.env.PGPOCKET_INSTANCE_DOMAIN || BASE_DOMAIN;
const REMOTE_CONTROL_PLANE = (process.env.PGPOCKET_REMOTE_CONTROL_PLANE || '').trim().replace(/\/+$/, '');
const SHARED_PG_URL = process.env.PGPOCKET_SHARED_PG_URL || '';
const PG_BASE_URL = (process.env.PGPOCKET_PG_BASE_URL || '').replace(/\/+$/, '');
const DATA_DIR = path.join(__dirname, 'cloud_data');
const INSTANCES_DIR = path.join(DATA_DIR, 'instances');
const REGISTRY_PATH = path.join(DATA_DIR, 'registry.json');
const ADMIN_PATH = path.join(DATA_DIR, 'admin.json');
const SECRET_PATH = path.join(DATA_DIR, '.cloud_secret');
const UI_PATH = path.join(__dirname, 'ui.html');
const LOGO_PATH = path.join(__dirname, 'logo.svg');
const COOKIE_NAME = 'pgpocket_cloud_session';

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cache-Control': 'no-store',
};

function getCloudJwtSecret() {
  if (process.env.PGPOCKET_CLOUD_JWT_SECRET) return process.env.PGPOCKET_CLOUD_JWT_SECRET;
  ensureDirs();
  if (fs.existsSync(SECRET_PATH)) {
    return fs.readFileSync(SECRET_PATH, 'utf8').trim();
  }
  const secret = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(SECRET_PATH, secret, { mode: 0o600 });
  return secret;
}

const CLOUD_JWT_SECRET = getCloudJwtSecret();

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, expectedHex] = String(stored || '').split(':');
  if (!salt || !expectedHex) return false;
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  const expected = Buffer.from(expectedHex, 'hex');
  return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
}

function b64url(input) {
  return Buffer.from(input).toString('base64url');
}

function signCloudJwt(email) {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = b64url(JSON.stringify({ sub: email, iat: now, exp: now + 8 * 3600 }));
  const sig = crypto.createHmac('sha256', CLOUD_JWT_SECRET).update(`${header}.${payload}`).digest('base64url');
  return `${header}.${payload}.${sig}`;
}

function verifyCloudJwt(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, payload, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', CLOUD_JWT_SECRET)
    .update(`${header}.${payload}`)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!claims.exp || claims.exp < Math.floor(Date.now() / 1000)) return null;
    return claims;
  } catch {
    return null;
  }
}

function readCloudAdmin() {
  ensureDirs();
  if (fs.existsSync(ADMIN_PATH)) {
    return JSON.parse(fs.readFileSync(ADMIN_PATH, 'utf8'));
  }
  const envEmail = (process.env.PGPOCKET_CLOUD_ADMIN_EMAIL || '').trim();
  const envPass = process.env.PGPOCKET_CLOUD_ADMIN_PASSWORD || '';
  if (envEmail && envPass.length >= 8) {
    const admin = { email: envEmail, passwordHash: hashPassword(envPass), createdAt: new Date().toISOString() };
    fs.writeFileSync(ADMIN_PATH, JSON.stringify(admin, null, 2), { mode: 0o600 });
    return admin;
  }
  return null;
}

function extractCloudSession(req) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) {
    const claims = verifyCloudJwt(auth.slice(7).trim());
    if (claims) return claims;
  }
  const cookieHeader = req.headers.cookie || '';
  for (const part of cookieHeader.split(';')) {
    const [k, ...rest] = part.trim().split('=');
    if (k === COOKIE_NAME) {
      const claims = verifyCloudJwt(decodeURIComponent(rest.join('=')));
      if (claims) return claims;
    }
  }
  return null;
}

const authRateMap = new Map();
function checkAuthRateLimit(ip) {
  const now = Date.now();
  const windowMs = 60_000;
  const maxAttempts = 10;
  const arr = (authRateMap.get(ip) || []).filter((ts) => now - ts < windowMs);
  if (arr.length >= maxAttempts) {
    authRateMap.set(ip, arr);
    return false;
  }
  arr.push(now);
  authRateMap.set(ip, arr);
  return true;
}

const devReloadClients = new Set();
for (const watchTarget of [UI_PATH, LOGO_PATH]) {
  fs.watch(watchTarget, () => {
    for (const clientRes of devReloadClients) {
      try {
        clientRes.write('event: reload\ndata: now\n\n');
      } catch {
        devReloadClients.delete(clientRes);
      }
    }
  });
}

function findPgPocketBinary() {
  const candidates = [
    process.env.PGPOCKET_BIN,
    path.join(__dirname, '..', 'pgpocket', 'dist', 'pgpocket.exe'),
    path.join(__dirname, '..', 'pgpocket', 'target', 'release', 'pgpocket.exe'),
    path.join(__dirname, '..', 'pgpocket', 'target', 'release', 'pgpocket'),
  ].filter(Boolean);

  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return candidates[0];
}

const PGPOCKET_BIN = findPgPocketBinary();

function ensureDirs() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.mkdirSync(INSTANCES_DIR, { recursive: true });
}

function readRegistry() {
  ensureDirs();
  if (!fs.existsSync(REGISTRY_PATH)) {
    const initial = { instances: [] };
    fs.writeFileSync(REGISTRY_PATH, JSON.stringify(initial, null, 2), 'utf8');
    return initial;
  }
  return JSON.parse(fs.readFileSync(REGISTRY_PATH, 'utf8'));
}

function writeRegistry(data) {
  ensureDirs();
  fs.writeFileSync(REGISTRY_PATH, JSON.stringify(data, null, 2), 'utf8');
}

// Runtime state for active child processes
const runtimeProcs = new Map(); // slug -> { proc, startingPromise, lastActivityAt, logs: [] }

function pushLog(slug, line) {
  const entry = runtimeProcs.get(slug);
  if (!entry) return;
  entry.logs.unshift(`[${new Date().toLocaleTimeString()}] ${line}`);
  if (entry.logs.length > 80) entry.logs.pop();
}

function isValidSlug(slug) {
  return /^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/.test(slug);
}

function allocatePorts(registry) {
  const usedHttp = new Set(registry.instances.map((i) => i.httpPort));
  const usedPg = new Set(registry.instances.map((i) => i.pgPort));
  let httpPort = 9101;
  while (usedHttp.has(httpPort)) httpPort++;
  let pgPort = 5501;
  while (usedPg.has(pgPort)) pgPort++;
  return { httpPort, pgPort };
}

async function waitForHealth(httpPort, timeoutMs = 25000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const ok = await new Promise((resolve) => {
      const req = http.get(`http://127.0.0.1:${httpPort}/api/health`, (res) => {
        res.resume();
        resolve(res.statusCode === 200);
      });
      req.on('error', () => resolve(false));
      req.setTimeout(1000, () => {
        req.destroy();
        resolve(false);
      });
    });
    if (ok) return true;
    await new Promise((r) => setTimeout(r, 350));
  }
  throw new Error(`Instance on port ${httpPort} did not become healthy in time`);
}

function ensureTenantDatabase(instance, registry) {
  const safeSlug = instance.slug.replace(/[^a-z0-9]/g, '_');
  const dbName = `pgpocket_${safeSlug}`;
  const roleName = `pgpocket_u_${safeSlug}`;
  if (!instance.dbPassword) {
    instance.dbPassword = crypto.randomBytes(24).toString('hex');
    if (registry) writeRegistry(registry);
  }
  const adminUrl = `${PG_BASE_URL}/postgres`;
  const roleExists = execFileSync(
    'psql',
    [adminUrl, '-tAc', `SELECT 1 FROM pg_roles WHERE rolname='${roleName}'`],
    { encoding: 'utf8' }
  ).trim();
  if (roleExists !== '1') {
    execFileSync(
      'psql',
      [
        adminUrl,
        '-c',
        `CREATE ROLE "${roleName}" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD '${instance.dbPassword}';`,
      ],
      { stdio: 'ignore' }
    );
  }
  const dbExists = execFileSync(
    'psql',
    [adminUrl, '-tAc', `SELECT 1 FROM pg_database WHERE datname='${dbName}'`],
    { encoding: 'utf8' }
  ).trim();
  if (dbExists !== '1') {
    execFileSync('psql', [adminUrl, '-c', `CREATE DATABASE "${dbName}" OWNER "${roleName}";`], {
      stdio: 'ignore',
    });
    execFileSync('psql', [adminUrl, '-c', `REVOKE ALL ON DATABASE "${dbName}" FROM PUBLIC;`], {
      stdio: 'ignore',
    });
  } else if (roleExists !== '1') {
    const dbAdminUrl = new URL(adminUrl);
    dbAdminUrl.pathname = `/${dbName}`;
    execFileSync('psql', [adminUrl, '-c', `ALTER DATABASE "${dbName}" OWNER TO "${roleName}";`], {
      stdio: 'ignore',
    });
    execFileSync(
      'psql',
      [
        dbAdminUrl.toString(),
        '-c',
        `ALTER SCHEMA public OWNER TO "${roleName}"; DO $$ DECLARE r RECORD; BEGIN FOR r IN SELECT tablename FROM pg_tables WHERE schemaname = 'public' LOOP EXECUTE 'ALTER TABLE public.' || quote_ident(r.tablename) || ' OWNER TO "${roleName}"'; END LOOP; FOR r IN SELECT sequence_name FROM information_schema.sequences WHERE sequence_schema = 'public' LOOP EXECUTE 'ALTER SEQUENCE public.' || quote_ident(r.sequence_name) || ' OWNER TO "${roleName}"'; END LOOP; END $$;`,
      ],
      { stdio: 'ignore' }
    );
  }
  const parsed = new URL(adminUrl);
  parsed.username = roleName;
  parsed.password = instance.dbPassword;
  parsed.pathname = `/${dbName}`;
  return parsed.toString();
}

function dropTenantDatabase(slug) {
  if (!PG_BASE_URL) return;
  const safeSlug = slug.replace(/[^a-z0-9]/g, '_');
  const dbName = `pgpocket_${safeSlug}`;
  const roleName = `pgpocket_u_${safeSlug}`;
  const adminUrl = `${PG_BASE_URL}/postgres`;
  try {
    execFileSync(
      'psql',
      [adminUrl, '-c', `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='${dbName}' AND pid <> pg_backend_pid();`],
      { stdio: 'ignore' }
    );
    execFileSync('psql', [adminUrl, '-c', `DROP DATABASE IF EXISTS "${dbName}";`], { stdio: 'ignore' });
    execFileSync('psql', [adminUrl, '-c', `DROP ROLE IF EXISTS "${roleName}";`], { stdio: 'ignore' });
  } catch {}
}

async function startInstance(instance, registry = null, initialAdmin = null) {
  const existing = runtimeProcs.get(instance.slug);
  if (existing && existing.proc && !existing.proc.killed) {
    existing.lastActivityAt = Date.now();
    return existing;
  }
  if (existing && existing.startingPromise) {
    await existing.startingPromise;
    return runtimeProcs.get(instance.slug);
  }

  if (!fs.existsSync(PGPOCKET_BIN)) {
    throw new Error(`PgPocket binary not found at ${PGPOCKET_BIN}`);
  }

  const instDataDir = path.join(INSTANCES_DIR, instance.slug, 'pg_data');
  fs.mkdirSync(instDataDir, { recursive: true });

  const args = [
    'serve',
    '--http',
    `127.0.0.1:${instance.httpPort}`,
    '--data-dir',
    instDataDir,
    '--pg-port',
    String(instance.pgPort),
  ];

  if (PG_BASE_URL) {
    const dbUrl = ensureTenantDatabase(instance, registry);
    args.push('--database-url', dbUrl);
  } else if (SHARED_PG_URL) {
    args.push('--database-url', SHARED_PG_URL);
  }

  if (!instance.jwtSecret) {
    instance.jwtSecret = crypto.randomBytes(32).toString('hex');
    if (registry) writeRegistry(registry);
  }
  args.push('--jwt-secret', instance.jwtSecret);

  if (initialAdmin?.email && initialAdmin?.password) {
    args.push('--admin-email', initialAdmin.email, '--admin-password', initialAdmin.password);
  }

  const entry = {
    proc: null,
    startingPromise: null,
    lastActivityAt: Date.now(),
    logs: existing?.logs || [],
  };
  runtimeProcs.set(instance.slug, entry);

  const proc = spawn(PGPOCKET_BIN, args, {
    cwd: path.join(INSTANCES_DIR, instance.slug),
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  entry.proc = proc;

  proc.stdout.on('data', (d) => pushLog(instance.slug, d.toString().trim()));
  proc.stderr.on('data', (d) => pushLog(instance.slug, d.toString().trim()));
  proc.on('exit', (code) => {
    pushLog(instance.slug, `Process exited (code ${code})`);
    const cur = runtimeProcs.get(instance.slug);
    if (cur && cur.proc === proc) {
      cur.proc = null;
      cur.startingPromise = null;
    }
  });

  entry.startingPromise = waitForHealth(instance.httpPort).finally(() => {
    entry.startingPromise = null;
  });

  await entry.startingPromise;
  pushLog(instance.slug, `Instance ready on 127.0.0.1:${instance.httpPort}`);
  return entry;
}

function stopInstance(slug) {
  const entry = runtimeProcs.get(slug);
  if (entry && entry.proc && !entry.proc.killed) {
    entry.proc.kill('SIGTERM');
    entry.proc = null;
    pushLog(slug, 'Instance hibernated');
  }
}

// Idle Hibernation Loop (PocketHost-style lifecycle)
setInterval(() => {
  const reg = readRegistry();
  const now = Date.now();
  for (const inst of reg.instances) {
    const entry = runtimeProcs.get(inst.slug);
    if (!entry || !entry.proc) continue;
    const timeoutMs = (inst.idleTimeoutSec || 300) * 1000;
    if (timeoutMs > 0 && now - entry.lastActivityAt > timeoutMs) {
      stopInstance(inst.slug);
    }
  }
}, 15000);

function sendJson(res, status, data, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json',
    ...SECURITY_HEADERS,
    ...extraHeaders,
  });
  res.end(JSON.stringify(data));
}

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (c) => (raw += c.toString()));
    req.on('end', () => {
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function extractSubdomainSlug(hostHeader) {
  if (!hostHeader) return null;
  const hostOnly = hostHeader.split(':')[0].toLowerCase();
  if (
    hostOnly === BASE_DOMAIN ||
    hostOnly === INSTANCE_DOMAIN ||
    hostOnly === 'jboy.ro.to' ||
    hostOnly === '127.0.0.1' ||
    hostOnly === 'localhost'
  ) {
    return null;
  }
  const instSuffix = `.${INSTANCE_DOMAIN}`;
  if (hostOnly.endsWith(instSuffix)) {
    return hostOnly.slice(0, -instSuffix.length);
  }
  const baseSuffix = `.${BASE_DOMAIN}`;
  if (hostOnly.endsWith(baseSuffix)) {
    return hostOnly.slice(0, -baseSuffix.length);
  }
  if (hostOnly.endsWith('.jboy.ro.to')) {
    return hostOnly.slice(0, -'.jboy.ro.to'.length);
  }
  return null;
}

function proxyRequest(req, res, targetPort) {
  const options = {
    hostname: '127.0.0.1',
    port: targetPort,
    path: req.url,
    method: req.method,
    headers: {
      ...req.headers,
      'x-forwarded-host': req.headers.host || '',
      'x-forwarded-for': req.socket.remoteAddress || '127.0.0.1',
    },
  };

  const proxyReq = http.request(options, (proxyRes) => {
    res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
    proxyRes.pipe(res, { end: true });
  });

  proxyReq.on('error', (err) => {
    if (!res.headersSent) {
      sendJson(res, 502, { error: `Proxy error: ${err.message}` });
    }
  });

  req.pipe(proxyReq, { end: true });
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    });
    return res.end();
  }

  // 1. Edge Reverse Proxy: Subdomain Routing (<slug>.localhost:9000)
  const slug = extractSubdomainSlug(req.headers.host);
  if (slug) {
    const reg = readRegistry();
    const inst = reg.instances.find((i) => i.slug === slug);
    if (!inst) {
      return sendJson(res, 404, { error: `PgPocket Cloud instance "${slug}" not found` });
    }
    try {
      const entry = await startInstance(inst, reg);
      entry.lastActivityAt = Date.now();
      return proxyRequest(req, res, inst.httpPort);
    } catch (err) {
      return sendJson(res, 502, { error: err.message });
    }
  }

  // 2. Mothership Control Plane UI & API
  const parsed = new URL(req.url, `http://localhost:${PORT}`);
  const pathname = parsed.pathname;

  try {
    if (pathname === '/' && req.method === 'GET') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        ...SECURITY_HEADERS,
      });
      return res.end(fs.readFileSync(UI_PATH, 'utf8'));
    }

    if (pathname === '/logo.svg' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'image/svg+xml; charset=utf-8', ...SECURITY_HEADERS });
      return res.end(fs.readFileSync(LOGO_PATH, 'utf8'));
    }

    if (pathname === '/api/cloud/dev-reload' && req.method === 'GET') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
      });
      res.write('retry: 1000\n\n');
      devReloadClients.add(res);
      req.on('close', () => devReloadClients.delete(res));
      return;
    }

    if (REMOTE_CONTROL_PLANE && pathname.startsWith('/api/cloud/') && pathname !== '/api/cloud/dev-reload') {
      const targetUrl = new URL(req.url, REMOTE_CONTROL_PLANE);
      const client = targetUrl.protocol === 'https:' ? https : http;
      const fwdHeaders = { ...req.headers, host: targetUrl.host };
      delete fwdHeaders['accept-encoding'];
      const proxyReq = client.request(
        targetUrl,
        { method: req.method, headers: fwdHeaders },
        (proxyRes) => {
          res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
          proxyRes.pipe(res, { end: true });
        }
      );
      proxyReq.on('error', (err) => {
        if (!res.headersSent) sendJson(res, 502, { error: `Remote VPS error: ${err.message}` });
      });
      req.pipe(proxyReq, { end: true });
      return;
    }

    if (pathname === '/api/cloud/health' && req.method === 'GET') {
      const admin = readCloudAdmin();
      const session = extractCloudSession(req);
      return sendJson(res, 200, {
        status: 'ok',
        baseDomain: BASE_DOMAIN,
        instanceDomain: INSTANCE_DOMAIN,
        port: PORT,
        publicPort: PUBLIC_PORT,
        hasAdmin: Boolean(admin),
        authenticated: Boolean(session),
        adminEmail: session?.sub || null,
      });
    }

    if (pathname === '/api/cloud/auth/setup' && req.method === 'POST') {
      const existing = readCloudAdmin();
      if (existing) {
        return sendJson(res, 403, { error: 'Cloud admin already exists.' });
      }
      const body = await parseBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!email || !email.includes('@')) {
        return sendJson(res, 400, { error: 'Valid email is required.' });
      }
      if (password.length < 10) {
        return sendJson(res, 400, { error: 'Password must be at least 10 characters.' });
      }
      const admin = { email, passwordHash: hashPassword(password), createdAt: new Date().toISOString() };
      fs.writeFileSync(ADMIN_PATH, JSON.stringify(admin, null, 2), { mode: 0o600 });
      const token = signCloudJwt(email);
      const isHttps = req.headers['x-forwarded-proto'] === 'https' || PUBLIC_PORT === '';
      return sendJson(
        res,
        201,
        { token, email },
        {
          'Set-Cookie': `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${isHttps ? '; Secure' : ''}`,
        }
      );
    }

    if (pathname === '/api/cloud/auth/login' && req.method === 'POST') {
      const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1').split(',')[0].trim();
      if (!checkAuthRateLimit(ip)) {
        return sendJson(res, 429, { error: 'Too many login attempts. Please wait 60 seconds.' });
      }
      const admin = readCloudAdmin();
      if (!admin) {
        return sendJson(res, 400, { error: 'Cloud admin not configured yet.' });
      }
      const body = await parseBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (email !== admin.email.toLowerCase() || !verifyPassword(password, admin.passwordHash)) {
        return sendJson(res, 401, { error: 'Invalid email or password.' });
      }
      const token = signCloudJwt(admin.email);
      const isHttps = req.headers['x-forwarded-proto'] === 'https' || PUBLIC_PORT === '';
      return sendJson(
        res,
        200,
        { token, email: admin.email },
        {
          'Set-Cookie': `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${isHttps ? '; Secure' : ''}`,
        }
      );
    }

    if (pathname === '/api/cloud/auth/logout' && req.method === 'POST') {
      return sendJson(
        res,
        200,
        { ok: true },
        { 'Set-Cookie': `${COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0` }
      );
    }

    const session = extractCloudSession(req);
    if (!session) {
      return sendJson(res, 401, { error: 'Authentication required.' });
    }

    if (pathname === '/api/cloud/instances' && req.method === 'GET') {
      const reg = readRegistry();
      const isHttps = PUBLIC_PORT === '' || PUBLIC_PORT === '443';
      const proto = isHttps ? 'https' : 'http';
      const portSuffix = PUBLIC_PORT && PUBLIC_PORT !== '80' && PUBLIC_PORT !== '443' ? `:${PUBLIC_PORT}` : '';
      const enriched = reg.instances.map((inst) => {
        const entry = runtimeProcs.get(inst.slug);
        const running = Boolean(entry && entry.proc && !entry.proc.killed);
        const { adminPassword, dbPassword, jwtSecret, ...safeInst } = inst;
        return {
          ...safeInst,
          status: entry?.startingPromise ? 'Waking' : running ? 'Running' : 'Hibernated',
          url: `${proto}://${inst.slug}.${INSTANCE_DOMAIN}${portSuffix}/_/`,
          apiUrl: `${proto}://${inst.slug}.${INSTANCE_DOMAIN}${portSuffix}/api/`,
          logs: entry?.logs || [],
        };
      });
      return sendJson(res, 200, enriched);
    }

    if (pathname === '/api/cloud/instances' && req.method === 'POST') {
      const body = await parseBody(req);
      const slugVal = String(body.slug || '').trim().toLowerCase();
      if (!isValidSlug(slugVal)) {
        return sendJson(res, 400, {
          error: 'Slug must be 3-32 lowercase letters, numbers, or hyphens.',
        });
      }
      const reg = readRegistry();
      if (reg.instances.some((i) => i.slug === slugVal)) {
        return sendJson(res, 409, { error: `Instance "${slugVal}" already exists` });
      }
      const { httpPort, pgPort } = allocatePorts(reg);
      const adminEmail = String(body.adminEmail || '').trim();
      const adminPassword = String(body.adminPassword || '');
      if (adminEmail && adminPassword.length < 8) {
        return sendJson(res, 400, {
          error: 'Admin password must be at least 8 characters.',
        });
      }
      const instance = {
        id: `inst-${Date.now().toString(36)}`,
        slug: slugVal,
        name: String(body.name || slugVal).trim(),
        httpPort,
        pgPort,
        idleTimeoutSec: Number(body.idleTimeoutSec ?? 300),
        adminEmail: adminEmail || undefined,
        jwtSecret: crypto.randomBytes(32).toString('hex'),
        createdAt: new Date().toISOString(),
      };
      reg.instances.unshift(instance);
      writeRegistry(reg);

      if (body.autoStart !== false) {
        await startInstance(
          instance,
          reg,
          adminEmail ? { email: adminEmail, password: adminPassword } : null
        );
      } else if (adminEmail) {
        const instDataDir = path.join(INSTANCES_DIR, instance.slug, 'pg_data');
        fs.mkdirSync(instDataDir, { recursive: true });
        const upsertArgs = ['superuser', 'upsert', adminEmail, adminPassword];
        if (PG_BASE_URL) {
          upsertArgs.push('--database-url', ensureTenantDatabase(instance, reg));
        } else if (SHARED_PG_URL) {
          upsertArgs.push('--database-url', SHARED_PG_URL);
        } else {
          upsertArgs.push('--data-dir', instDataDir, '--pg-port', String(instance.pgPort));
        }
        execFileSync(PGPOCKET_BIN, upsertArgs, { stdio: 'pipe' });
      }
      const { dbPassword: _dbp, jwtSecret: _js, ...safeInstance } = instance;
      return sendJson(res, 201, safeInstance);
    }

    if (pathname.startsWith('/api/cloud/instances/') && req.method === 'POST') {
      const parts = pathname.split('/');
      const targetSlug = parts[4];
      const action = parts[5];
      const reg = readRegistry();
      const inst = reg.instances.find((i) => i.slug === targetSlug);
      if (!inst) return sendJson(res, 404, { error: 'Instance not found' });

      if (action === 'start') {
        await startInstance(inst, reg);
        return sendJson(res, 200, { status: 'Running' });
      }
      if (action === 'hibernate') {
        stopInstance(inst.slug);
        return sendJson(res, 200, { status: 'Hibernated' });
      }
      if (action === 'admin') {
        const body = await parseBody(req);
        const email = String(body.email || '').trim();
        const password = String(body.password || '');
        if (!email || !email.includes('@')) {
          return sendJson(res, 400, { error: 'Valid admin email is required.' });
        }
        if (password.length < 8) {
          return sendJson(res, 400, { error: 'Password must be at least 8 characters.' });
        }
        inst.adminEmail = email;
        delete inst.adminPassword;
        writeRegistry(reg);

        const instDataDir = path.join(INSTANCES_DIR, inst.slug, 'pg_data');
        fs.mkdirSync(instDataDir, { recursive: true });
        const upsertArgs = ['superuser', 'upsert', email, password];
        if (PG_BASE_URL) {
          upsertArgs.push('--database-url', ensureTenantDatabase(inst, reg));
        } else if (SHARED_PG_URL) {
          upsertArgs.push('--database-url', SHARED_PG_URL);
        } else {
          upsertArgs.push('--data-dir', instDataDir, '--pg-port', String(inst.pgPort));
        }
        execFileSync(PGPOCKET_BIN, upsertArgs, { stdio: 'pipe' });
        pushLog(inst.slug, `Updated admin credentials for ${email}`);
        return sendJson(res, 200, { updated: true, adminEmail: email });
      }
    }

    if (pathname.startsWith('/api/cloud/instances/') && req.method === 'DELETE') {
      const targetSlug = pathname.split('/')[4];
      const reg = readRegistry();
      const idx = reg.instances.findIndex((i) => i.slug === targetSlug);
      if (idx === -1) return sendJson(res, 404, { error: 'Instance not found' });

      stopInstance(targetSlug);
      dropTenantDatabase(targetSlug);
      reg.instances.splice(idx, 1);
      writeRegistry(reg);
      const instFolder = path.join(INSTANCES_DIR, targetSlug);
      if (fs.existsSync(instFolder)) {
        fs.rmSync(instFolder, { recursive: true, force: true });
      }
      return sendJson(res, 200, { deleted: true });
    }

    sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    sendJson(res, 500, { error: err.message || 'Internal error' });
  }
});

function shutdown() {
  for (const slug of runtimeProcs.keys()) {
    stopInstance(slug);
  }
  process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

server.listen(PORT, '0.0.0.0', () => {
  console.log(`PgPocket Cloud Mothership & Edge Proxy running at http://localhost:${PORT}`);
});
