const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawn } = require('child_process');
const { URL } = require('url');

const PORT = Number(process.env.EXAM_PORT || process.env.PORT || 3000);
const HOST = process.env.EXAM_HOST || '0.0.0.0';
const PGPOCKET_URL = (process.env.PGPOCKET_URL || 'http://127.0.0.1:8095').replace(/\/+$/, '');
const pgTarget = new URL(PGPOCKET_URL);

let managedPgPocket = null;

function getLanIps() {
  const ips = [];
  const nets = os.networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name] || []) {
      if (net.family === 'IPv4' && !net.internal) ips.push(net.address);
    }
  }
  return ips;
}

function pgRequest(reqPath, method = 'GET', body = null, token = '') {
  return new Promise((resolve, reject) => {
    const payload = body ? JSON.stringify(body) : null;
    const headers = { 'Content-Type': 'application/json' };
    if (payload) headers['Content-Length'] = Buffer.byteLength(payload);
    if (token) headers.Authorization = `Bearer ${token}`;

    const req = http.request(
      {
        hostname: pgTarget.hostname,
        port: pgTarget.port || 80,
        path: `/api${reqPath}`,
        method,
        headers,
      },
      (res) => {
        let raw = '';
        res.on('data', (chunk) => { raw += chunk; });
        res.on('end', () => {
          let data = {};
          try { data = JSON.parse(raw); } catch {}
          if (res.statusCode >= 200 && res.statusCode < 300) resolve(data);
          else reject(new Error(data.error || `HTTP ${res.statusCode}`));
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function isPgPocketUp() {
  try {
    await pgRequest('/health');
    return true;
  } catch {
    return false;
  }
}

async function ensurePgPocketRunning() {
  if (await isPgPocketUp()) return;

  const exePath = path.join(__dirname, '..', 'pgpocket', 'dist', 'pgpocket.exe');
  if (!fs.existsSync(exePath)) {
    throw new Error(`PgPocket is not running at ${PGPOCKET_URL} and ${exePath} was not found.`);
  }

  const dataDir = path.join(__dirname, 'exam_pg_data');
  const runtimeSrc = path.join(__dirname, '..', 'pgpocket', 'pg_data', 'runtime');
  const runtimeDst = path.join(dataDir, 'runtime');
  fs.mkdirSync(dataDir, { recursive: true });
  if (!fs.existsSync(runtimeDst) && fs.existsSync(runtimeSrc)) {
    fs.cpSync(runtimeSrc, runtimeDst, { recursive: true });
  }

  console.log(`Starting local PgPocket instance at ${PGPOCKET_URL}...`);
  managedPgPocket = spawn(
    exePath,
    ['serve', '--http', pgTarget.host, '--data-dir', dataDir, '--pg-port', String(process.env.PGPOCKET_PG_PORT || 5435)],
    { stdio: 'ignore' }
  );

  for (let i = 0; i < 60; i++) {
    if (await isPgPocketUp()) return;
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error('Timed out waiting for PgPocket to become healthy.');
}

async function bootstrapExamCollections() {
  let token = '';
  const email = (process.env.PGPOCKET_ADMIN_EMAIL || '').trim();
  const password = process.env.PGPOCKET_ADMIN_PASSWORD || '';
  if (email && password) {
    try {
      const auth = await pgRequest('/admins/auth-with-password', 'POST', { email, password });
      token = auth.token || '';
    } catch {}
  }

  const cols = await pgRequest('/collections', 'GET', null, token);
  const needed = [
    {
      name: 'exams',
      schema: [
        { name: 'title', type: 'text', required: true },
        { name: 'status', type: 'text', required: true },
        { name: 'duration_min', type: 'number', required: true },
      ],
    },
    {
      name: 'exam_questions',
      schema: [
        { name: 'exam_id', type: 'text', required: true },
        { name: 'prompt', type: 'text', required: true },
        { name: 'option_a', type: 'text', required: true },
        { name: 'option_b', type: 'text', required: true },
        { name: 'option_c', type: 'text', required: true },
        { name: 'option_d', type: 'text', required: true },
        { name: 'correct', type: 'text', required: true },
      ],
    },
    {
      name: 'exam_submissions',
      schema: [
        { name: 'exam_id', type: 'text', required: true },
        { name: 'student_name', type: 'text', required: true },
        { name: 'student_id', type: 'text', required: true },
        { name: 'score', type: 'number', required: true },
        { name: 'total', type: 'number', required: true },
      ],
    },
  ];

  for (const def of needed) {
    if (!cols.some((c) => c.name === def.name)) {
      await pgRequest(
        '/collections',
        'POST',
        {
          name: def.name,
          collection_type: 'base',
          schema: def.schema,
          list_rule: '',
          view_rule: '',
          create_rule: '',
          update_rule: '',
          delete_rule: '',
        },
        token
      );
      console.log(`  Created collection: ${def.name}`);
    }
  }

  const existingExams = await pgRequest('/collections/exams/records?page=1&perPage=1', 'GET', null, token);
  if (!existingExams.items || existingExams.items.length === 0) {
    await pgRequest(
      '/collections/exams/records',
      'POST',
      { title: 'Midterm Examination', status: 'draft', duration_min: 15 },
      token
    );
  }
}

const STATIC_FILES = {
  '/': 'index.html',
  '/index.html': 'index.html',
  '/proctor': 'proctor.html',
  '/proctor.html': 'proctor.html',
  '/student': 'student.html',
  '/student.html': 'student.html',
};

function proxyToPgPocket(req, res) {
  const proxyReq = http.request(
    {
      hostname: pgTarget.hostname,
      port: pgTarget.port || 80,
      path: req.url,
      method: req.method,
      headers: { ...req.headers, host: pgTarget.host },
    },
    (proxyRes) => {
      res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
      proxyRes.pipe(res, { end: true });
    }
  );
  proxyReq.on('error', (err) => {
    if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: `Cannot reach PgPocket at ${PGPOCKET_URL}: ${err.message}` }));
  });
  req.pipe(proxyReq, { end: true });
}

const server = http.createServer((req, res) => {
  const reqPath = (req.url || '/').split('?')[0];
  if (reqPath.startsWith('/api/')) return proxyToPgPocket(req, res);

  if (reqPath === '/local-info') {
    const ips = getLanIps();
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      port: PORT,
      pgpocketUrl: PGPOCKET_URL,
      lanUrls: ips.map((ip) => `http://${ip}:${PORT}/student.html`),
      proctorUrl: `http://127.0.0.1:${PORT}/proctor.html`,
    }));
    return;
  }

  const file = STATIC_FILES[reqPath];
  if (file) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    fs.createReadStream(path.join(__dirname, file)).pipe(res);
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not found');
});

async function main() {
  await ensurePgPocketRunning();
  await bootstrapExamCollections();

  server.listen(PORT, HOST, () => {
    const ips = getLanIps();
    console.log('PgPocket LAN Examination Server ready (auto-configured)');
    console.log(`  Proctor Console : http://127.0.0.1:${PORT}/proctor.html`);
    console.log(`  Student Portal  : http://127.0.0.1:${PORT}/student.html`);
    for (const ip of ips) {
      console.log(`  LAN Student URL : http://${ip}:${PORT}/student.html`);
    }
    console.log(`  PgPocket Backend: ${PGPOCKET_URL}`);
  });
}

function shutdown() {
  if (managedPgPocket && !managedPgPocket.killed) managedPgPocket.kill();
  process.exit(0);
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

main().catch((err) => {
  console.error('Startup failed:', err.message);
  shutdown();
});
