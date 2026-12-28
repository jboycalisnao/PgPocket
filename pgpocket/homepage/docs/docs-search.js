(function () {
  const DOCS_INDEX = [
    {
      title: 'Introduction & Releases',
      group: 'Getting Started',
      url: './introduction.html',
      desc: 'Overview of PgPocket, PostgreSQL-backed BaaS in Rust, and binary releases.',
      keywords: 'intro introduction releases download binary postgresql rust pocketbase v0.1.0',
    },
    {
      title: 'How to use PgPocket',
      group: 'Getting Started',
      url: './how-to-use.html',
      desc: 'Start the server, open the Admin UI, create collections, and connect your app.',
      keywords: 'quickstart setup admin ui serve localhost 8090 dev-ui start',
    },
    {
      title: 'Collections & Schema',
      group: 'Getting Started',
      url: './collections.html',
      desc: 'Base, Auth, and View collections, field types, relations, and Schema Overview.',
      keywords: 'collections schema fields relation file date json bool number text view',
    },
    {
      title: 'API Rules & Filters',
      group: 'Getting Started',
      url: './api-rules.html',
      desc: 'Row-level access rules (@request.auth.id, @request.body) and filter syntax.',
      keywords: 'rules rls permissions filter list view create update delete @request.auth',
    },
    {
      title: 'Auth, JWT & RBAC',
      group: 'Getting Started',
      url: './authentication.html',
      desc: 'Password auth, JWT tokens, token revocation (token_version), and role protection.',
      keywords: 'auth jwt rbac login register password argon2 token_version auth-refresh auth-revoke',
    },
    {
      title: 'Secret API Keys',
      group: 'Getting Started',
      url: './api-keys.html',
      desc: 'Server-to-server pgp_sk_... keys via x-api-key header for backend scripts.',
      keywords: 'api keys secret key pgp_sk x-api-key server backend',
    },
    {
      title: 'OAuth2 Providers',
      group: 'Getting Started',
      url: './oauth2.html',
      desc: 'Configure Google, GitHub, Discord, or custom OAuth2 login providers.',
      keywords: 'oauth2 google github discord provider redirect callback auth-with-oauth2',
    },
    {
      title: 'Files & S3 / R2',
      group: 'Getting Started',
      url: './storage.html',
      desc: 'Upload and serve files locally or via S3 / Cloudflare R2 buckets.',
      keywords: 'files storage s3 r2 cloudflare bucket upload multipart download',
    },
    {
      title: 'Sending Emails (SMTP)',
      group: 'Getting Started',
      url: './mail.html',
      desc: 'Configure SMTP mail settings, verification, password reset, and login alerts.',
      keywords: 'mail email smtp verification password reset login alert test-email',
    },
    {
      title: 'Backups & Restore',
      group: 'Getting Started',
      url: './backups.html',
      desc: 'Create .zip snapshots, upload & restore backups, and store backups in S3/R2.',
      keywords: 'backups restore zip s3 r2 snapshot download',
    },
    {
      title: 'Realtime SSE',
      group: 'Getting Started',
      url: './realtime.html',
      desc: 'Subscribe to live collection record changes over Server-Sent Events (SSE).',
      keywords: 'realtime sse subscribe events listen notify stream',
    },
    {
      title: 'Going to Production',
      group: 'Getting Started',
      url: './production.html',
      desc: 'Deploy PgPocket with external PostgreSQL, TLS reverse proxy, and rate limits.',
      keywords: 'production deploy reverse proxy nginx caddy docker postgresql rate limit',
    },
    {
      title: 'pgpocket SDK (JS/TS)',
      group: 'SDK & Web API',
      url: './js-sdk.html',
      desc: 'Official npm package pgpocket (pg = new PgPocket(...)) for browser and Node.',
      keywords: 'js sdk javascript typescript npm pgpocket pg collection authWithPassword',
    },
    {
      title: 'REST API Reference',
      group: 'SDK & Web API',
      url: './rest-api.html',
      desc: 'HTTP endpoints for records, auth, admins, collections, files, and settings.',
      keywords: 'rest api http endpoints crud records collections admins health',
    },
    {
      title: 'Batch API',
      group: 'SDK & Web API',
      url: './batch.html',
      desc: 'Execute multiple create, update, upsert, and delete operations in one request.',
      keywords: 'batch transactional bulk create update delete api/batch',
    },
    {
      title: 'SQL Console & Logs',
      group: 'SDK & Web API',
      url: './sql-console.html',
      desc: 'Run PostgreSQL queries in the Admin UI SQL Console and inspect API logs.',
      keywords: 'sql console postgres query history logs _pgpocket_logs',
    },
    {
      title: 'Extend with Rust — Overview',
      group: 'Extend with Rust',
      url: './extend-overview.html',
      desc: 'Extend PgPocket by adding Rust handlers and middleware directly in src/.',
      keywords: 'extend rust overview custom axum cargo',
    },
    {
      title: 'Extend with Rust — Routing',
      group: 'Extend with Rust',
      url: './extend-routing.html',
      desc: 'Register custom Axum HTTP routes and access AppState.',
      keywords: 'extend rust routing axum routes.rs AppState',
    },
    {
      title: 'Extend with Rust — Database',
      group: 'Extend with Rust',
      url: './extend-database.html',
      desc: 'Query PostgreSQL directly using state.pool (sqlx::PgPool).',
      keywords: 'extend rust database sqlx PgPool query transaction',
    },
    {
      title: 'Crons (Scheduled Jobs)',
      group: 'Extend with Rust',
      url: './crons.html',
      desc: 'Dynamic SQL & Webhook crons without rebuilding, plus built-in UTC system jobs.',
      keywords: 'crons scheduled jobs utc sql webhook run now _pgpocket_crons',
    },
    {
      title: 'CLI Flags & Environment Variables',
      group: 'Extend with Rust',
      url: './cli.html',
      desc: 'All pgpocket serve & superuser CLI flags and PGPOCKET_* env vars.',
      keywords: 'cli flags env environment variables serve superuser database-url dev-ui',
    },
  ];

  const wrap = document.getElementById('docsSearchWrap');
  if (!wrap) return;

  wrap.innerHTML = `
    <div class="docs-search-box">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="color:var(--text-muted); flex-shrink:0;"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
      <input type="search" class="docs-search-input" id="docsSearchInput" placeholder="Search docs..." autocomplete="off" aria-label="Search documentation" />
      <span class="docs-search-kbd">Ctrl K</span>
    </div>
    <div class="docs-search-results" id="docsSearchResults" role="listbox"></div>
  `;

  const input = document.getElementById('docsSearchInput');
  const resultsEl = document.getElementById('docsSearchResults');
  let activeIdx = -1;
  let currentMatches = [];

  function esc(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function renderResults(q) {
    const query = q.trim().toLowerCase();
    if (!query) {
      currentMatches = [];
      activeIdx = -1;
      resultsEl.classList.remove('open');
      resultsEl.innerHTML = '';
      return;
    }

    const terms = query.split(/\s+/).filter(Boolean);
    currentMatches = DOCS_INDEX
      .map((item) => {
        const titleL = item.title.toLowerCase();
        const descL = item.desc.toLowerCase();
        const kwL = item.keywords.toLowerCase();
        const grpL = item.group.toLowerCase();
        const haystack = `${titleL} ${grpL} ${kwL} ${descL}`;
        if (!terms.every((t) => haystack.includes(t))) return null;
        let score = 0;
        for (const t of terms) {
          if (titleL.includes(t)) score += 10;
          if (kwL.includes(t)) score += 4;
          if (descL.includes(t)) score += 2;
        }
        return { item, score };
      })
      .filter(Boolean)
      .sort((a, b) => b.score - a.score)
      .slice(0, 8)
      .map((x) => x.item);

    activeIdx = currentMatches.length > 0 ? 0 : -1;
    if (currentMatches.length === 0) {
      resultsEl.innerHTML = `<div class="docs-search-empty">No matching docs for "${esc(q.trim())}"</div>`;
      resultsEl.classList.add('open');
      return;
    }

    resultsEl.innerHTML = currentMatches
      .map(
        (m, idx) => `
        <a href="${esc(m.url)}" class="docs-search-item ${idx === activeIdx ? 'active' : ''}" data-idx="${idx}">
          <div class="docs-search-item-title">
            <span>${esc(m.title)}</span>
            <span class="docs-search-item-group">${esc(m.group)}</span>
          </div>
          <div class="docs-search-item-desc">${esc(m.desc)}</div>
        </a>
      `
      )
      .join('');
    resultsEl.classList.add('open');
  }

  function updateActiveItem() {
    const items = resultsEl.querySelectorAll('.docs-search-item');
    items.forEach((el, idx) => {
      el.classList.toggle('active', idx === activeIdx);
    });
  }

  input.addEventListener('input', (e) => renderResults(e.target.value));
  input.addEventListener('focus', () => {
    if (input.value.trim()) renderResults(input.value);
  });

  input.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      resultsEl.classList.remove('open');
      input.blur();
      return;
    }
    if (!currentMatches.length) return;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      activeIdx = (activeIdx + 1) % currentMatches.length;
      updateActiveItem();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      activeIdx = (activeIdx - 1 + currentMatches.length) % currentMatches.length;
      updateActiveItem();
    } else if (e.key === 'Enter' && activeIdx >= 0 && currentMatches[activeIdx]) {
      e.preventDefault();
      window.location.href = currentMatches[activeIdx].url;
    }
  });

  document.addEventListener('click', (e) => {
    if (!wrap.contains(e.target)) {
      resultsEl.classList.remove('open');
    }
  });

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      input.focus();
      input.select();
    } else if (
      e.key === '/' &&
      !['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName)
    ) {
      e.preventDefault();
      input.focus();
    }
  });
})();
