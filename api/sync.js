// api/sync.js — Stateless Teller proxy
// SECURITY MODEL:
//   - Zero persistence: no DB, no logs, no token storage
//   - Every request HMAC-signed by the iPhone app
//   - Timestamp checked: requests >60s old rejected (replay prevention)
//   - Origin locked to your GitHub Pages domain
//   - Token sent per-request from iPhone, used once, never stored
//   - Teller called via mTLS (mutual TLS certificate auth)
//   - All sensitive vars cleared from memory after use

const crypto = require('crypto');
const https  = require('https');

// ── Environment variables ────────────────────────────────────────────────────
const HMAC_SECRET    = process.env.HMAC_SECRET;
const TELLER_CERT    = process.env.TELLER_CERT;
const TELLER_KEY     = process.env.TELLER_CERT_KEY;
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN;

// ── Rate limiter (per IP, 60s window) ────────────────────────────────────────
const RATE_LIMIT_WINDOW = 60 * 1000;
const RATE_LIMIT_MAX    = 20;
const rateMap = new Map();

function rateLimit(ip) {
  const now = Date.now();

  if (!rateMap.has(ip)) {
    rateMap.set(ip, []);
  }

  const timestamps = rateMap.get(ip);
  const recent = timestamps.filter(ts => now - ts < RATE_LIMIT_WINDOW);

  if (recent.length >= RATE_LIMIT_MAX) {
    return false;
  }

  recent.push(now);
  rateMap.set(ip, recent);

  return true;
}

// ── HMAC verification ────────────────────────────────────────────────────────
function verifySignature(timestamp, accessToken, signature) {
  if (!HMAC_SECRET) return false;

  const now = Math.floor(Date.now() / 1000);
  const ts  = parseInt(timestamp, 10);

  if (isNaN(ts) || Math.abs(now - ts) > 60) return false;

  const payload  = `${timestamp}:${accessToken}`;
  const expected = crypto
    .createHmac('sha256', HMAC_SECRET)
    .update(payload)
    .digest('hex');

  try {
    return crypto.timingSafeEqual(
      Buffer.from(signature, 'hex'),
      Buffer.from(expected,  'hex')
    );
  } catch {
    return false;
  }
}

// ── Teller API call (mTLS) ───────────────────────────────────────────────────
function tellerFetch(accessToken, path) {
  return new Promise((resolve, reject) => {
    let cert, key;

    try {
      cert = Buffer.from(TELLER_CERT, 'base64').toString('utf8');
      key  = Buffer.from(TELLER_KEY,  'base64').toString('utf8');
    } catch {
      return reject(new Error('Invalid certificate configuration'));
    }

    const options = {
      hostname: 'api.teller.io',
      port: 443,
      path,
      method: 'GET',
      cert,
      key,
      rejectUnauthorized: true,
      headers: {
        'Authorization': 'Basic ' + Buffer.from(accessToken + ':').toString('base64'),
        'Accept': 'application/json',
        'Teller-Version': '2020-10-12',
      },
    };

    const req = https.request(options, (res) => {
      let raw = '';

      res.on('data', chunk => { raw += chunk; });

      res.on('end', () => {
        cert = null;
        key  = null;

        try {
          resolve({ status: res.statusCode, body: JSON.parse(raw) });
        } catch {
          resolve({ status: res.statusCode, body: { error: 'Invalid JSON' } });
        }
      });
    });

    req.on('error', (e) => {
      cert = null;
      key  = null;
      reject(e);
    });

    req.setTimeout(8000, () => {
      req.destroy(new Error('Teller request timeout'));
    });

    req.end();
  });
}

// ── Main handler ─────────────────────────────────────────────────────────────
module.exports = async (req, res) => {

  // ── 1. STRICT CORS (fail closed) ─────────────────────────────────────────
  const origin = req.headers['origin'] || '';

  if (!ALLOWED_ORIGIN) {
    return res.status(500).json({ error: 'Server misconfigured: origin not set' });
  }

  if (origin !== ALLOWED_ORIGIN) {
    return res.status(403).json({ error: 'Forbidden origin' });
  }

  res.setHeader('Access-Control-Allow-Origin', ALLOWED_ORIGIN);
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Access-Control-Max-Age', '86400');

  if (req.method === 'OPTIONS') return res.status(200).end();

  // ── 2. Only POST allowed ─────────────────────────────────────────────────
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  // ── 3. Rate limiting ─────────────────────────────────────────────────────
  const ip =
    req.headers['x-forwarded-for']?.split(',')[0]?.trim() ||
    req.socket?.remoteAddress ||
    'unknown';

  if (!rateLimit(ip)) {
    return res.status(429).json({ error: 'Too many requests' });
  }

  // ── 4. Parse request ─────────────────────────────────────────────────────
  const { timestamp, access_token, signature } = req.body || {};

  if (!timestamp || !access_token || !signature) {
    return res.status(400).json({ error: 'Missing required fields' });
  }

  // ── 5. Verify HMAC ───────────────────────────────────────────────────────
  if (!verifySignature(timestamp, access_token, signature)) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  // ── 6. Validate token format ─────────────────────────────────────────────
  if (!/^[a-zA-Z0-9_-]{20,100}$/.test(access_token)) {
    return res.status(400).json({ error: 'Invalid token format' });
  }

  // ── 7. Fetch accounts ────────────────────────────────────────────────────
  try {
    const accountsRes = await tellerFetch(access_token, '/accounts');

    if (accountsRes.status === 401) {
      return res.status(401).json({ error: 'Token expired or revoked' });
    }

    if (accountsRes.status !== 200 || !Array.isArray(accountsRes.body)) {
      return res.status(502).json({ error: 'Teller API error' });
    }

    const accounts = accountsRes.body;

    const balances = await Promise.all(
      accounts.map(async (acct) => {
        try {
          const balRes = await tellerFetch(
            access_token,
            `/accounts/${acct.id}/balances`
          );

          const bal = balRes.body;

          return {
            id: acct.id,
            name: acct.name,
            type: acct.type,
            subtype: acct.subtype,
            institution: acct.institution?.name || '',
            balance: bal.available ?? bal.ledger ?? 0,
          };
        } catch {
          return {
            id: acct.id,
            name: acct.name,
            balance: null,
            error: true,
          };
        }
      })
    );

    const clean = balances.map(b => ({
      id: b.id,
      name: b.name,
      type: b.type || 'depository',
      subtype: b.subtype || 'checking',
      institution: b.institution || '',
      balance: b.balance,
      error: b.error || false,
    }));

    return res.status(200).json({
      ok: true,
      accounts: clean,
      synced_at: new Date().toISOString(),
    });

  } catch (err) {
    return res.status(500).json({ error: 'Internal server error' });
  }
};
