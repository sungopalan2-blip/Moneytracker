// api/ibkr-sync.js — Read-only IBKR Flex Query proxy
// Returns only the first EquitySummaryByReportDateInBase `total` value.
// Does not return account identifiers, cash, positions, or other report fields.

const crypto = require('crypto');

const HMAC_SECRET = process.env.HMAC_SECRET;
const IBKR_FLEX_TOKEN = process.env.IBKR_FLEX_TOKEN;
const IBKR_QUERY_ID = process.env.IBKR_QUERY_ID;
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN;

const RATE_LIMIT_WINDOW = 60 * 1000;
const RATE_LIMIT_MAX = 10;
const rateMap = new Map();

function rateLimit(ip) {
  const now = Date.now();
  const recent = (rateMap.get(ip) || []).filter(ts => now - ts < RATE_LIMIT_WINDOW);
  if (recent.length >= RATE_LIMIT_MAX) return false;
  recent.push(now);
  rateMap.set(ip, recent);
  return true;
}

function verifySignature(timestamp, signature) {
  if (!HMAC_SECRET || !/^\d{10}$/.test(String(timestamp || '')) || !/^[a-f0-9]{64}$/i.test(String(signature || ''))) return false;
  const ts = Number(timestamp);
  if (Math.abs(Math.floor(Date.now() / 1000) - ts) > 60) return false;
  const expected = crypto.createHmac('sha256', HMAC_SECRET).update(`${timestamp}:ibkr`).digest();
  const supplied = Buffer.from(signature, 'hex');
  return supplied.length === expected.length && crypto.timingSafeEqual(supplied, expected);
}

function xmlAttr(xml, tag, attr) {
  const escaped = tag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const tagMatch = xml.match(new RegExp(`<${escaped}\\b([^>]*)\\/?\\s*>`, 'i'));
  if (!tagMatch) return null;
  const attrEscaped = attr.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const attrMatch = tagMatch[1].match(new RegExp(`\\b${attrEscaped}\\s*=\\s*["']([^"']+)["']`, 'i'));
  return attrMatch ? attrMatch[1] : null;
}

function extractFirstNavTotal(xml) {
  const section = xml.match(/<EquitySummaryInBase\b[^>]*>([\s\S]*?)<\/EquitySummaryInBase>/i);
  if (!section) throw new Error('Flex report does not contain EquitySummaryInBase');
  const row = section[1].match(/<EquitySummaryByReportDateInBase\b([^>]*)\/?\s*>/i);
  if (!row) throw new Error('Flex report does not contain EquitySummaryByReportDateInBase');
  const match = row[1].match(/\btotal\s*=\s*["'](-?\d+(?:\.\d+)?)["']/i);
  if (!match) throw new Error('Flex NAV total is missing or invalid');
  const value = Number(match[1]);
  if (!Number.isFinite(value) || value < 0) throw new Error('Flex NAV total is invalid');
  return value;
}

async function ibkrGet(url) {
  const response = await fetch(url, { method: 'GET', signal: AbortSignal.timeout(15000) });
  const body = await response.text();
  if (!response.ok) throw new Error(`IBKR returned HTTP ${response.status}`);
  return body;
}

function parseIbkrError(xml) {
  const code = xmlAttr(xml, 'Status', 'code');
  const message = xml.match(/<ErrorMessage>([\s\S]*?)<\/ErrorMessage>/i)?.[1]?.trim();
  return { code, message };
}

async function fetchFlexReport() {
  const base = 'https://www.interactivebrokers.com/AccountManagement/FlexWebService';
  const sendUrl = new URL(`${base}/SendRequest`);
  sendUrl.searchParams.set('t', IBKR_FLEX_TOKEN);
  sendUrl.searchParams.set('q', IBKR_QUERY_ID);
  sendUrl.searchParams.set('v', '3');

  const sendXml = await ibkrGet(sendUrl);
  const referenceCode = xmlAttr(sendXml, 'ReferenceCode', '');
  const refMatch = sendXml.match(/<ReferenceCode>\s*([^<]+)\s*<\/ReferenceCode>/i);
  const reference = refMatch?.[1]?.trim() || referenceCode;
  if (!reference) {
    const err = parseIbkrError(sendXml);
    throw new Error(err.message || 'IBKR did not return a Flex reference code');
  }

  const statementUrl = new URL(`${base}/GetStatement`);
  statementUrl.searchParams.set('q', reference);
  statementUrl.searchParams.set('t', IBKR_FLEX_TOKEN);
  statementUrl.searchParams.set('v', '3');

  // IBKR requires a short pause after SendRequest before GetStatement.
  await new Promise(resolve => setTimeout(resolve, 1100));
  for (let attempt = 0; attempt < 5; attempt++) {
    const report = await ibkrGet(statementUrl);
    if (/<FlexQueryResponse\b/i.test(report)) return report;
    const err = parseIbkrError(report);
    if (err.code === '1019' || /generation in progress/i.test(err.message || report)) {
      await new Promise(resolve => setTimeout(resolve, 1500));
      continue;
    }
    throw new Error(err.message || 'IBKR Flex report could not be generated');
  }
  throw new Error('IBKR Flex report is still being generated; try again shortly');
}

module.exports = async (req, res) => {
  const origin = req.headers.origin || '';
  if (!ALLOWED_ORIGIN) return res.status(500).json({ error: 'Server misconfigured: origin not set' });
  if (origin !== ALLOWED_ORIGIN) return res.status(403).json({ error: 'Forbidden origin' });

  res.setHeader('Access-Control-Allow-Origin', ALLOWED_ORIGIN);
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');

  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.socket?.remoteAddress || 'unknown';
  if (!rateLimit(ip)) return res.status(429).json({ error: 'Too many requests' });

  const { timestamp, signature } = req.body || {};
  if (!timestamp || !signature) return res.status(400).json({ error: 'Missing authentication fields' });
  if (!verifySignature(timestamp, signature)) return res.status(401).json({ error: 'Unauthorized' });
  if (!IBKR_FLEX_TOKEN || !IBKR_QUERY_ID) return res.status(500).json({ error: 'IBKR is not configured on the server' });

  try {
    const reportXml = await fetchFlexReport();
    const totalUsd = extractFirstNavTotal(reportXml);
    const date = reportXml.match(/<FlexStatement\b[^>]*\btoDate=["'](\d{8})["']/i)?.[1] || null;
    return res.status(200).json({
      ok: true,
      account_value: totalUsd,
      currency: 'USD',
      report_date: date,
      synced_at: new Date().toISOString(),
      source: 'IBKR Flex Activity Query',
      value_selection: 'first EquitySummaryByReportDateInBase total attribute'
    });
  } catch (error) {
    // Do not return upstream XML, credentials, or account data to the client.
    return res.status(502).json({ error: error.message || 'IBKR sync failed' });
  }
};
