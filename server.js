// FCG Deck Builder web server + private Discord webhook relay.
// Set DISCORD_WEBHOOK_URL in Render's Environment settings. Never put it in index.html.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const PORT = Number(process.env.PORT || 3000);
const WEBHOOK_URL = process.env.DISCORD_WEBHOOK_URL;
const ROOT = __dirname;
const rateLimits = new Map();
const MAX_BODY_BYTES = 8 * 1024;
const WINDOW_MS = 10 * 60 * 1000;
const MAX_REQUESTS_PER_WINDOW = 5;

const mimeTypes = {
  '.html': 'text/html; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon'
};

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(JSON.stringify(data));
}

function isRateLimited(ip) {
  const now = Date.now();
  const previous = rateLimits.get(ip) || [];
  const recent = previous.filter(time => now - time < WINDOW_MS);
  if (recent.length >= MAX_REQUESTS_PER_WINDOW) {
    rateLimits.set(ip, recent);
    return true;
  }
  recent.push(now);
  rateLimits.set(ip, recent);
  return false;
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', chunk => {
      raw += chunk;
      if (Buffer.byteLength(raw) > MAX_BODY_BYTES) {
        reject(new Error('Request is too large.'));
        req.destroy();
      }
    });
    req.on('end', () => {
      try { resolve(JSON.parse(raw || '{}')); }
      catch { reject(new Error('Invalid JSON request.')); }
    });
    req.on('error', reject);
  });
}

async function handleRequest(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);

  if (url.pathname === '/api/requests' && req.method === 'POST') {
    if (!WEBHOOK_URL) return sendJson(res, 503, { error: 'The request form is not configured yet.' });
    const origin = req.headers.origin;
    if (origin && origin !== `https://${req.headers.host}` && origin !== `http://${req.headers.host}`) {
      return sendJson(res, 403, { error: 'Request origin not allowed.' });
    }
    const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown').toString().split(',')[0].trim();
    if (isRateLimited(ip)) return sendJson(res, 429, { error: 'Too many requests. Please wait a little before trying again.' });

    let data;
    try { data = await readJson(req); }
    catch (error) { return sendJson(res, 400, { error: error.message }); }

    const subject = typeof data.subject === 'string' ? data.subject.trim() : '';
    const body = typeof data.body === 'string' ? data.body.trim() : '';
    if (!subject || !body) return sendJson(res, 400, { error: 'Both subject and body are required.' });
    if (subject.length > 150 || body.length > 4000) return sendJson(res, 400, { error: 'Subject or body is too long.' });

    // Use Discord embeds so user text cannot create @everyone/@here pings.
    const payload = {
      username: 'FCG Website Requests',
      embeds: [{
        title: subject,
        description: body,
        color: 0xC62828,
        footer: { text: 'Fredbear’s Card Gallery • Website edit request' },
        timestamp: new Date().toISOString()
      }],
      allowed_mentions: { parse: [] }
    };

    try {
      const discordResponse = await fetch(WEBHOOK_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(10000)
      });
      if (!discordResponse.ok) {
        const detail = await discordResponse.text().catch(() => '');
        console.error('Discord webhook returned', discordResponse.status, detail.slice(0, 300));
        return sendJson(res, 502, { error: 'Discord could not accept the request. Please try again later.' });
      }
      return sendJson(res, 200, { ok: true });
    } catch (error) {
      console.error('Discord webhook request failed:', error.message);
      return sendJson(res, 502, { error: 'Could not reach Discord. Please try again later.' });
    }
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    return sendJson(res, 405, { error: 'Method not allowed.' });
  }

  let pathname = decodeURIComponent(url.pathname);
  if (pathname === '/') pathname = '/index.html';
  const filePath = path.resolve(ROOT, `.${pathname}`);
  if (!filePath.startsWith(ROOT + path.sep) && filePath !== path.join(ROOT, 'index.html')) {
    return sendJson(res, 403, { error: 'Forbidden.' });
  }

  fs.stat(filePath, (statError, stat) => {
    if (statError || !stat.isFile()) return sendJson(res, 404, { error: 'Not found.' });
    res.writeHead(200, {
      'Content-Type': mimeTypes[path.extname(filePath).toLowerCase()] || 'application/octet-stream',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'strict-origin-when-cross-origin'
    });
    if (req.method === 'HEAD') return res.end();
    fs.createReadStream(filePath).pipe(res);
  });
}

http.createServer((req, res) => {
  handleRequest(req, res).catch(error => {
    console.error('Server error:', error);
    if (!res.headersSent) sendJson(res, 500, { error: 'Internal server error.' });
    else res.end();
  });
}).listen(PORT, () => {
  console.log(`FCG Deck Builder server listening on port ${PORT}`);
  if (!WEBHOOK_URL) console.warn('DISCORD_WEBHOOK_URL is not set; edit requests will be disabled.');
});
