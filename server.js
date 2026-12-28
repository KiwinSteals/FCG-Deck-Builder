'use strict';

// FCG Deck Builder web server + private Discord webhook relay.
// Required Render environment variables:
//   DISCORD_WEBHOOK_URL = private Discord webhook URL
//   ALLOWED_ORIGINS = exact public site origin(s), comma-separated
// Optional:
//   TRUST_CF_CONNECTING_IP = true when running as a public Render Web Service
//   TRUST_PROXY_HOPS = trusted X-Forwarded-For hops for another verified proxy setup (default: 0)
// Never put secrets or this server file in the public images/site folder.

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');

const PORT = Number(process.env.PORT || 3000);
const ROOT = fs.realpathSync(__dirname);
const MAX_BODY_BYTES = 8 * 1024;
const WINDOW_MS = 10 * 60 * 1000;
const MAX_REQUESTS_PER_WINDOW = 5;
const MAX_RATE_LIMIT_KEYS = 10000;
const RATE_LIMIT_CLEANUP_MS = 60 * 1000;

function parseAllowedOrigins(value) {
  const result = new Set();
  for (const item of String(value || '').split(',')) {
    const candidate = item.trim().replace(/\/$/, '');
    if (!candidate) continue;
    try {
      const parsed = new URL(candidate);
      if ((parsed.protocol === 'https:' || parsed.protocol === 'http:') && parsed.origin === candidate) {
        result.add(parsed.origin);
      } else {
        console.warn('Ignoring invalid ALLOWED_ORIGINS entry. Use an origin only, without a path.');
      }
    } catch {
      console.warn('Ignoring invalid ALLOWED_ORIGINS entry.');
    }
  }
  return result;
}

const ALLOWED_ORIGINS = parseAllowedOrigins(process.env.ALLOWED_ORIGINS);
const TRUST_CF_CONNECTING_IP = process.env.TRUST_CF_CONNECTING_IP === 'true';
const TRUST_PROXY_HOPS_RAW = Number(process.env.TRUST_PROXY_HOPS || 0);
const TRUST_PROXY_HOPS = Number.isInteger(TRUST_PROXY_HOPS_RAW)
  && TRUST_PROXY_HOPS_RAW >= 0
  && TRUST_PROXY_HOPS_RAW <= 5
  ? TRUST_PROXY_HOPS_RAW
  : 0;

if (TRUST_PROXY_HOPS_RAW !== TRUST_PROXY_HOPS) {
  console.warn('TRUST_PROXY_HOPS must be an integer from 0 to 5. Falling back to 0 (do not trust X-Forwarded-For).');
}

function getDiscordWebhookUrl() {
  const raw = process.env.DISCORD_WEBHOOK_URL;
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    const validHost = parsed.hostname === 'discord.com' || parsed.hostname === 'discordapp.com';
    const validPath = /^\/api\/webhooks\/\d+\/[A-Za-z0-9._-]+\/?$/.test(parsed.pathname);
    if (parsed.protocol !== 'https:' || !validHost || !validPath || parsed.username || parsed.password || parsed.search || parsed.hash) {
      console.error('DISCORD_WEBHOOK_URL is invalid. The request form will be disabled.');
      return null;
    }
    return parsed.toString();
  } catch {
    console.error('DISCORD_WEBHOOK_URL is invalid. The request form will be disabled.');
    return null;
  }
}

const WEBHOOK_URL = getDiscordWebhookUrl();

// Only explicitly public files may be served from the project root.
// Card artwork is served only from the images/ folder.
const PUBLIC_ROOT_FILES = new Set([
  'index.html',
  'cards.json',
  'service-worker.js',
  'favicon.ico',
  'manifest.json'
]);
const IMAGE_EXTENSIONS = new Set(['.png', '.jpg', '.jpeg', '.webp', '.gif', '.ico']);

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.gif': 'image/gif',
  '.ico': 'image/x-icon'
};

const rateLimits = new Map();

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  // Inline script/style are currently used by index.html. Move them to separate files
  // and remove 'unsafe-inline' from this policy for a stricter CSP in a later update.
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; " +
    "form-action 'self'; img-src 'self' data: https://via.placeholder.com; " +
    "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; " +
    "font-src 'self' data:; connect-src 'self'"
  );
  if (process.env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  }
}

function sendJson(res, status, data, extraHeaders = {}) {
  if (res.writableEnded || res.destroyed) return;
  setSecurityHeaders(res);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(JSON.stringify(data));
}

function isAllowedOrigin(req) {
  const origin = req.headers.origin;
  if (typeof origin !== 'string' || !origin) return false;
  try {
    const parsed = new URL(origin);
    return parsed.origin === origin && ALLOWED_ORIGINS.has(parsed.origin);
  } catch {
    return false;
  }
}

function getClientAddress(req) {
  // On a public Render Web Service, Cloudflare supplies CF-Connecting-IP.
  // Trust it only when explicitly enabled for that deployment.
  if (TRUST_CF_CONNECTING_IP) {
    const candidate = req.headers['cf-connecting-ip'];
    if (typeof candidate === 'string' && net.isIP(candidate)) return candidate;
    return req.socket.remoteAddress || 'unknown';
  }

  // X-Forwarded-For is client-controlled unless a trusted proxy sanitizes/appends it.
  // Set TRUST_PROXY_HOPS only after confirming the proxy chain for your deployment.
  if (TRUST_PROXY_HOPS > 0) {
    const raw = req.headers['x-forwarded-for'];
    const chain = (Array.isArray(raw) ? raw.join(',') : String(raw || ''))
      .split(',')
      .map(value => value.trim())
      .filter(Boolean);
    const candidate = chain[chain.length - TRUST_PROXY_HOPS];
    if (candidate && net.isIP(candidate)) return candidate;
  }
  return req.socket.remoteAddress || 'unknown';
}

function isRateLimited(address) {
  const now = Date.now();
  const previous = rateLimits.get(address) || [];
  const recent = previous.filter(timestamp => now - timestamp < WINDOW_MS);

  if (recent.length >= MAX_REQUESTS_PER_WINDOW) {
    rateLimits.delete(address);
    rateLimits.set(address, recent);
    return true;
  }

  recent.push(now);
  rateLimits.delete(address);
  rateLimits.set(address, recent);

  // Bound memory usage if requests arrive with many distinct source addresses.
  while (rateLimits.size > MAX_RATE_LIMIT_KEYS) {
    const oldestKey = rateLimits.keys().next().value;
    if (oldestKey === undefined) break;
    rateLimits.delete(oldestKey);
  }
  return false;
}

const rateLimitCleanup = setInterval(() => {
  const now = Date.now();
  for (const [address, timestamps] of rateLimits) {
    const recent = timestamps.filter(timestamp => now - timestamp < WINDOW_MS);
    if (recent.length === 0) rateLimits.delete(address);
    else rateLimits.set(address, recent);
  }
}, RATE_LIMIT_CLEANUP_MS);
rateLimitCleanup.unref();

function readJson(req, res) {
  return new Promise((resolve, reject) => {
    let rawChunks = [];
    let totalBytes = 0;
    let settled = false;

    const tooLarge = () => {
      if (settled) return;
      settled = true;
      rawChunks = [];
      sendJson(res, 413, { error: 'Request is too large.' }, { Connection: 'close' });
      // Close the request after the 413 response has been sent.
      res.once('finish', () => req.destroy());
      resolve(null);
    };

    const declaredLength = Number(req.headers['content-length']);
    if (Number.isFinite(declaredLength) && declaredLength > MAX_BODY_BYTES) {
      tooLarge();
      return;
    }

    req.on('data', chunk => {
      if (settled) return;
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        tooLarge();
        return;
      }
      rawChunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      try {
        const raw = Buffer.concat(rawChunks).toString('utf8');
        const data = JSON.parse(raw || '{}');
        if (!data || typeof data !== 'object' || Array.isArray(data)) {
          throw new Error('JSON body must be an object.');
        }
        resolve(data);
      } catch {
        reject(new HttpError(400, 'Invalid JSON request.'));
      }
    });

    req.on('error', error => {
      if (settled) return;
      settled = true;
      reject(error);
    });
  });
}

function getPublicFilePath(pathname) {
  if (pathname.includes('\\') || pathname.includes('\0')) return null;
  let relativePath = pathname.replace(/^\/+/, '');
  if (!relativePath) relativePath = 'index.html';

  const segments = relativePath.split('/');
  if (segments.some(segment => !segment || segment === '.' || segment === '..' || segment.startsWith('.'))) {
    return null;
  }

  const isPublicRootFile = segments.length === 1 && PUBLIC_ROOT_FILES.has(relativePath);
  const isPublicImage = segments.length === 2
    && segments[0] === 'images'
    && IMAGE_EXTENSIONS.has(path.extname(relativePath).toLowerCase());

  if (!isPublicRootFile && !isPublicImage) return null;

  const filePath = path.resolve(ROOT, relativePath);
  if (!filePath.startsWith(ROOT + path.sep)) return null;
  return { filePath, relativePath, isPublicImage };
}

async function serveStatic(req, res, pathname) {
  const publicFile = getPublicFilePath(pathname);
  if (!publicFile) return sendJson(res, 404, { error: 'Not found.' });

  let realPath;
  let stat;
  try {
    realPath = await fs.promises.realpath(publicFile.filePath);
    // Reject symlinks so a public-looking filename cannot expose a private target.
    if (realPath !== publicFile.filePath || !realPath.startsWith(ROOT + path.sep)) {
      return sendJson(res, 404, { error: 'Not found.' });
    }
    if (publicFile.isPublicImage) {
      const imageRoot = path.join(ROOT, 'images') + path.sep;
      if (!realPath.startsWith(imageRoot)) return sendJson(res, 404, { error: 'Not found.' });
    }
    stat = await fs.promises.stat(realPath);
  } catch {
    return sendJson(res, 404, { error: 'Not found.' });
  }

  if (!stat.isFile()) return sendJson(res, 404, { error: 'Not found.' });

  setSecurityHeaders(res);
  res.writeHead(200, {
    'Content-Type': MIME_TYPES[path.extname(realPath).toLowerCase()] || 'application/octet-stream',
    'Content-Length': stat.size,
    'Cache-Control': publicFile.isPublicImage ? 'public, max-age=86400' : 'no-cache'
  });

  if (req.method === 'HEAD') return res.end();

  const stream = fs.createReadStream(realPath);
  stream.on('error', () => {
    if (!res.headersSent) sendJson(res, 500, { error: 'Could not read file.' });
    else res.destroy();
  });
  stream.pipe(res);
}

async function handleRequest(req, res) {
  let url;
  try {
    url = new URL(req.url, 'http://localhost');
  } catch {
    return sendJson(res, 400, { error: 'Invalid request URL.' });
  }

  if (url.pathname === '/api/requests') {
    if (req.method !== 'POST') {
      return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'POST' });
    }
    if (!WEBHOOK_URL || ALLOWED_ORIGINS.size === 0) {
      return sendJson(res, 503, { error: 'The request form is not configured yet.' });
    }
    if (!isAllowedOrigin(req)) {
      return sendJson(res, 403, { error: 'Request origin not allowed.' });
    }

    const contentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (contentType !== 'application/json') {
      return sendJson(res, 415, { error: 'Content-Type must be application/json.' });
    }

    const clientAddress = getClientAddress(req);
    if (isRateLimited(clientAddress)) {
      return sendJson(res, 429, { error: 'Too many requests. Please wait a little before trying again.' });
    }

    let data;
    try {
      data = await readJson(req, res);
    } catch (error) {
      return sendJson(res, error.status || 400, { error: error.status ? error.message : 'Invalid request.' });
    }
    if (data === null || res.writableEnded) return;

    const subject = typeof data.subject === 'string' ? data.subject.trim() : '';
    const body = typeof data.body === 'string' ? data.body.trim() : '';
    if (!subject || !body) {
      return sendJson(res, 400, { error: 'Both subject and body are required.' });
    }
    if (subject.length > 150 || body.length > 4000) {
      return sendJson(res, 400, { error: 'Subject or body is too long.' });
    }

    // Embed-only content plus allowed_mentions prevents user text from pinging roles/users.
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
        redirect: 'error',
        signal: AbortSignal.timeout(10000)
      });
      if (!discordResponse.ok) {
        console.error('Discord webhook returned HTTP status', discordResponse.status);
        return sendJson(res, 502, { error: 'Discord could not accept the request. Please try again later.' });
      }
      return sendJson(res, 200, { ok: true });
    } catch (error) {
      console.error('Discord webhook request failed:', error.name || 'network error');
      return sendJson(res, 502, { error: 'Could not reach Discord. Please try again later.' });
    }
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, HEAD' });
  }

  let pathname;
  try {
    pathname = decodeURIComponent(url.pathname);
  } catch {
    return sendJson(res, 400, { error: 'Invalid request path.' });
  }
  return serveStatic(req, res, pathname);
}

const server = http.createServer({ maxHeaderSize: 16 * 1024 }, (req, res) => {
  handleRequest(req, res).catch(error => {
    console.error('Server error:', error.message || 'unknown error');
    if (!res.headersSent && !res.writableEnded) {
      sendJson(res, 500, { error: 'Internal server error.' });
    } else if (!res.destroyed) {
      res.destroy();
    }
  });
});

// Limit slow/incomplete requests and keep-alive connections.
server.headersTimeout = 10 * 1000;
server.requestTimeout = 15 * 1000;
server.keepAliveTimeout = 5 * 1000;

server.listen(PORT, () => {
  console.log(`FCG Deck Builder server listening on port ${PORT}`);
  if (!WEBHOOK_URL) console.warn('DISCORD_WEBHOOK_URL is missing or invalid; edit requests are disabled.');
  if (ALLOWED_ORIGINS.size === 0) console.warn('ALLOWED_ORIGINS is missing or invalid; edit requests are disabled.');
  if (!TRUST_CF_CONNECTING_IP && TRUST_PROXY_HOPS === 0) {
    console.warn('Using the direct socket address for rate limiting. Enable a verified proxy IP header if your host sits behind a proxy.');
  }
});
