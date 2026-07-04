/**
 * Minimal TRON API proxy for Cloudflare Workers.
 * Keys live in Worker secrets — never ship them to the browser.
 */

const UPSTREAM = {
  grid: 'https://api.trongrid.io',
  scan: 'https://apilist.tronscanapi.com',
  vt: 'https://www.virustotal.com/api/v3',
  cmc: 'https://pro-api.coinmarketcap.com',
  cg: 'https://api.coingecko.com',
};

const CACHE_TTL_SEC = 60;

function corsHeaders(request, env) {
  const origin = request.headers.get('Origin') || '';
  const allowed = (env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const allowOrigin =
    allowed.length === 0 ? '*' : allowed.includes(origin) ? origin : allowed[0];
  return {
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, X-Request-Id',
    'Access-Control-Max-Age': '86400',
  };
}

function json(body, status, request, env) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders(request, env) },
  });
}

function handleOptions(request, env) {
  return new Response(null, { status: 204, headers: corsHeaders(request, env) });
}

async function proxyRequest(request, env, targetUrl, extraHeaders) {
  const headers = new Headers();
  const skip = new Set(['host', 'origin', 'referer', 'cookie', 'x-request-id']);
  request.headers.forEach((value, key) => {
    if (!skip.has(key.toLowerCase())) headers.set(key, value);
  });
  Object.entries(extraHeaders || {}).forEach(([k, v]) => {
    if (v) headers.set(k, v);
  });

  const init = { method: request.method, headers, redirect: 'follow' };
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    init.body = await request.arrayBuffer();
  }

  const upstream = await fetch(targetUrl, init);
  const outHeaders = new Headers(upstream.headers);
  Object.entries(corsHeaders(request, env)).forEach(([k, v]) => outHeaders.set(k, v));
  return new Response(upstream.body, { status: upstream.status, headers: outHeaders });
}

async function proxyCachedGet(request, env, ctx, targetUrl, extraHeaders) {
  const cache = caches.default;
  const cacheKey = new Request(targetUrl, { method: 'GET' });
  const cached = await cache.match(cacheKey);
  if (cached) {
    const outHeaders = new Headers(cached.headers);
    Object.entries(corsHeaders(request, env)).forEach(([k, v]) => outHeaders.set(k, v));
    outHeaders.set('X-Cache', 'HIT');
    return new Response(cached.body, { status: cached.status, headers: outHeaders });
  }

  const res = await proxyRequest(request, env, targetUrl, extraHeaders);
  if (res.ok) {
    const toCache = res.clone();
    toCache.headers.set('Cache-Control', `public, max-age=${CACHE_TTL_SEC}`);
    ctx.waitUntil(cache.put(cacheKey, toCache));
  }
  const outHeaders = new Headers(res.headers);
  outHeaders.set('X-Cache', 'MISS');
  return new Response(res.body, { status: res.status, headers: outHeaders });
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === 'OPTIONS') return handleOptions(request, env);

    const url = new URL(request.url);
    const { pathname, search } = url;

    if (pathname === '/health') {
      return json({ ok: true }, 200, request, env);
    }

    if (pathname.startsWith('/grid/')) {
      if (!env.TRONGRID_API_KEY) {
        return json({ ok: false, error: 'TronGrid key not configured on worker' }, 503, request, env);
      }
      const target = UPSTREAM.grid + pathname.slice('/grid'.length) + search;
      return proxyRequest(request, env, target, { 'TRON-PRO-API-KEY': env.TRONGRID_API_KEY });
    }

    if (pathname.startsWith('/scan/')) {
      if (!env.TRONSCAN_API_KEY) {
        return json({ ok: false, error: 'TronScan key not configured on worker' }, 503, request, env);
      }
      const target = UPSTREAM.scan + pathname.slice('/scan'.length) + search;
      return proxyRequest(request, env, target, { 'TRON-PRO-API-KEY': env.TRONSCAN_API_KEY });
    }

    if (pathname.startsWith('/vt/')) {
      if (!env.VIRUSTOTAL_API_KEY) {
        return json({ ok: false, error: 'VirusTotal key not configured on worker' }, 503, request, env);
      }
      const target = UPSTREAM.vt + pathname.slice('/vt'.length) + search;
      return proxyRequest(request, env, target, { 'x-apikey': env.VIRUSTOTAL_API_KEY });
    }

    if (pathname.startsWith('/cmc/')) {
      if (!env.COINMARKETCAP_API_KEY) {
        return json({ ok: false, error: 'CoinMarketCap key not configured on worker' }, 503, request, env);
      }
      const target = UPSTREAM.cmc + pathname.slice('/cmc'.length) + search;
      const headers = { 'X-CMC_PRO_API_KEY': env.COINMARKETCAP_API_KEY };
      if (request.method === 'GET') {
        return proxyCachedGet(request, env, ctx, target, headers);
      }
      return proxyRequest(request, env, target, headers);
    }

    if (pathname.startsWith('/cg/')) {
      const target = UPSTREAM.cg + pathname.slice('/cg'.length) + search;
      if (request.method === 'GET') {
        return proxyCachedGet(request, env, ctx, target, {});
      }
      return proxyRequest(request, env, target, {});
    }

    return json({ ok: false, error: 'Not found' }, 404, request, env);
  },
};
