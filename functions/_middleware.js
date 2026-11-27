// Shared HMAC-SHA256 cookie verification & signing helper
export async function signToken(payload, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const data = btoa(unescape(encodeURIComponent(JSON.stringify(payload))));
  const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode(data));
  const sig = btoa(String.fromCharCode(...new Uint8Array(sigBuf)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return `${data}.${sig}`;
}

export async function verifyToken(token, secret) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']
  );
  const sigBytes = Uint8Array.from(atob(sig.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
  const ok = await crypto.subtle.verify('HMAC', key, sigBytes, enc.encode(data));
  if (!ok) return null;
  try {
    const payload = JSON.parse(decodeURIComponent(escape(atob(data))));
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

export function getCookie(request, name) {
  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.match(new RegExp('(?:^|;\\s*)' + name + '=([^;]*)'));
  return match ? decodeURIComponent(match[1]) : null;
}

export async function onRequest(context) {
  const { request, env, next } = context;
  const url = new URL(request.url);
  const path = url.pathname;

  // Public routes: login page, admin page, and API endpoints
  if (path === '/login.html' || path === '/admin' || path === '/admin.html' || path.startsWith('/api/')) {
    return next();
  }

  // Protected routes: / and /app.html
  if (path === '/' || path === '/index.html' || path === '/app.html') {
    const secret = env.SESSION_SECRET || 'kaka-studio-default-secret-change-me';
    const token = getCookie(request, 'kaka_session');
    const payload = await verifyToken(token, secret);

    let authorized = false;
    if (payload && payload.code) {
      if (env.AUTH_KV) {
        const raw = await env.AUTH_KV.get('code:' + payload.code);
        if (raw) {
          const rec = JSON.parse(raw);
          if (rec.active && (!rec.expiresAt || Date.now() < rec.expiresAt)) {
            authorized = true;
          }
        }
      } else if (env.MASTER_PASSWORD && payload.code === 'MASTER') {
        authorized = true;
      }
    }

    if (!authorized) {
      return Response.redirect(new URL('/login.html', url.origin).toString(), 302);
    }

    // Rewrite / to /app.html
    if (path === '/' || path === '/index.html') {
      const appUrl = new URL('/app.html', url.origin);
      return env.ASSETS.fetch(new Request(appUrl, request));
    }
  }

  return next();
}
