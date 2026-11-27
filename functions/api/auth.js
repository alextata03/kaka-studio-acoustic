import { signToken, verifyToken, getCookie } from '../_middleware.js';

export async function onRequestGet(context) {
  const { request, env } = context;
  const secret = env.SESSION_SECRET || 'kaka-studio-default-secret-change-me';
  const token = getCookie(request, 'kaka_session');
  const payload = await verifyToken(token, secret);

  let valid = false;
  if (payload && payload.code) {
    if (env.MASTER_PASSWORD && payload.code === 'MASTER') {
      valid = true;
    } else if (env.AUTH_KV) {
      const raw = await env.AUTH_KV.get('code:' + payload.code);
      if (raw) {
        const rec = JSON.parse(raw);
        if (rec.active && (!rec.expiresAt || Date.now() < rec.expiresAt)) valid = true;
      }
    }
  }

  if (!valid) {
    return new Response(JSON.stringify({ ok: false, error: '授权已失效或被停用' }), {
      status: 401,
      headers: {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        'Set-Cookie': 'kaka_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0'
      }
    });
  }
  return new Response(JSON.stringify({ ok: true }), {
    status: 200,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
  });
}

export async function onRequestPost(context) {
  const { request, env } = context;
  let body;
  try { body = await request.json(); } catch { return Response.json({ error: '无效请求' }, { status: 400 }); }
  const code = String(body.code || '').trim();
  if (!code) return Response.json({ error: '请输入访问密码 / 授权码' }, { status: 400 });

  const secret = env.SESSION_SECRET || 'kaka-studio-default-secret-change-me';
  let valid = false;
  let tokenCode = code;

  // 1. Check MASTER_PASSWORD env var (quick fallback / owner access)
  if (env.MASTER_PASSWORD && code === env.MASTER_PASSWORD) {
    valid = true;
    tokenCode = 'MASTER';
  }

  // 2. Check KV access code
  if (!valid && env.AUTH_KV) {
    const raw = await env.AUTH_KV.get('code:' + code);
    if (raw) {
      const rec = JSON.parse(raw);
      if (!rec.active) return Response.json({ error: '该授权码已被停用' }, { status: 403 });
      if (rec.expiresAt && Date.now() > rec.expiresAt) return Response.json({ error: '该授权码已过期' }, { status: 403 });
      rec.uses = (rec.uses || 0) + 1;
      rec.lastUsedAt = Date.now();
      await env.AUTH_KV.put('code:' + code, JSON.stringify(rec));
      valid = true;
    }
  }

  if (!valid) return Response.json({ error: '密码或授权码无效' }, { status: 401 });

  const exp = Date.now() + 7 * 24 * 3600 * 1000; // 7 days
  const token = await signToken({ code: tokenCode, exp }, secret);

  return new Response(JSON.stringify({ ok: true }), {
    status: 200,
    headers: {
      'Content-Type': 'application/json',
      'Set-Cookie': `kaka_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${7 * 24 * 3600}`
    }
  });
}

export async function onRequestDelete() {
  return new Response(JSON.stringify({ ok: true }), {
    status: 200,
    headers: {
      'Content-Type': 'application/json',
      'Set-Cookie': 'kaka_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0'
    }
  });
}
