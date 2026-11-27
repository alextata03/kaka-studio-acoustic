function checkAdmin(request, env) {
  const pwd = request.headers.get('X-Admin-Password') || '';
  if (!env.ADMIN_PASSWORD) return { ok: false, status: 500, error: '未在 Cloudflare 环境变量中配置 ADMIN_PASSWORD' };
  if (pwd !== env.ADMIN_PASSWORD) return { ok: false, status: 401, error: '管理员密码错误' };
  if (!env.AUTH_KV) return { ok: false, status: 500, error: '未绑定 KV 命名空间 AUTH_KV' };
  return { ok: true };
}

export async function onRequestGet(context) {
  const { request, env } = context;
  const auth = checkAdmin(request, env);
  if (!auth.ok) return Response.json({ error: auth.error }, { status: auth.status });

  const list = await env.AUTH_KV.list({ prefix: 'code:' });
  const items = [];
  for (const key of list.keys) {
    const raw = await env.AUTH_KV.get(key.name);
    if (raw) items.push(JSON.parse(raw));
  }
  items.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
  return Response.json({ items });
}

export async function onRequestPost(context) {
  const { request, env } = context;
  const auth = checkAdmin(request, env);
  if (!auth.ok) return Response.json({ error: auth.error }, { status: auth.status });

  let body;
  try { body = await request.json(); } catch { return Response.json({ error: '无效请求' }, { status: 400 }); }

  const action = body.action || 'create';
  if (action === 'toggle') {
    const code = String(body.code || '').trim();
    const raw = await env.AUTH_KV.get('code:' + code);
    if (!raw) return Response.json({ error: '授权码不存在' }, { status: 404 });
    const rec = JSON.parse(raw);
    rec.active = !rec.active;
    await env.AUTH_KV.put('code:' + code, JSON.stringify(rec));
    return Response.json({ ok: true, item: rec });
  }

  // Create new code
  const rand = () => Math.random().toString(36).slice(2, 6).toUpperCase();
  const code = String(body.code || `KAKA-${rand()}-${rand()}`).trim();
  const days = Number(body.days || 0);
  const rec = {
    code,
    note: String(body.note || '').trim(),
    active: true,
    uses: 0,
    createdAt: Date.now(),
    expiresAt: days > 0 ? Date.now() + days * 24 * 3600 * 1000 : null,
    lastUsedAt: null
  };
  await env.AUTH_KV.put('code:' + code, JSON.stringify(rec));
  return Response.json({ ok: true, item: rec });
}

export async function onRequestDelete(context) {
  const { request, env } = context;
  const auth = checkAdmin(request, env);
  if (!auth.ok) return Response.json({ error: auth.error }, { status: auth.status });

  const url = new URL(request.url);
  const code = String(url.searchParams.get('code') || '').trim();
  if (!code) return Response.json({ error: '缺少授权码' }, { status: 400 });
  await env.AUTH_KV.delete('code:' + code);
  return Response.json({ ok: true });
}
