/* =========================================================
 *  我的数据站 · 服务端（零依赖 Node）
 *  账号与数据都存在你自己的 Supabase 项目里，服务端不落盘、不存内存
 *  环境变量：
 *    PORT            端口，默认 3000
 *    SUPABASE_URL    Supabase 项目 URL，如 https://xxxx.supabase.co
 *    SUPABASE_KEY    Supabase publishable key（sb_publishable_...）
 *    ADMIN_EMAILS    逗号分隔，这些邮箱登录后自动成为管理员
 *    SESSION_DAYS    登录保持天数，默认 30
 * ========================================================= */
'use strict';

const http = require('http');
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const crypto = require('crypto');

const PORT = parseInt(process.env.PORT || '3000', 10);
const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || '')
  .split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const SESSION_DAYS = parseInt(process.env.SESSION_DAYS || '30', 10);
const COOKIE = 'dh_token';
const SESSION_MS = SESSION_DAYS * 86400000;

const SB_URL = (process.env.SUPABASE_URL || '').replace(/\/$/, '');
const SB_KEY = process.env.SUPABASE_KEY || '';
const ITEMS = 'items';
const USERS = 'dh_users';
const SESS = 'dh_sessions';

if (!SB_URL || !SB_KEY) {
  console.error('缺少 SUPABASE_URL 或 SUPABASE_KEY，服务无法启动');
  process.exit(1);
}

/* ---------------- Supabase REST ---------------- */
function sbHeaders(extra) {
  return Object.assign({
    apikey: SB_KEY,
    Authorization: 'Bearer ' + SB_KEY,
    'Content-Type': 'application/json',
  }, extra || {});
}
async function sb(method, table, qs, body, prefer) {
  const r = await fetch(SB_URL + '/rest/v1/' + table + (qs || ''), {
    method,
    headers: sbHeaders(prefer ? { Prefer: prefer } : null),
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await r.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch (e) { json = null; }
  if (!r.ok) {
    const msg = (json && (json.message || json.hint || json.error)) || text || r.status;
    throw new Error('数据库请求失败 ' + r.status + ' ' + msg);
  }
  return json;
}
const RET = 'return=representation';

const DB = {
  /* 账号 */
  userByEmail(email) {
    return sb('GET', USERS, '?email=eq.' + encodeURIComponent(email) + '&select=*&limit=1').then(r => r[0] || null);
  },
  userById(id) {
    return sb('GET', USERS, '?id=eq.' + encodeURIComponent(id) + '&select=*&limit=1').then(r => r[0] || null);
  },
  createUser(doc) {
    return sb('POST', USERS, '?select=*', doc, RET).then(r => r[0] || null);
  },
  /* 会话 */
  createSession(doc) {
    return sb('POST', SESS, '?select=*', doc, RET).then(r => r[0] || null);
  },
  getSession(token) {
    return sb('GET', SESS, '?token=eq.' + encodeURIComponent(token) + '&select=*&limit=1').then(r => r[0] || null);
  },
  touchSession(id, at) {
    return sb('PATCH', SESS, '?id=eq.' + id, { last_seen: at }).catch(() => null);
  },
  deleteSession(token) {
    return sb('DELETE', SESS, '?token=eq.' + encodeURIComponent(token)).catch(() => null);
  },
  purgeSessions(before) {
    return sb('DELETE', SESS, '?expires_at=lt.' + encodeURIComponent(before)).catch(() => null);
  },
  /* 数据 */
  list(ownerId) {
    return sb('GET', ITEMS, '?owner_id=eq.' + encodeURIComponent(ownerId) +
      '&select=*&order=occurred_on.desc,id.desc&limit=5000');
  },
  listAll() {
    return sb('GET', ITEMS, '?select=*&order=occurred_on.desc,id.desc&limit=5000');
  },
  insert(ownerId, d) {
    return sb('POST', ITEMS, '?select=*', [Object.assign({ owner_id: ownerId }, d)], RET);
  },
  find(ownerId, id) {
    return sb('GET', ITEMS, '?id=eq.' + id + '&owner_id=eq.' + encodeURIComponent(ownerId) + '&select=*&limit=1')
      .then(r => r[0] || null);
  },
  findAny(id) {
    return sb('GET', ITEMS, '?id=eq.' + id + '&select=*&limit=1').then(r => r[0] || null);
  },
  update(ownerId, id, d) {
    return sb('PATCH', ITEMS, '?id=eq.' + id + '&owner_id=eq.' + encodeURIComponent(ownerId) + '&select=*', d, RET);
  },
  remove(ownerId, id) {
    return sb('DELETE', ITEMS, '?id=eq.' + id + '&owner_id=eq.' + encodeURIComponent(ownerId));
  },
};

/* ---------------- 密码与会话 ---------------- */
function hashPass(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(pw), salt, 64).toString('hex');
  return 'scrypt$' + salt + '$' + hash;
}
function checkPass(pw, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const calc = crypto.scryptSync(String(pw), parts[1], 64).toString('hex');
  const a = Buffer.from(calc, 'hex'), b = Buffer.from(parts[2], 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const isAdmin = email => ADMIN_EMAILS.indexOf(String(email || '').toLowerCase()) >= 0;
const nowISO = () => new Date().toISOString();
function todayStr() {
  return new Date(Date.now() + 8 * 3600000).toISOString().slice(0, 10);
}
function monthStr() {
  return new Date(Date.now() + 8 * 3600000).toISOString().slice(0, 7);
}

/* ---------------- 工具 ---------------- */
function readCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach(kv => {
    const i = kv.indexOf('=');
    if (i > 0) out[kv.slice(0, i).trim()] = decodeURIComponent(kv.slice(i + 1).trim());
  });
  return out;
}
function parseBody(req) {
  return new Promise(resolve => {
    let d = '';
    req.on('data', c => { d += c; if (d.length > 2e6) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(d || '{}')); } catch (e) { resolve({}); } });
  });
}
function send(res, code, obj, headers) {
  res.statusCode = code;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  Object.entries(headers || {}).forEach(([k, v]) => res.setHeader(k, v));
  res.end(JSON.stringify(obj));
}
const err = (res, code, msg) => send(res, code, { error: msg });
function setCookie(res, token, maxAgeSec) {
  res.setHeader('Set-Cookie',
    COOKIE + '=' + token + '; HttpOnly; SameSite=Lax; Path=/; Max-Age=' + maxAgeSec +
    (process.env.NODE_ENV === 'production' ? '; Secure' : ''));
}
const MIME = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8', '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon', '.json': 'application/json; charset=utf-8',
};
const PUBLIC_DIR = path.join(__dirname, '..', 'public');

async function serveStatic(req, res, p) {
  const rel = path.normalize(p === '/' ? '/index.html' : p).replace(/^([/\\])+/, '');
  const full = path.join(PUBLIC_DIR, rel);
  if (!full.startsWith(PUBLIC_DIR)) return err(res, 403, 'forbidden');
  try {
    const buf = await fsp.readFile(full);
    res.statusCode = 200;
    res.setHeader('Content-Type', MIME[path.extname(full)] || 'text/plain; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache');
    res.end(buf);
  } catch (e) {
    try {
      const buf = await fsp.readFile(path.join(PUBLIC_DIR, 'index.html'));
      res.statusCode = 200;
      res.setHeader('Content-Type', MIME['.html']);
      res.end(buf);
    } catch (e2) { err(res, 404, 'not found'); }
  }
}

function rowOut(r) {
  let tags = [];
  try { tags = JSON.parse(r.tags || '[]'); } catch (e) {}
  let payload = {};
  try { payload = JSON.parse(r.payload || '{}'); } catch (e) {}
  return {
    id: r.id, category: r.category, title: r.title, value: r.value, unit: r.unit,
    occurred_on: r.occurred_on, tags, note: r.note, payload, created_at: r.created_at,
    owner_id: r.owner_id, owner_name: r.owner_name || undefined,
  };
}

/* 当前登录用户 */
async function getUser(req) {
  const token = readCookies(req)[COOKIE];
  if (!token) return null;
  let s;
  try { s = await DB.getSession(token); } catch (e) { return null; }
  if (!s) return null;
  if (new Date(s.expires_at).getTime() < Date.now()) {
    DB.deleteSession(token);
    return null;
  }
  if (s.last_seen !== todayStr()) DB.touchSession(s.id, todayStr());
  let u;
  try { u = await DB.userById(s.user_id); } catch (e) { return null; }
  if (!u) return null;
  return { id: u.id, email: u.email, name: u.name, isAdmin: isAdmin(u.email) };
}

/* ---------------- 接口 ---------------- */
async function handleApi(req, res, url, user) {
  const route = url.pathname;

  if (route === '/api/health') {
    return send(res, 200, {
      ok: true, auth: !!user, admin: !!user && user.isAdmin,
      email: user ? user.email : null, name: user ? user.name : null,
    });
  }

  if (route === '/api/register' && req.method === 'POST') {
    const b = await parseBody(req);
    const em = String(b.email || '').trim().toLowerCase();
    const pw = String(b.password || '');
    if (!em || !pw) return err(res, 400, '请填写邮箱和密码');
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em)) return err(res, 400, '邮箱格式不对');
    if (pw.length < 6) return err(res, 400, '密码至少 6 位');
    const exist = await DB.userByEmail(em);
    if (exist) return err(res, 409, '这个邮箱已经注册过了，直接登录吧');
    const u = await DB.createUser({
      email: em,
      name: String(b.name || em.split('@')[0]).slice(0, 40),
      pass_hash: hashPass(pw),
      is_admin: isAdmin(em),
    });
    if (!u) return err(res, 500, '账号创建失败，请重试');
    const token = crypto.randomBytes(24).toString('hex');
    await DB.createSession({
      token, user_id: u.id,
      expires_at: new Date(Date.now() + SESSION_MS).toISOString(),
      last_seen: todayStr(),
    });
    setCookie(res, token, Math.floor(SESSION_MS / 1000));
    return send(res, 200, { ok: true, email: em, name: u.name });
  }

  if (route === '/api/login' && req.method === 'POST') {
    const b = await parseBody(req);
    const em = String(b.email || '').trim().toLowerCase();
    const u = await DB.userByEmail(em);
    if (!u || !checkPass(b.password, u.pass_hash)) return err(res, 401, '邮箱或密码不对');
    const token = crypto.randomBytes(24).toString('hex');
    await DB.createSession({
      token, user_id: u.id,
      expires_at: new Date(Date.now() + SESSION_MS).toISOString(),
      last_seen: todayStr(),
    });
    setCookie(res, token, Math.floor(SESSION_MS / 1000));
    return send(res, 200, { ok: true, email: u.email, name: u.name, admin: isAdmin(u.email) });
  }

  if (route === '/api/logout' && req.method === 'POST') {
    const token = readCookies(req)[COOKIE];
    if (token) await DB.deleteSession(token);
    setCookie(res, '', 0);
    return send(res, 200, { ok: true });
  }

  if (!user) return err(res, 401, '未登录或登录已过期');

  /* 概览 */
  if (route === '/api/summary') {
    const scopeAll = user.isAdmin && url.searchParams.get('scope') === 'all';
    const rows = await DB[scopeAll ? 'listAll' : 'list'](user.id);
    const ym = monthStr();
    const cats = {};
    let sum = 0, thisMonth = 0;
    rows.forEach(r => {
      cats[r.category] = (cats[r.category] || 0) + 1;
      if (r.value != null) sum += Number(r.value) || 0;
      if (String(r.occurred_on || '').slice(0, 7) === ym) thisMonth++;
    });
    return send(res, 200, {
      total: rows.length,
      cats: Object.keys(cats).sort((x, y) => cats[y] - cats[x]).map(k => ({ category: k, c: cats[k] })),
      sum: Math.round(sum * 100) / 100,
      thisMonth,
    });
  }

  /* 列表 */
  if (route === '/api/items' && req.method === 'GET') {
    const category = url.searchParams.get('category');
    const keyword = (url.searchParams.get('q') || '').trim();
    const scopeAll = user.isAdmin && url.searchParams.get('scope') === 'all';
    let rows = await DB[scopeAll ? 'listAll' : 'list'](user.id);
    if (category && category !== '全部') rows = rows.filter(r => r.category === category);
    if (keyword) {
      const k = keyword.toLowerCase();
      rows = rows.filter(r =>
        String(r.title || '').toLowerCase().includes(k) ||
        String(r.note || '').toLowerCase().includes(k) ||
        JSON.stringify(r.tags || []).toLowerCase().includes(k));
    }
    const limit = Math.min(parseInt(url.searchParams.get('limit') || '300', 10), 2000);
    return send(res, 200, { items: rows.slice(0, limit).map(rowOut), admin: user.isAdmin, scopeAll });
  }

  /* 新增 */
  if (route === '/api/items' && req.method === 'POST') {
    const b = await parseBody(req);
    if (!b.title || !String(b.title).trim()) return err(res, 400, '标题不能为空');
    const doc = {
      category: String(b.category || '其他').slice(0, 40),
      title: String(b.title).slice(0, 300),
      value: (b.value === '' || b.value == null) ? null : Number(b.value),
      unit: b.unit ? String(b.unit).slice(0, 30) : null,
      occurred_on: /^\d{4}-\d{2}-\d{2}$/.test(String(b.occurred_on)) ? b.occurred_on : todayStr(),
      tags: Array.isArray(b.tags) ? b.tags.map(String).slice(0, 20) : [],
      note: b.note ? String(b.note).slice(0, 5000) : null,
      payload: (b.payload && typeof b.payload === 'object') ? b.payload : {},
    };
    const out = await DB.insert(user.id, doc);
    return send(res, 200, { item: rowOut(out && out[0]) });
  }

  /* 单条：改 / 删 */
  const m = route.match(/^\/api\/items\/(\d+)$/);
  if (m) {
    const id = Number(m[1]);
    const own = (await DB.find(user.id, id)) || (user.isAdmin ? await DB.findAny(id) : null);
    if (!own) return err(res, 404, '这条数据不存在');
    if (own.owner_id !== user.id && !user.isAdmin) return err(res, 403, '只能改自己的数据');

    if (req.method === 'DELETE') {
      await DB.remove(own.owner_id, id);
      return send(res, 200, { ok: true });
    }
    if (req.method === 'PATCH') {
      const b = await parseBody(req);
      const patch = {};
      if (b.category !== undefined) patch.category = String(b.category).slice(0, 40);
      if (b.title !== undefined) patch.title = String(b.title).slice(0, 300);
      if (b.value !== undefined) patch.value = (b.value === '' || b.value == null) ? null : Number(b.value);
      if (b.unit !== undefined) patch.unit = b.unit ? String(b.unit).slice(0, 30) : null;
      if (b.occurred_on !== undefined) {
        patch.occurred_on = /^\d{4}-\d{2}-\d{2}$/.test(String(b.occurred_on)) ? b.occurred_on : todayStr();
      }
      if (b.tags !== undefined) patch.tags = b.tags.map(String).slice(0, 20);
      if (b.note !== undefined) patch.note = b.note ? String(b.note).slice(0, 5000) : null;
      const out = await DB.update(own.owner_id, id, patch);
      return send(res, 200, { item: rowOut(out && out[0]) });
    }
    return err(res, 405, '不支持的方法');
  }

  /* 成员（管理员） */
  if (route === '/api/users' && user.isAdmin) {
    const [rows, users] = await Promise.all([DB.listAll(), sb('GET', USERS, '?select=id,email,name,is_admin')]);
    const cnt = {};
    rows.forEach(r => { cnt[r.owner_id] = (cnt[r.owner_id] || 0) + 1; });
    const list = (users || []).map(u => ({
      id: u.id, email: u.email, name: u.name,
      is_admin: u.is_admin ? 1 : 0, c: cnt[u.id] || 0,
    })).sort((a, b) => b.c - a.c);
    return send(res, 200, { users: list });
  }

  /* 导出 CSV */
  if (route === '/api/export') {
    const rows = await DB.list(user.id);
    const head = ['日期', '分类', '标题', '数值', '单位', '标签', '备注'];
    const q = s => '"' + String(s == null ? '' : s).replace(/"/g, '""') + '"';
    const csv = '\uFEFF' + [head.join(',')].concat(rows.map(r => [
      r.occurred_on, r.category, r.title, r.value == null ? '' : r.value, r.unit == null ? '' : r.unit,
      Array.isArray(r.tags) ? r.tags.join(' | ') : '', r.note == null ? '' : r.note,
    ].map(q).join(','))).join('\r\n');
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="my-data.csv"');
    return res.end(csv);
  }

  return err(res, 404, '接口不存在');
}

/* ---------------- 入口 ---------------- */
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://' + (req.headers.host || 'localhost'));
  if (url.pathname.indexOf('/api/') === 0) {
    try {
      return await handleApi(req, res, url, await getUser(req));
    } catch (e) {
      console.error(e);
      return err(res, 500, '服务器异常：' + e.message);
    }
  }
  return serveStatic(req, res, url.pathname);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log('我的数据站已启动 → http://localhost:' + PORT);
  DB.purgeSessions(nowISO()).catch(() => {});
});

module.exports = server;
