// 도란도란 동물의숲 server (Cloudflare Pages Functions): own sign-in (login id + password), profile, check-record sync,
// trade posts (구해요 / 팔아요 / 나눔) with comments, 자랑 posts (꿈번지 / 구역 / 패션) with photos, 추천 and comments.
// Needs one D1 database bound to this Pages project as DB. Tables are made on the first request.
// Photos need one R2 bucket bound as IMG; without it 자랑 still works for 꿈번지 without photos.
// No e-mail and no outside sign-in: a forgotten password is reset by the admin (the first account made).
// v41: replies to comments (one level deep) and 알림 for a comment on my post or a reply to my comment.

const DAY = 86400000;
const SESSION_DAYS = 90;
const FRUITS = ["사과", "배", "복숭아", "체리", "오렌지"];
const PBKDF2_ITER = 100000;          // the most Workers allows
const MAX_FAILS = 5, LOCK_MS = 10 * 60000;
const MAX_CODE = 1500000;            // a backup code, well under D1's 2 MB row limit

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (
     id TEXT PRIMARY KEY, login TEXT NOT NULL UNIQUE, pw TEXT NOT NULL,
     name TEXT NOT NULL DEFAULT '', island TEXT NOT NULL DEFAULT '', fruit TEXT NOT NULL DEFAULT '',
     role TEXT NOT NULL DEFAULT '', must_change INTEGER NOT NULL DEFAULT 0,
     fails INTEGER NOT NULL DEFAULT 0, lock_until INTEGER NOT NULL DEFAULT 0, banned INTEGER NOT NULL DEFAULT 0,
     created INTEGER NOT NULL, seen INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id)`,
  `CREATE TABLE IF NOT EXISTS sync (user_id TEXT PRIMARY KEY, rev INTEGER NOT NULL, code TEXT NOT NULL, updated INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS hits (k TEXT PRIMARY KEY, n INTEGER NOT NULL, until INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS posts (
     id TEXT PRIMARY KEY, user_id TEXT NOT NULL, type TEXT NOT NULL, items TEXT NOT NULL, pay TEXT NOT NULL,
     body TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'open', cmts INTEGER NOT NULL DEFAULT 0,
     created INTEGER NOT NULL, updated INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS posts_status ON posts(status, updated)`,
  `CREATE INDEX IF NOT EXISTS posts_user ON posts(user_id, updated)`,
  `CREATE TABLE IF NOT EXISTS comments (id TEXT PRIMARY KEY, post_id TEXT NOT NULL, user_id TEXT NOT NULL, body TEXT NOT NULL, created INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS comments_post ON comments(post_id, created)`,
  `CREATE TABLE IF NOT EXISTS shows (
     id TEXT PRIMARY KEY, user_id TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '',
     code TEXT NOT NULL DEFAULT '', imgs TEXT NOT NULL DEFAULT '[]', items TEXT NOT NULL DEFAULT '[]',
     likes INTEGER NOT NULL DEFAULT 0, cmts INTEGER NOT NULL DEFAULT 0, views INTEGER NOT NULL DEFAULT 0,
     created INTEGER NOT NULL, updated INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS shows_kind ON shows(kind, created)`,
  `CREATE INDEX IF NOT EXISTS shows_user ON shows(user_id, created)`,
  `CREATE TABLE IF NOT EXISTS show_likes (show_id TEXT NOT NULL, user_id TEXT NOT NULL, created INTEGER NOT NULL, PRIMARY KEY (show_id, user_id))`,
  `CREATE INDEX IF NOT EXISTS show_likes_user ON show_likes(user_id)`,
  `CREATE TABLE IF NOT EXISTS show_cmts (id TEXT PRIMARY KEY, show_id TEXT NOT NULL, user_id TEXT NOT NULL, body TEXT NOT NULL, created INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS show_cmts_show ON show_cmts(show_id, created)`,
  `CREATE TABLE IF NOT EXISTS notifs (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, kind TEXT NOT NULL, on_t TEXT NOT NULL, ref TEXT NOT NULL, cmt TEXT NOT NULL, actor TEXT NOT NULL, body TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL, seen INTEGER NOT NULL DEFAULT 0)`,
  `CREATE INDEX IF NOT EXISTS notifs_user ON notifs(user_id, created)`,
  `CREATE TABLE IF NOT EXISTS push_subs (endpoint TEXT PRIMARY KEY, user_id TEXT NOT NULL, s_hash TEXT NOT NULL, p256dh TEXT NOT NULL, auth TEXT NOT NULL, created INTEGER NOT NULL, ok INTEGER NOT NULL DEFAULT 0, err TEXT NOT NULL DEFAULT '')`,
  `CREATE INDEX IF NOT EXISTS push_subs_user ON push_subs(user_id)`,
  `CREATE TABLE IF NOT EXISTS conf (k TEXT PRIMARY KEY, v TEXT NOT NULL)`,
  // v48: 12시간 지난 거래 글·댓글을 지우거나 고쳐 달라는 요청 (관리자가 처리)
  `CREATE TABLE IF NOT EXISTS reqs (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, kind TEXT NOT NULL, on_t TEXT NOT NULL, ref TEXT NOT NULL, post_id TEXT NOT NULL,
     data TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'wait', done INTEGER NOT NULL DEFAULT 0, done_by TEXT NOT NULL DEFAULT '')`,
  `CREATE INDEX IF NOT EXISTS reqs_post ON reqs(post_id, status)`,
  `CREATE INDEX IF NOT EXISTS reqs_status ON reqs(status, created)`,
  `CREATE TABLE IF NOT EXISTS visits (user_id TEXT NOT NULL, day TEXT NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL, n INTEGER NOT NULL DEFAULT 1, dev TEXT NOT NULL DEFAULT '', PRIMARY KEY (user_id, day))`,
];
let schemaReady = null;
function setup(db){
  if(!schemaReady) schemaReady = db.batch(SCHEMA.map(q => db.prepare(q))).then(() => addCols(db)).catch(e => { schemaReady = null; throw e; });
  return schemaReady;
}
// Columns added after a table was first made (CREATE TABLE IF NOT EXISTS leaves an old table as it was).
async function addCols(db){
  for(const t of ["comments", "show_cmts"]){
    const have = new Set((await db.prepare(`PRAGMA table_info(${t})`).all()).results.map(x => x.name));
    for(const [c, def] of [["parent", "TEXT NOT NULL DEFAULT ''"], ["to_user", "TEXT NOT NULL DEFAULT ''"]]){
      if(!have.has(c)) try{ await db.prepare(`ALTER TABLE ${t} ADD COLUMN ${c} ${def}`).run(); }catch(e){ if(!/duplicate column/i.test(String(e && e.message))) throw e; }
    }
  }
}

/* ---------- small helpers ---------- */
const enc = new TextEncoder();
function json(obj, status = 200, headers = {}){
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers } });
}
const fail = (error, status = 400, extra = {}) => json({ error, ...extra }, status);
function b64u(bytes){ let s = ""; for(const b of new Uint8Array(bytes)) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
function ub64u(s){ s = s.replace(/-/g, "+").replace(/_/g, "/"); const bin = atob(s + "===".slice((s.length + 3) % 4)); return Uint8Array.from(bin, c => c.charCodeAt(0)); }
const rand = n => b64u(crypto.getRandomValues(new Uint8Array(n)));
async function sha256(s){ return b64u(await crypto.subtle.digest("SHA-256", enc.encode(s))); }
function sameBytes(a, b){
  if(a.length !== b.length) return false;
  if(crypto.subtle.timingSafeEqual) return crypto.subtle.timingSafeEqual(a, b);
  let d = 0; for(let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0;
}
async function pbkdf2(pw, salt, iter){
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, key, 256));
}
async function hashPw(pw){ const salt = crypto.getRandomValues(new Uint8Array(16)); return `p2$${PBKDF2_ITER}$${b64u(salt)}$${b64u(await pbkdf2(pw, salt, PBKDF2_ITER))}`; }
async function checkPw(pw, stored){
  const [kind, iter, salt, hash] = String(stored).split("$");
  if(kind !== "p2") return false;
  return sameBytes(await pbkdf2(pw, ub64u(salt), +iter), ub64u(hash));
}
// Login ids: 2-16 of 한글, a-z, 0-9, _ (stored lower-case). Names: game limits, 1-10 characters.
const cleanText = s => String(s ?? "").normalize("NFC").replace(/[\u0000-\u001f\u007f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, "").replace(/\s+/g, " ").trim();
const chars = s => [...s].length;
const okLogin = s => /^[a-z0-9_가-힣]{2,16}$/.test(s);
const okPw = s => typeof s === "string" && chars(s) >= 8 && chars(s) <= 64;
const okName = s => chars(s) >= 1 && chars(s) <= 10;

function cookieName(url){ return url.protocol === "https:" ? "__Host-dn" : "dn"; }
function readCookie(req, name){
  for(const part of (req.headers.get("Cookie") || "").split(/;\s*/)){ const i = part.indexOf("="); if(i > 0 && part.slice(0, i) === name) return part.slice(i + 1); }
  return null;
}
function sessionCookie(url, value, maxAge){
  return `${cookieName(url)}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${url.protocol === "https:" ? "; Secure" : ""}`;
}
// Writes only from this site's own pages.
function sameSite(req, url){
  const o = req.headers.get("Origin");
  return o ? o === url.origin : req.headers.get("X-DN") === "1";
}
async function body(req){
  const t = await req.text(); if(t.length > MAX_CODE + 10000) throw Object.assign(new Error("too_big"), { status: 413 });
  try{ return JSON.parse(t || "{}"); }catch(e){ throw Object.assign(new Error("bad_json"), { status: 400 }); }
}
// Counts per key in a time window (sign-ups and wrong passwords per connection).
async function overLimit(db, k, max, windowMs){
  const now = Date.now();
  const r = await db.prepare(`INSERT INTO hits (k, n, until) VALUES (?1, 1, ?2)
      ON CONFLICT(k) DO UPDATE SET n = CASE WHEN until < ?3 THEN 1 ELSE n + 1 END, until = CASE WHEN until < ?3 THEN ?2 ELSE until END
      RETURNING n`).bind(k, now + windowMs, now).first();
  return r.n > max;
}
// v55: 사이트 전체 하루 상한(한국 시간 0시에 다시 0). 이름은 화면(친구 관리)에서 붙임.
const CAPS = { su: 100, po: 500, sh: 300, cm: 3000, im: 1000, lk: 10000, rq: 500, sy: 100000 };
const kNextDay = t => t - (t + 9 * 3600000) % DAY + DAY;
async function overCap(db, k){
  const now = Date.now();
  const r = await db.prepare(`INSERT INTO hits (k, n, until) VALUES (?1, 1, ?2)
      ON CONFLICT(k) DO UPDATE SET n = CASE WHEN until <= ?3 THEN 1 ELSE n + 1 END, until = CASE WHEN until <= ?3 THEN ?2 ELSE until END
      RETURNING n`).bind("cap:" + k, kNextDay(now), now).first();
  if(r.n === 1) await db.prepare(`DELETE FROM hits WHERE until < ?`).bind(now - DAY).run();   // 하루 한 번쯤: 끝난 지 하루 넘은 줄 정리
  return r.n > CAPS[k];
}
const FULL = () => fail("full_day", 503);
/* ---------- trade posts ---------- */
const TYPES = ["want", "sell", "free"];
const SERVICES = ["turnip", "shop", "catalog", "help", "job"];   // 무 섬 입장, 상점 구경, 만지작(카탈로그 등록), 그 밖의 부탁, 섬 알바(v57)
// No cash trades: bank words, pay apps, gift cards, and "number + 원".
const CASH = /(계좌|입금|송금|현금|현거래|현질|(?<![가-힣])토스(?![터트])|카카오\s*페이|카페이|네이버\s*페이|페이코|문상|문화\s*상품권|컬[쳐처]\s*랜드|해피\s*머니|기프티콘|기프트\s*카드|상품권|페이팔|paypal|venmo|₩|krw|\d[\d,.\s]*(만|천)?\s*원(?!하|해|할|함|했|합|래|룸|피스|목|석|숭이|두|형|예|반|통|뿔|탁|더|소|심|시|승|\s*포인트)|만\s*원(?!하|해|할|함|했|합))/i;
// Post text keeps line breaks (at most one empty line in a row); everything else like cleanText.
const cleanBody = (s, max) => String(s ?? "").normalize("NFC").replace(/\r\n?/g, "\n").replace(/[\u0000-\u0009\u000b-\u001f\u007f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, "").split("\n").map(l => l.replace(/\s+/g, " ").trim()).join("\n").replace(/\n{3,}/g, "\n\n").trim().slice(0, max);
const hasCash = (...t) => t.some(x => x && CASH.test(String(x)));
const intIn = (v, lo, hi) => { const n = Math.floor(Number(v)); return Number.isFinite(n) && n >= lo && n <= hi ? n : null; };
function cleanItems(arr){
  if(!Array.isArray(arr) || !arr.length || arr.length > 20) return null;
  const out = [], seen = new Set();
  for(const x of arr){
    if(!x || typeof x !== "object") return null;
    let o;
    if(x.k === "i"){ const id = intIn(x.id, 0, 9999999); if(id === null) return null; o = { k: "i", id, n: intIn(x.n, 1, 999) || 1 }; const c = intIn(x.c, 0, 63); if(c !== null) o.c = c; }
    else if(x.k === "v"){ const id = String(x.id || ""); if(!/^[A-Za-z0-9_.-]{1,32}$/.test(id)) return null; o = { k: "v", id, m: x.m === "photo" ? "photo" : "move" }; }
    else if(x.k === "s"){ if(!SERVICES.includes(x.id)) return null; o = { k: "s", id: x.id }; }
    else if(x.k === "t"){ const t = cleanText(x.id).slice(0, 30); if(!t) return null; o = { k: "t", id: t }; }   // written by hand: not in the catalog
    else return null;
    const key = o.k + ":" + o.id + ":" + (o.c ?? "") + ":" + (o.m || "");
    if(seen.has(key)) continue; seen.add(key); out.push(o);
  }
  return out;
}
function cleanPay(p, type){
  if(type === "free") return { free: true };
  p = p && typeof p === "object" ? p : {};
  const o = {}, mile = intIn(p.mile, 1, 999), bells = intIn(p.bells, 1, 999999999), swap = cleanText(p.swap).slice(0, 100);
  if(mile) o.mile = mile; if(bells) o.bells = bells; if(swap) o.swap = swap; if(p.nego) o.nego = true;
  if(Array.isArray(p.swapItems) && p.swapItems.length){   // 맞교환 picked from the catalog
    const si = [], seen = new Set();
    for(const x of p.swapItems.slice(0, 10)){ const id = intIn(x && x.id, 0, 9999999); if(id === null) return null; const c = intIn(x.c, 0, 63), k = id + ":" + (c ?? ""); if(seen.has(k)) continue; seen.add(k); si.push(c !== null ? { k: "i", id, c } : { k: "i", id }); }
    if(si.length) o.swapItems = si;
  }
  return Object.keys(o).length ? o : null;
}
const author = r => ({ id: r.user_id, name: r.a_name || "", island: r.a_island || "", fruit: r.a_fruit || "" });
// Comments with whom a reply answers. Replies to a deleted comment stay; the page shows them under "지워진 댓글".
const cmtSql = (table, key) => `SELECT c.id, c.body, c.created, c.user_id, c.parent, c.to_user, u.name AS a_name, u.island AS a_island, u.fruit AS a_fruit, t.name AS t_name
  FROM ${table} c JOIN users u ON u.id = c.user_id LEFT JOIN users t ON t.id = c.to_user WHERE c.${key} = ? AND u.banned = 0 ORDER BY c.created LIMIT 400`;
const cmtOut = x => ({ id: x.id, body: x.body, created: x.created, author: author(x), parent: x.parent || "", to: x.to_user ? { id: x.to_user, name: x.t_name || "" } : null });
// A reply names the comment it answers; it joins that comment's group (its top comment) and tells that comment's author.
async function replyTarget(db, table, key, ref, rid){
  if(!rid) return { parent: "", to: "" };
  const r = await db.prepare(`SELECT id, parent, user_id FROM ${table} WHERE id = ? AND ${key} = ?`).bind(String(rid).slice(0, 30), ref).first();
  return r ? { parent: r.parent || r.id, to: r.user_id } : null;
}
// 알림: the person answered gets "reply"; the post's author gets "cmt" (a new comment) or "cmtr" (a reply between others).
// Nobody is told about their own comment, and nobody gets two for one comment. Kept 60 days.
function notifyQs(db, n){
  const rows = [];
  if(n.to && n.to !== n.actor) rows.push([n.to, "reply"]);
  if(n.owner !== n.actor && n.owner !== n.to) rows.push([n.owner, n.parent ? "cmtr" : "cmt"]);
  n.rows = rows.map(([uid, kind]) => [uid, kind, rand(9)]);
  return n.rows.flatMap(([uid, kind, id]) => [
    db.prepare(`INSERT INTO notifs (id, user_id, kind, on_t, ref, cmt, actor, body, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`).bind(id, uid, kind, n.on, n.ref, n.cmt, n.actor, n.body.slice(0, 80), n.now),
    db.prepare(`DELETE FROM notifs WHERE user_id = ? AND created < ?`).bind(uid, n.now - 60 * DAY),
  ]);
}
const NOTIF_SQL = `SELECT n.*, u.name AS a_name, u.island AS a_island, u.fruit AS a_fruit, p.type AS p_type, p.items AS p_items, s.kind AS s_kind, s.title AS s_title, su.island AS s_island, su.name AS s_name
  FROM notifs n LEFT JOIN users u ON u.id = n.actor LEFT JOIN posts p ON n.on_t = 'trade' AND p.id = n.ref LEFT JOIN shows s ON n.on_t = 'show' AND s.id = n.ref LEFT JOIN users su ON su.id = s.user_id
  WHERE n.user_id = ? AND (u.banned IS NULL OR u.banned = 0) ORDER BY n.created DESC LIMIT 60`;
const notifOut = x => ({ id: x.id, kind: x.kind, on: x.on_t, ref: x.ref, cmt: x.cmt, body: x.body, created: x.created, seen: !!x.seen,
  actor: { id: x.actor, name: x.a_name || "", island: x.a_island || "", fruit: x.a_fruit || "" },
  post: x.on_t === "trade" ? (x.p_type ? { type: x.p_type, items: JSON.parse(x.p_items) } : null) : (x.s_kind ? { kind: x.s_kind, title: x.s_title || "", author: { name: x.s_name || "", island: x.s_island || "" } } : null) });
const postOut = r => ({ id: r.id, type: r.type, items: JSON.parse(r.items), pay: JSON.parse(r.pay), body: r.body, status: r.status, cmts: r.cmts, created: r.created, updated: r.updated, author: author(r) });
const POST_SQL = `SELECT p.*, u.name AS a_name, u.island AS a_island, u.fruit AS a_fruit FROM posts p JOIN users u ON u.id = p.user_id WHERE u.banned = 0`;
async function postInput(b){
  const type = TYPES.includes(b.type) ? b.type : null; if(!type) return { err: "type" };
  const items = cleanItems(b.items); if(!items) return { err: "items" };
  const pay = cleanPay(b.pay, type); if(!pay) return { err: "pay" };
  const body = cleanBody(b.body, 500);
  if(hasCash(body, pay.swap, ...items.filter(x => x.k === "t").map(x => x.id))) return { err: "cash" };
  return { type, items, pay, body };
}
/* ---------- visits: one row per person per day (Korean time), for the admin's friend list ---------- */
const kDay = t => new Date(t + 9 * 3600000).toISOString().slice(0, 10);
function device(req){
  const ua = req.headers.get("User-Agent") || "";
  const d = /iPad/.test(ua) ? "아이패드" : /iPhone|iPod/.test(ua) ? "아이폰" : /Android/.test(ua) ? "안드로이드" : /Macintosh/.test(ua) ? "맥" : /Windows/.test(ua) ? "윈도 PC" : /CrOS|Linux/.test(ua) ? "PC" : "기타";
  return /KAKAOTALK/i.test(ua) ? d + "(카톡)" : d;
}
async function noteVisit(db, req, userId){
  const now = Date.now(), dev = device(req);
  await db.prepare(`INSERT INTO visits (user_id, day, first, last, n, dev) VALUES (?1, ?2, ?3, ?3, 1, ?4)
      ON CONFLICT(user_id, day) DO UPDATE SET last = ?3, n = n + 1, dev = CASE WHEN instr(dev, ?4) > 0 OR length(dev) > 60 THEN dev ELSE dev || ', ' || ?4 END`).bind(userId, kDay(now), now, dev).run();
  if(Math.random() < 0.02) await db.prepare(`DELETE FROM visits WHERE day < ?`).bind(kDay(now - 400 * DAY)).run();
}
/* ---------- 자랑 (꿈번지 / 구역 / 패션) ---------- */
const KINDS = ["dream", "area", "fashion"];
const IMG_KEY = /^i\/[A-Za-z0-9_-]{12,24}\.(webp|jpg)$/;
const MAX_IMG = 450 * 1024, MAX_IMGS = 4;
const SHOW_SQL = `SELECT s.*, u.name AS a_name, u.island AS a_island, u.fruit AS a_fruit FROM shows s JOIN users u ON u.id = s.user_id WHERE u.banned = 0`;
const showOut = r => ({ id: r.id, kind: r.kind, title: r.title, body: r.body, code: r.code, imgs: JSON.parse(r.imgs), items: JSON.parse(r.items),
  likes: r.likes, cmts: r.cmts, views: r.views, created: r.created, updated: r.updated, author: author(r) });
const imgKeys = imgs => imgs.flatMap(x => [x.f, x.t]).filter(Boolean);
async function showInput(b, env, u, owner){   // owner: whose post is being edited (the admin may keep that person's photos)
  const kind = KINDS.includes(b.kind) ? b.kind : null; if(!kind) return { err: "kind" };
  const title = cleanText(b.title).slice(0, 30), text = cleanBody(b.body, 500);
  const digits = String(b.code || "").replace(/\D/g, "");
  if(kind === "dream" && digits.length !== 12) return { err: "code" };
  const code = kind === "dream" ? "DA-" + digits.replace(/(\d{4})(?=\d)/g, "$1-") : "";
  if(!Array.isArray(b.imgs) || b.imgs.length > MAX_IMGS) return { err: "imgs" };
  const imgs = [];
  for(const x of b.imgs){
    if(!x || !IMG_KEY.test(x.f) || !IMG_KEY.test(x.t)) return { err: "imgs" };
    imgs.push({ f: x.f, t: x.t, w: intIn(x.w, 1, 4000) || 0, h: intIn(x.h, 1, 4000) || 0 });
  }
  if(imgs.length){
    if(!env.IMG) return { err: "no_store" };
    for(const k of imgKeys(imgs)){ const o = await env.IMG.head(k), by = o && (o.customMetadata || {}).u; if(!o || (by !== u.id && by !== owner)) return { err: "imgs" }; }
  }
  if(kind !== "dream" && !imgs.length) return { err: env.IMG ? "need_img" : "no_store" };
  if(!Array.isArray(b.items) || b.items.length > 40) return { err: "items" };
  const items = [], seen = new Set();
  for(const x of b.items){
    const id = intIn(x && x.id, 0, 9999999); if(id === null) return { err: "items" };
    const o = { k: "i", id }, c = intIn(x.c, 0, 63); if(c !== null) o.c = c;
    const key = id + ":" + (o.c ?? ""); if(seen.has(key)) continue; seen.add(key); items.push(o);
  }
  return { kind, title, body: text, code, imgs, items };
}
const sniffImg = a => a.length > 12 && a[0] === 0x52 && a[1] === 0x49 && a[2] === 0x46 && a[3] === 0x46 && a[8] === 0x57 && a[9] === 0x45 && a[10] === 0x42 && a[11] === 0x50 ? "webp"
  : a.length > 3 && a[0] === 0xff && a[1] === 0xd8 && a[2] === 0xff ? "jpg" : "";

const pub = u => ({ id: u.id, login: u.login, name: u.name, island: u.island, fruit: u.fruit, admin: u.role === "admin", mustChange: !!u.must_change, created: u.created });

async function currentUser(req, env, url){
  const tok = readCookie(req, cookieName(url)); if(!tok || tok.length > 100) return null;
  const now = Date.now(), h = await sha256(tok);
  const u = await env.DB.prepare(`SELECT u.*, s.expires AS s_exp, s.hash AS s_hash FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.hash = ?`).bind(h).first();
  if(!u || u.s_exp < now || u.banned) return null;
  if(u.s_exp - now < (SESSION_DAYS - 7) * DAY || now - u.seen > DAY){   // slide the session and note the visit, at most about once a day
    await env.DB.batch([
      env.DB.prepare(`UPDATE sessions SET expires = ? WHERE hash = ?`).bind(now + SESSION_DAYS * DAY, h),
      env.DB.prepare(`UPDATE users SET seen = ? WHERE id = ?`).bind(now, u.id),
    ]);
  }
  return u;
}
async function newSession(env, url, userId){
  const tok = rand(32), now = Date.now();
  await env.DB.prepare(`INSERT INTO sessions (hash, user_id, created, expires) VALUES (?, ?, ?, ?)`).bind(await sha256(tok), userId, now, now + SESSION_DAYS * DAY).run();
  if(Math.random() < 0.05) await env.DB.prepare(`DELETE FROM sessions WHERE expires < ?`).bind(now).run();
  return sessionCookie(url, tok, SESSION_DAYS * 86400);
}

/* ---------- v42: 휴대폰 알림 (Web Push: RFC 8030 sending, RFC 8291 encryption, RFC 8292 VAPID) ----------
   The server makes its own VAPID key pair the first time it is needed and keeps it in D1 (conf), so no secret has to be
   pasted anywhere. Each device's subscription is tied to the session that turned it on: signing out, a password change that
   signs other devices out, or the session running out stops that device's notifications. */
const PUSH_HOSTS = /(^|\.)(googleapis\.com|push\.apple\.com|push\.services\.mozilla\.com|notify\.windows\.com)$/;
const NT_TEXT = { reply: "내 댓글에 답글을 달았어요", cmt: "내 글에 댓글을 달았어요", cmtr: "내 글에 답글을 달았어요", rqdel: "글 삭제를 요청했어요", rqedit: "글 수정을 요청했어요", rqcdel: "댓글 삭제를 요청했어요", rqok: "요청을 승인했어요", rqno: "요청을 거절했어요" };
const TYPE_NAME = { want: "구해요", sell: "팔아요", free: "나눔" }, KIND_NAME = { dream: "꿈번지", area: "구역", fashion: "패션" };
let vapid = null;
async function vapidKeys(db){
  if(vapid) return vapid;
  const read = () => db.prepare(`SELECT v FROM conf WHERE k = 'vapid'`).first();
  let r = await read();
  if(!r){
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const v = JSON.stringify({ jwk: await crypto.subtle.exportKey("jwk", kp.privateKey), pub: b64u(await crypto.subtle.exportKey("raw", kp.publicKey)) });
    await db.prepare(`INSERT OR IGNORE INTO conf (k, v) VALUES ('vapid', ?)`).bind(v).run();   // two first requests at once: one wins
    r = await read();
  }
  const v = JSON.parse(r.v);
  vapid = { pub: v.pub, key: await crypto.subtle.importKey("jwk", v.jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]) };
  return vapid;
}
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for(const x of a){ o.set(x, i); i += x.length; } return o; };
async function hmac(key, data){
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}
// aes128gcm: only the device that subscribed can read what is sent (the push service sees nothing but its size).
async function pushBody(sub, text){
  const ua = ub64u(sub.p256dh), secret = ub64u(sub.auth), one = new Uint8Array([1]);
  const uaKey = await crypto.subtle.importKey("raw", ua, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const as = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPub = new Uint8Array(await crypto.subtle.exportKey("raw", as.publicKey));
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, as.privateKey, 256));
  const ikm = await hmac(await hmac(secret, shared), cat(enc.encode("WebPush: info\0"), ua, asPub, one));
  const salt = crypto.getRandomValues(new Uint8Array(16)), prk = await hmac(salt, ikm);
  const cek = (await hmac(prk, cat(enc.encode("Content-Encoding: aes128gcm\0"), one))).slice(0, 16);
  const nonce = (await hmac(prk, cat(enc.encode("Content-Encoding: nonce\0"), one))).slice(0, 12);
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, cat(enc.encode(text), new Uint8Array([2]))));
  const head = new Uint8Array(21); head.set(salt); new DataView(head.buffer).setUint32(16, 4096); head[20] = asPub.length;
  return cat(head, asPub, ct);
}
async function vapidAuth(db, endpoint, subject){
  const v = await vapidKeys(db), part = o => b64u(enc.encode(JSON.stringify(o)));
  const t = part({ typ: "JWT", alg: "ES256" }) + "." + part({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 3600, sub: subject });
  return `vapid t=${t}.${b64u(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, v.key, enc.encode(t)))}, k=${v.pub}`;
}
// One device. A subscription the push service no longer knows (404/410) is forgotten; other refusals are kept for 시험 알림.
async function pushSend(db, url, s, data){
  let status = 0, err = "";
  try{
    const r = await fetch(s.endpoint, { method: "POST", body: await pushBody(s, JSON.stringify(data).slice(0, 3000)), headers: {
      Authorization: await vapidAuth(db, s.endpoint, url.origin), "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", TTL: "259200", Urgency: "normal" } });
    status = r.status; if(!r.ok) err = (status + " " + (await r.text().catch(() => ""))).slice(0, 160);
  }catch(e){ err = "network " + String((e && e.message) || e).slice(0, 120); }
  if(status === 404 || status === 410) await db.prepare(`DELETE FROM push_subs WHERE endpoint = ?`).bind(s.endpoint).run();
  else await db.prepare(`UPDATE push_subs SET ok = ?, err = ? WHERE endpoint = ?`).bind(err ? s.ok : Date.now(), err, s.endpoint).run();
  return { status, err };
}
async function pushTo(db, url, uid, data){
  const subs = (await db.prepare(`SELECT p.* FROM push_subs p JOIN sessions s ON s.hash = p.s_hash WHERE p.user_id = ? AND s.expires > ?`).bind(uid, Date.now()).all()).results;
  if(!subs.length) return [];
  const n = (await db.prepare(`SELECT COUNT(*) AS n FROM notifs WHERE user_id = ? AND seen = 0`).bind(uid).first()).n;
  return Promise.all(subs.map(s => pushSend(db, url, s, { ...data, n })));
}
// After a comment is saved: the same notices that went into 알림 go to each person's phones, without making the writer wait.
/* ---------- v48: 거래 글 보호. 12시간이 지나면 지우기·고치기는 관리자 승인 ---------- */
const FREE_MS = 12 * 3600000;
const REQ_KIND = { "del.post": "rqdel", "edit.post": "rqedit", "del.cmt": "rqcdel" };
const REQ_WHAT = { "del.post": "글 삭제", "edit.post": "글 수정", "del.cmt": "댓글 삭제" };
const locked = (u, created) => u.role !== "admin" && Date.now() - created > FREE_MS;
async function makeReq(ctx, db, url, u, r){
  const now = Date.now(), reason = cleanBody(r.reason, 200);
  const old = await db.prepare(`SELECT id FROM reqs WHERE user_id = ? AND kind = ? AND on_t = ? AND ref = ? AND status = 'wait'`).bind(u.id, r.kind, r.on, r.ref).first();
  if(old){
    await db.prepare(`UPDATE reqs SET data = ?, reason = ?, created = ? WHERE id = ?`).bind(r.data || "", reason, now, old.id).run();
    return json({ requested: r.kind, again: true }, 202);
  }
  if(await overLimit(db, "rq:" + u.id, 30, DAY)) return fail("slow_down", 429);
  if(await overCap(db, "rq")) return FULL();
  const id = rand(9), admins = (await db.prepare(`SELECT id FROM users WHERE role = 'admin' AND id <> ?`).bind(u.id).all()).results;
  const kk = r.kind + "." + r.on, body = reason || REQ_WHAT[kk];
  const nn = { actor: u.id, on: "trade", ref: r.post, cmt: r.on === "cmt" ? r.ref : "", body, now, rows: admins.map(a => [a.id, REQ_KIND[kk], rand(9)]) };
  await db.batch([
    db.prepare(`INSERT INTO reqs (id, user_id, kind, on_t, ref, post_id, data, reason, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`).bind(id, u.id, r.kind, r.on, r.ref, r.post, r.data || "", reason, now),
    ...nn.rows.map(([uid, kind, nid]) => db.prepare(`INSERT INTO notifs (id, user_id, kind, on_t, ref, cmt, actor, body, created) VALUES (?, ?, ?, 'trade', ?, ?, ?, ?, ?)`).bind(nid, uid, kind, r.post, nn.cmt, u.id, body.slice(0, 80), now)),
  ]);
  pushNotifs(ctx, db, url, nn, u, "거래 · " + REQ_WHAT[kk] + " 요청");
  return json({ requested: r.kind }, 202);
}
const reqOut = x => ({ id: x.id, kind: x.kind, on: x.on_t, ref: x.ref, post: x.post_id, reason: x.reason, created: x.created, status: x.status, done: x.done,
  data: x.data ? JSON.parse(x.data) : null, by: { id: x.user_id, name: x.r_name || "", island: x.r_island || "", fruit: x.r_fruit || "" }, cmt: x.c_body != null ? { body: x.c_body, created: x.c_created } : null,
  title: x.p_type ? { type: x.p_type, items: JSON.parse(x.p_items) } : null });
const REQ_SQL = `SELECT r.*, u.name AS r_name, u.island AS r_island, u.fruit AS r_fruit, c.body AS c_body, c.created AS c_created, p.type AS p_type, p.items AS p_items
  FROM reqs r LEFT JOIN users u ON u.id = r.user_id LEFT JOIN comments c ON r.on_t = 'cmt' AND c.id = r.ref LEFT JOIN posts p ON p.id = r.post_id`;
const delPostQs = (db, id) => [db.prepare(`DELETE FROM comments WHERE post_id = ?`).bind(id), db.prepare(`DELETE FROM posts WHERE id = ?`).bind(id),
  db.prepare(`DELETE FROM notifs WHERE on_t = 'trade' AND ref = ? AND kind NOT IN ('rqok', 'rqno')`).bind(id), db.prepare(`UPDATE reqs SET status = 'gone' WHERE post_id = ? AND status = 'wait'`).bind(id)];
const delCmtQs = (db, c) => [db.prepare(`DELETE FROM comments WHERE id = ?`).bind(c.id), db.prepare(`UPDATE posts SET cmts = MAX(0, cmts - 1) WHERE id = ?`).bind(c.post_id),
  db.prepare(`DELETE FROM notifs WHERE cmt = ? AND kind NOT IN ('rqok', 'rqno')`).bind(c.id), db.prepare(`UPDATE reqs SET status = 'gone' WHERE on_t = 'cmt' AND ref = ? AND status = 'wait'`).bind(c.id)];

function pushNotifs(ctx, db, url, n, actor, where){
  if(!n || !n.rows || !n.rows.length) return;
  const job = Promise.all(n.rows.map(([uid, kind, id]) => pushTo(db, url, uid, {
    t: `${actor.name || "친구"} 님이 ${NT_TEXT[kind] || "댓글을 달았어요"}`, b: `${where}\n“${[...n.body].slice(0, 120).join("")}”`,
    id, on: n.on, ref: n.ref, cmt: n.cmt, at: n.now }))).catch(() => {});
  if(ctx.waitUntil) ctx.waitUntil(job);
}

/* ---------- routes ---------- */
export async function onRequest(ctx){
  const { request: req, env } = ctx;
  const url = new URL(req.url);
  const path = url.pathname.replace(/^\/api\/?/, "").replace(/\/+$/, "");
  const m = req.method;
  try{
    if(path === "status") return json({ ready: !!env.DB });
    if(!env.DB) return fail("no_db", 503);
    await setup(env.DB);
    const db = env.DB;
    if(m === "GET" && path === "me"){ const u = await currentUser(req, env, url); if(u) await noteVisit(db, req, u.id); return json({ user: u ? pub(u) : null }); }
    if(m === "GET" && path === "sync") return getSync(req, env, url);
    let pm;
    if(m === "GET" && path === "posts"){
      const mine = url.searchParams.get("mine") === "1", before = intIn(url.searchParams.get("before"), 1, 9e15);
      let r;
      if(mine){
        const u = await currentUser(req, env, url); if(!u) return fail("signin", 401);
        r = await db.prepare(POST_SQL + ` AND p.user_id = ? AND p.updated < ? ORDER BY p.updated DESC LIMIT 100`).bind(u.id, before || 9e15).all();
      } else r = await db.prepare(POST_SQL + ` AND p.status = 'open' AND p.updated < ? ORDER BY p.updated DESC LIMIT 200`).bind(before || 9e15).all();
      return json({ posts: r.results.map(postOut), more: r.results.length >= (mine ? 100 : 200) });
    }
    if(m === "GET" && (pm = /^posts\/([A-Za-z0-9_-]{6,24})$/.exec(path))){
      const r = await db.prepare(POST_SQL + ` AND p.id = ?`).bind(pm[1]).first();
      if(!r) return fail("no_post", 404);
      const c = await db.prepare(cmtSql("comments", "post_id")).bind(pm[1]).all();
      const v = await currentUser(req, env, url);
      const rq = v ? (await db.prepare(REQ_SQL + ` WHERE r.post_id = ? AND r.status = 'wait'` + (v.role === "admin" ? "" : ` AND r.user_id = ?`) + ` ORDER BY r.created`)
        .bind(...(v.role === "admin" ? [pm[1]] : [pm[1], v.id])).all()).results.map(reqOut) : [];
      return json({ post: postOut(r), comments: c.results.map(cmtOut), reqs: rq });
    }
    if(m === "GET" && (pm = /^img\/(i\/[A-Za-z0-9_-]{12,24}\.(webp|jpg))$/.exec(path))){
      if(!env.IMG) return fail("no_store", 404);
      const o = await env.IMG.get(pm[1]); if(!o) return fail("no_img", 404);
      return new Response(o.body, { headers: { "Content-Type": pm[2] === "webp" ? "image/webp" : "image/jpeg", "Cache-Control": "public, max-age=31536000, immutable", "ETag": o.httpEtag } });
    }
    if(m === "GET" && path === "shows"){
      const kind = KINDS.includes(url.searchParams.get("kind")) ? url.searchParams.get("kind") : "", sort = url.searchParams.get("sort");
      const mine = url.searchParams.get("mine") === "1", page = intIn(url.searchParams.get("page"), 0, 1000) || 0;
      const where = [], args = [];
      if(kind){ where.push("s.kind = ?"); args.push(kind); }
      if(mine){ const me = await currentUser(req, env, url); if(!me) return fail("signin", 401); where.push("s.user_id = ?"); args.push(me.id); }
      const order = sort === "hot" ? "s.likes DESC, s.created DESC" : sort === "view" ? "s.views DESC, s.created DESC" : "s.created DESC";
      const r = await db.prepare(SHOW_SQL + where.map(w => " AND " + w).join("") + ` ORDER BY ${order} LIMIT 61 OFFSET ?`).bind(...args, page * 60).all();
      return json({ shows: r.results.slice(0, 60).map(showOut), more: r.results.length > 60, store: !!env.IMG });
    }
    if(m === "GET" && path === "shows/likes"){
      const me = await currentUser(req, env, url); if(!me) return json({ ids: [] });
      const r = await db.prepare(`SELECT show_id FROM show_likes WHERE user_id = ? ORDER BY created DESC LIMIT 3000`).bind(me.id).all();
      return json({ ids: r.results.map(x => x.show_id) });
    }
    if(m === "GET" && (pm = /^shows\/([A-Za-z0-9_-]{6,24})$/.exec(path))){
      const r = await db.prepare(SHOW_SQL + ` AND s.id = ?`).bind(pm[1]).first();
      if(!r) return fail("no_show", 404);
      const c = await db.prepare(cmtSql("show_cmts", "show_id")).bind(pm[1]).all();
      const me = await currentUser(req, env, url);
      const liked = me ? !!(await db.prepare(`SELECT 1 AS x FROM show_likes WHERE show_id = ? AND user_id = ?`).bind(pm[1], me.id).first()) : false;
      return json({ show: showOut(r), comments: c.results.map(cmtOut), liked });
    }
    if(m === "GET" && path === "notifs"){
      const me = await currentUser(req, env, url); if(!me) return fail("signin", 401);
      const n = (await db.prepare(`SELECT COUNT(*) AS n FROM notifs WHERE user_id = ? AND seen = 0`).bind(me.id).first()).n;
      if(url.searchParams.get("count") === "1") return json({ unread: n });
      const r = await db.prepare(NOTIF_SQL).bind(me.id).all();
      return json({ notifs: r.results.map(notifOut), unread: n });
    }
    if(m === "GET" && path === "push/key") return json({ key: (await vapidKeys(db)).pub });
    if(m !== "GET" && !sameSite(req, url)) return fail("origin", 403);
    const ip = req.headers.get("CF-Connecting-IP") || "local";
    if(m === "POST" && (pm = /^shows\/([A-Za-z0-9_-]{6,24})\/view$/.exec(path))){   // counted once a day for each connection
      if(!(await overLimit(db, "sv:" + ip + ":" + pm[1], 1, DAY))) await db.prepare(`UPDATE shows SET views = views + 1 WHERE id = ?`).bind(pm[1]).run();
      return json({ ok: true });
    }

    if(m === "POST" && path === "signup"){
      const b = await body(req);
      const login = cleanText(b.login).toLowerCase(), name = cleanText(b.name), island = cleanText(b.island), fruit = FRUITS.includes(b.fruit) ? b.fruit : "";
      if(!okLogin(login)) return fail("login_rule");
      if(!okPw(b.pw)) return fail("pw_rule");
      if(!okName(name) || !okName(island.replace(/\s+도$/, ""))) return fail("name_rule");
      if(await overLimit(db, "su:" + ip, 5, 3600000)) return fail("slow_down", 429);
      if(await overCap(db, "su")) return FULL();
      const id = rand(9), now = Date.now();
      try{
        await db.prepare(`INSERT INTO users (id, login, pw, name, island, fruit, role, created, seen)
            VALUES (?, ?, ?, ?, ?, ?, CASE WHEN (SELECT COUNT(*) FROM users) = 0 THEN 'admin' ELSE '' END, ?, ?)`)
          .bind(id, login, await hashPw(b.pw), name, island, fruit, now, now).run();
      }catch(e){ if(/UNIQUE/i.test(String(e.message))) return fail("login_taken", 409); throw e; }
      const u = await db.prepare(`SELECT * FROM users WHERE id = ?`).bind(id).first();
      await noteVisit(db, req, id);
      return json({ user: pub(u) }, 200, { "Set-Cookie": await newSession(env, url, id) });
    }

    if(m === "POST" && path === "login"){
      const b = await body(req), login = cleanText(b.login).toLowerCase(), now = Date.now();
      if(await overLimit(db, "li:" + ip, 30, 600000)) return fail("slow_down", 429);
      const u = okLogin(login) ? await db.prepare(`SELECT * FROM users WHERE login = ?`).bind(login).first() : null;
      if(!u){ await checkPw(String(b.pw || ""), "p2$" + PBKDF2_ITER + "$AAAAAAAAAAAAAAAAAAAAAA$AAAA"); return fail("wrong", 401); }
      if(u.banned) return fail("banned", 403);
      if(u.lock_until > now) return fail("locked", 429, { wait: Math.ceil((u.lock_until - now) / 60000) });
      if(!(await checkPw(String(b.pw || ""), u.pw))){
        const fails = u.fails + 1;
        await db.prepare(`UPDATE users SET fails = ?, lock_until = ? WHERE id = ?`).bind(fails >= MAX_FAILS ? 0 : fails, fails >= MAX_FAILS ? now + LOCK_MS : 0, u.id).run();
        return fail(fails >= MAX_FAILS ? "locked" : "wrong", fails >= MAX_FAILS ? 429 : 401, fails >= MAX_FAILS ? { wait: LOCK_MS / 60000 } : {});
      }
      await db.prepare(`UPDATE users SET fails = 0, lock_until = 0, seen = ? WHERE id = ?`).bind(now, u.id).run();
      await noteVisit(db, req, u.id);
      return json({ user: pub(u) }, 200, { "Set-Cookie": await newSession(env, url, u.id) });
    }

    if(m === "POST" && path === "logout"){
      const tok = readCookie(req, cookieName(url));
      if(tok){ const h = await sha256(tok); await db.batch([db.prepare(`DELETE FROM sessions WHERE hash = ?`).bind(h), db.prepare(`DELETE FROM push_subs WHERE s_hash = ?`).bind(h)]); }
      return json({ ok: true }, 200, { "Set-Cookie": sessionCookie(url, "", 0) });
    }

    // Everything below needs a signed-in person.
    const u = await currentUser(req, env, url);
    if(!u) return fail("signin", 401);

    // v42: this device's push subscription (turn on / off / send a test)
    if(m === "POST" && path === "push/sub"){
      const b = await body(req), ep = String(b.endpoint || ""), k = b.keys || {};
      let host = "";
      try{ const e = new URL(ep); host = e.protocol === "https:" ? e.hostname : env.PUSH_TEST && e.hostname === "127.0.0.1" ? "local" : ""; }catch(e){}
      const okKey = (v, n, first) => { try{ const a = ub64u(String(v || "")); return a.length === n && (first === undefined || a[0] === first); }catch(e){ return false; } };
      if(ep.length > 1000 || !(host === "local" || PUSH_HOSTS.test(host)) || !okKey(k.p256dh, 65, 4) || !okKey(k.auth, 16)) return fail("push_bad");
      if(await overLimit(db, "ps:" + u.id, 60, 3600000)) return fail("slow_down", 429);
      const qs = [];
      if(b.old && b.old !== ep) qs.push(db.prepare(`DELETE FROM push_subs WHERE endpoint = ? AND user_id = ?`).bind(String(b.old).slice(0, 1000), u.id));
      qs.push(db.prepare(`INSERT INTO push_subs (endpoint, user_id, s_hash, p256dh, auth, created) VALUES (?, ?, ?, ?, ?, ?)
          ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id, s_hash = excluded.s_hash, p256dh = excluded.p256dh, auth = excluded.auth, created = excluded.created, err = ''`)
        .bind(ep, u.id, u.s_hash, k.p256dh, k.auth, Date.now()));
      qs.push(db.prepare(`DELETE FROM push_subs WHERE user_id = ?1 AND endpoint NOT IN (SELECT endpoint FROM push_subs WHERE user_id = ?1 ORDER BY created DESC LIMIT 10)`).bind(u.id));
      await db.batch(qs);
      return json({ ok: true });
    }
    if(m === "POST" && path === "push/unsub"){
      const b = await body(req);
      await db.prepare(`DELETE FROM push_subs WHERE endpoint = ? AND user_id = ?`).bind(String(b.endpoint || "").slice(0, 1000), u.id).run();
      return json({ ok: true });
    }
    if(m === "POST" && path === "push/test"){
      const b = await body(req);
      const s = await db.prepare(`SELECT * FROM push_subs WHERE endpoint = ? AND user_id = ?`).bind(String(b.endpoint || "").slice(0, 1000), u.id).first();
      if(!s) return fail("push_none", 404);
      if(await overLimit(db, "pt:" + u.id, 10, 3600000)) return fail("slow_down", 429);
      const n = (await db.prepare(`SELECT COUNT(*) AS n FROM notifs WHERE user_id = ? AND seen = 0`).bind(u.id).first()).n;
      const r = await pushSend(db, url, s, { t: "도란도란 동물의숲", b: "알림이 잘 와요! 이제 내 글에 댓글이, 내 댓글에 답글이 달리면 이 기기로 알려 드려요.", id: "test", at: Date.now(), n });
      return r.err ? fail(r.status === 404 || r.status === 410 ? "push_gone" : "push_fail", 502, { why: r.err }) : json({ ok: true });
    }

    if(m === "POST" && path === "me"){
      const b = await body(req), name = cleanText(b.name), island = cleanText(b.island), fruit = FRUITS.includes(b.fruit) ? b.fruit : "";
      if(!okName(name) || !okName(island.replace(/\s+도$/, ""))) return fail("name_rule");
      await db.prepare(`UPDATE users SET name = ?, island = ?, fruit = ? WHERE id = ?`).bind(name, island, fruit, u.id).run();
      return json({ user: pub({ ...u, name, island, fruit }) });
    }

    if(m === "POST" && path === "password"){
      const b = await body(req);
      if(!okPw(b.pw)) return fail("pw_rule");
      if(!(await checkPw(String(b.old || ""), u.pw))) return fail("wrong", 401);
      await db.batch([
        db.prepare(`UPDATE users SET pw = ?, must_change = 0 WHERE id = ?`).bind(await hashPw(b.pw), u.id),
        db.prepare(`DELETE FROM sessions WHERE user_id = ? AND hash <> ?`).bind(u.id, u.s_hash),   // other devices sign in again
      ]);
      return json({ user: pub({ ...u, must_change: 0 }) });
    }

    if(m === "POST" && path === "leave"){
      const b = await body(req);
      if(!(await checkPw(String(b.pw || ""), u.pw))) return fail("wrong", 401);
      if(u.role === "admin" && (await db.prepare(`SELECT COUNT(*) AS n FROM users WHERE login NOT LIKE '~%'`).first()).n > 1) return fail("admin_last", 409);
      // v48: 글·댓글·자랑·추천은 남기고 사람 정보만 지움
      await db.batch([
        db.prepare(`DELETE FROM sync WHERE user_id = ?`).bind(u.id),
        db.prepare(`DELETE FROM visits WHERE user_id = ?`).bind(u.id),
        db.prepare(`DELETE FROM push_subs WHERE user_id = ?`).bind(u.id),
        db.prepare(`DELETE FROM notifs WHERE user_id = ?`).bind(u.id),
        db.prepare(`UPDATE reqs SET status = 'gone' WHERE user_id = ? AND status = 'wait'`).bind(u.id),
        db.prepare(`DELETE FROM sessions WHERE user_id = ?`).bind(u.id),
        db.prepare(`UPDATE users SET login = ?, pw = '!', name = '탈퇴한 친구', island = '', fruit = '', role = '', must_change = 0, seen = ? WHERE id = ?`).bind("~" + u.id, Date.now(), u.id),
      ]);
      return json({ ok: true }, 200, { "Set-Cookie": sessionCookie(url, "", 0) });
    }

    if(m === "PUT" && path === "sync"){
      const b = await body(req), code = String(b.code || ""), base = Math.max(0, Math.floor(+b.base || 0)), now = Date.now();
      if(!/^AC[01]\.[A-Za-z0-9_-]+$/.test(code) || code.length > MAX_CODE) return fail("bad_code");
      if(await overLimit(db, "sy:" + u.id, 600, 3600000)) return fail("slow_down", 429);
      if(await overCap(db, "sy")) return FULL();
      const r = base === 0
        ? await db.prepare(`INSERT INTO sync (user_id, rev, code, updated) VALUES (?, 1, ?, ?) ON CONFLICT(user_id) DO NOTHING`).bind(u.id, code, now).run()
        : await db.prepare(`UPDATE sync SET rev = rev + 1, code = ?, updated = ? WHERE user_id = ? AND rev = ?`).bind(code, now, u.id, base).run();
      if(!r.meta.changes){ const cur = await db.prepare(`SELECT rev, code, updated FROM sync WHERE user_id = ?`).bind(u.id).first(); return fail("conflict", 409, cur || { rev: 0 }); }
      return json({ rev: base + 1, updated: now });
    }

    if(m === "POST" && path === "posts"){
      const v = await postInput(await body(req)); if(v.err) return fail(v.err);
      if(await overLimit(db, "po:" + u.id, 30, DAY)) return fail("slow_down", 429);
      if(await overCap(db, "po")) return FULL();
      const id = rand(9), now = Date.now();
      await db.prepare(`INSERT INTO posts (id, user_id, type, items, pay, body, created, updated) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
        .bind(id, u.id, v.type, JSON.stringify(v.items), JSON.stringify(v.pay), v.body, now, now).run();
      return json({ post: postOut({ id, user_id: u.id, ...v, items: JSON.stringify(v.items), pay: JSON.stringify(v.pay), status: "open", cmts: 0, created: now, updated: now, a_name: u.name, a_island: u.island, a_fruit: u.fruit }) });
    }
    if((pm = /^posts\/([A-Za-z0-9_-]{6,24})(\/comments)?$/.exec(path))){
      const p = await db.prepare(`SELECT * FROM posts WHERE id = ?`).bind(pm[1]).first();
      if(!p) return fail("no_post", 404);
      const own = p.user_id === u.id, admin = u.role === "admin", now = Date.now();
      if(pm[2]){
        if(m !== "POST") return fail("not_found", 404);
        const b = await body(req), text = cleanBody(b.body, 300);
        if(!text) return fail("empty");
        if(hasCash(text)) return fail("cash");
        const rt = await replyTarget(db, "comments", "post_id", p.id, b.reply); if(!rt) return fail("no_parent", 404);
        if(await overLimit(db, "cm:" + u.id, 200, DAY)) return fail("slow_down", 429);
        if(await overCap(db, "cm")) return FULL();
        const id = rand(9), nn = { actor: u.id, owner: p.user_id, to: rt.to, parent: rt.parent, on: "trade", ref: p.id, cmt: id, body: text, now };
        await db.batch([
          db.prepare(`INSERT INTO comments (id, post_id, user_id, body, created, parent, to_user) VALUES (?, ?, ?, ?, ?, ?, ?)`).bind(id, p.id, u.id, text, now, rt.parent, rt.to),
          db.prepare(`UPDATE posts SET cmts = cmts + 1 WHERE id = ?`).bind(p.id),
          ...notifyQs(db, nn),
        ]);
        pushNotifs(ctx, db, url, nn, u, "거래 · " + (TYPE_NAME[p.type] || "글"));
        const tn = rt.to ? await db.prepare(`SELECT name FROM users WHERE id = ?`).bind(rt.to).first() : null;
        return json({ comment: { id, body: text, created: now, author: { id: u.id, name: u.name, island: u.island, fruit: u.fruit }, parent: rt.parent, to: rt.to ? { id: rt.to, name: (tn && tn.name) || "" } : null } });
      }
      if(m === "DELETE"){
        if(!own && !admin) return fail("not_yours", 403);
        if(locked(u, p.created)){ const b = await body(req).catch(() => ({})); return makeReq(ctx, db, url, u, { kind: "del", on: "post", ref: p.id, post: p.id, reason: b && b.reason }); }
        await db.batch(delPostQs(db, p.id));
        return json({ ok: true });
      }
      if(m === "POST"){
        if(!own && !admin) return fail("not_yours", 403);   // v41: the admin may edit too
        const b = await body(req);
        if(b.status && !b.items){
          if(!["open", "done"].includes(b.status)) return fail("status");
          await db.prepare(`UPDATE posts SET status = ?, updated = ? WHERE id = ?`).bind(b.status, now, p.id).run();
        } else {
          const v = await postInput(b); if(v.err) return fail(v.err);
          if(locked(u, p.created)) return makeReq(ctx, db, url, u, { kind: "edit", on: "post", ref: p.id, post: p.id, data: JSON.stringify(v), reason: b.reason });
          await db.prepare(`UPDATE posts SET type = ?, items = ?, pay = ?, body = ?, updated = ? WHERE id = ?`).bind(v.type, JSON.stringify(v.items), JSON.stringify(v.pay), v.body, now, p.id).run();
        }
        const r = await db.prepare(POST_SQL + ` AND p.id = ?`).bind(p.id).first();
        return json({ post: postOut(r) });
      }
    }
    if(m === "POST" && path === "notifs/read"){
      const b = await body(req), ids = Array.isArray(b.ids) ? b.ids.slice(0, 100).map(String) : null;
      if(ids && ids.length) await db.prepare(`UPDATE notifs SET seen = 1 WHERE user_id = ? AND id IN (${ids.map(() => "?").join(",")})`).bind(u.id, ...ids).run();
      else await db.prepare(`UPDATE notifs SET seen = 1 WHERE user_id = ? AND seen = 0`).bind(u.id).run();
      return json({ ok: true });
    }
    if(m === "DELETE" && (pm = /^comments\/([A-Za-z0-9_-]{6,24})$/.exec(path))){
      const c = await db.prepare(`SELECT * FROM comments WHERE id = ?`).bind(pm[1]).first();
      if(!c) return fail("no_comment", 404);
      if(c.user_id !== u.id && u.role !== "admin"){
        const p = await db.prepare(`SELECT user_id FROM posts WHERE id = ?`).bind(c.post_id).first();
        if(!p || p.user_id !== u.id) return fail("not_yours", 403);   // the post's author may tidy comments on their own post
      }
      if(locked(u, c.created)){ const b = await body(req).catch(() => ({})); return makeReq(ctx, db, url, u, { kind: "del", on: "cmt", ref: c.id, post: c.post_id, reason: b && b.reason }); }
      await db.batch(delCmtQs(db, c));
      return json({ ok: true });
    }

    if(m === "POST" && path === "img"){
      if(!env.IMG) return fail("no_store", 503);
      const a = new Uint8Array(await req.arrayBuffer());
      if(a.length > MAX_IMG) return fail("too_big", 413);
      const ext = sniffImg(a); if(!ext) return fail("not_img");
      if(await overLimit(db, "im:" + u.id, 80, DAY)) return fail("slow_down", 429);
      if(await overCap(db, "im")) return FULL();
      const key = `i/${rand(12)}.${ext}`;
      await env.IMG.put(key, a, { httpMetadata: { contentType: ext === "webp" ? "image/webp" : "image/jpeg" }, customMetadata: { u: u.id } });
      return json({ key });
    }
    if(m === "POST" && path === "shows"){
      const v = await showInput(await body(req), env, u); if(v.err) return fail(v.err);
      if(await overLimit(db, "sh:" + u.id, 20, DAY)) return fail("slow_down", 429);
      if(await overCap(db, "sh")) return FULL();
      const id = rand(9), now = Date.now();
      await db.prepare(`INSERT INTO shows (id, user_id, kind, title, body, code, imgs, items, created, updated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .bind(id, u.id, v.kind, v.title, v.body, v.code, JSON.stringify(v.imgs), JSON.stringify(v.items), now, now).run();
      const r = await db.prepare(SHOW_SQL + ` AND s.id = ?`).bind(id).first();
      return json({ show: showOut(r) });
    }
    if((pm = /^shows\/([A-Za-z0-9_-]{6,24})(\/comments|\/like)?$/.exec(path))){
      const x = await db.prepare(`SELECT * FROM shows WHERE id = ?`).bind(pm[1]).first();
      if(!x) return fail("no_show", 404);
      const own = x.user_id === u.id, admin = u.role === "admin", now = Date.now();
      if(pm[2] === "/like"){
        if(m !== "POST") return fail("not_found", 404);
        const on = !!(await body(req)).on;
        if(on){ if(await overLimit(db, "lk:" + u.id, 500, DAY)) return fail("slow_down", 429); if(await overCap(db, "lk")) return FULL(); await db.prepare(`INSERT INTO show_likes (show_id, user_id, created) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`).bind(x.id, u.id, now).run(); }
        else await db.prepare(`DELETE FROM show_likes WHERE show_id = ? AND user_id = ?`).bind(x.id, u.id).run();
        const n = await db.prepare(`UPDATE shows SET likes = (SELECT COUNT(*) FROM show_likes WHERE show_id = ?1) WHERE id = ?1 RETURNING likes`).bind(x.id).first();
        return json({ likes: n.likes, liked: on });
      }
      if(pm[2] === "/comments"){
        if(m !== "POST") return fail("not_found", 404);
        const b = await body(req), text = cleanBody(b.body, 300);
        if(!text) return fail("empty");
        const rt = await replyTarget(db, "show_cmts", "show_id", x.id, b.reply); if(!rt) return fail("no_parent", 404);
        if(await overLimit(db, "cm:" + u.id, 200, DAY)) return fail("slow_down", 429);
        if(await overCap(db, "cm")) return FULL();
        const id = rand(9), nn = { actor: u.id, owner: x.user_id, to: rt.to, parent: rt.parent, on: "show", ref: x.id, cmt: id, body: text, now };
        await db.batch([
          db.prepare(`INSERT INTO show_cmts (id, show_id, user_id, body, created, parent, to_user) VALUES (?, ?, ?, ?, ?, ?, ?)`).bind(id, x.id, u.id, text, now, rt.parent, rt.to),
          db.prepare(`UPDATE shows SET cmts = cmts + 1 WHERE id = ?`).bind(x.id),
          ...notifyQs(db, nn),
        ]);
        pushNotifs(ctx, db, url, nn, u, "자랑 · " + (x.title || KIND_NAME[x.kind] || "글"));
        const tn = rt.to ? await db.prepare(`SELECT name FROM users WHERE id = ?`).bind(rt.to).first() : null;
        return json({ comment: { id, body: text, created: now, author: { id: u.id, name: u.name, island: u.island, fruit: u.fruit }, parent: rt.parent, to: rt.to ? { id: rt.to, name: (tn && tn.name) || "" } : null } });
      }
      if(m === "DELETE"){
        if(!own && !admin) return fail("not_yours", 403);
        await db.batch([
          db.prepare(`DELETE FROM show_cmts WHERE show_id = ?`).bind(x.id), db.prepare(`DELETE FROM show_likes WHERE show_id = ?`).bind(x.id),
          db.prepare(`DELETE FROM notifs WHERE on_t = 'show' AND ref = ?`).bind(x.id),
          db.prepare(`DELETE FROM shows WHERE id = ?`).bind(x.id),
        ]);
        const keys = imgKeys(JSON.parse(x.imgs)); if(env.IMG && keys.length) await env.IMG.delete(keys);
        return json({ ok: true });
      }
      if(m === "POST"){
        if(!own && !admin) return fail("not_yours", 403);   // v41: the admin may edit too
        const v = await showInput(await body(req), env, u, x.user_id); if(v.err) return fail(v.err);
        await db.prepare(`UPDATE shows SET kind = ?, title = ?, body = ?, code = ?, imgs = ?, items = ?, updated = ? WHERE id = ?`)
          .bind(v.kind, v.title, v.body, v.code, JSON.stringify(v.imgs), JSON.stringify(v.items), now, x.id).run();
        const keep = new Set(imgKeys(v.imgs)), drop = imgKeys(JSON.parse(x.imgs)).filter(k => !keep.has(k));
        if(env.IMG && drop.length) await env.IMG.delete(drop);
        const r = await db.prepare(SHOW_SQL + ` AND s.id = ?`).bind(x.id).first();
        return json({ show: showOut(r) });
      }
    }
    if(m === "DELETE" && (pm = /^scmts\/([A-Za-z0-9_-]{6,24})$/.exec(path))){
      const c = await db.prepare(`SELECT c.*, s.user_id AS owner FROM show_cmts c JOIN shows s ON s.id = c.show_id WHERE c.id = ?`).bind(pm[1]).first();
      if(!c) return fail("no_comment", 404);
      if(c.user_id !== u.id && c.owner !== u.id && u.role !== "admin") return fail("not_yours", 403);
      await db.batch([db.prepare(`DELETE FROM show_cmts WHERE id = ?`).bind(c.id), db.prepare(`UPDATE shows SET cmts = MAX(0, cmts - 1) WHERE id = ?`).bind(c.show_id),
        db.prepare(`DELETE FROM notifs WHERE cmt = ?`).bind(c.id)]);
      return json({ ok: true });
    }

    if(path.startsWith("admin/")){
      if(u.role !== "admin") return fail("not_admin", 403);
      if(m === "GET" && path === "admin/users"){
        const since = kDay(Date.now() - 29 * DAY);
        const r = await db.prepare(`SELECT u.id, u.login, u.name, u.island, u.fruit, u.role, u.must_change, u.created, u.seen, u.banned,
            (SELECT COUNT(*) FROM visits v WHERE v.user_id = u.id AND v.day >= ?) AS d30,
            (SELECT MAX(last) FROM visits v WHERE v.user_id = u.id) AS lastv,
            (SELECT COUNT(*) FROM posts p WHERE p.user_id = u.id) AS np,
            (SELECT COUNT(*) FROM shows s WHERE s.user_id = u.id) AS ns,
            (SELECT COUNT(*) FROM comments c WHERE c.user_id = u.id) + (SELECT COUNT(*) FROM show_cmts c WHERE c.user_id = u.id) AS nc,
            (SELECT updated FROM sync y WHERE y.user_id = u.id) AS synced
          FROM users u WHERE u.login NOT LIKE '~%' ORDER BY u.created`).bind(since).all();
        const now = Date.now(), caps = {};
        for(const k in CAPS) caps[k] = [0, CAPS[k]];
        for(const h of (await db.prepare(`SELECT k, n FROM hits WHERE k LIKE 'cap:%' AND until > ?`).bind(now).all()).results){ const k = h.k.slice(4); if(caps[k]) caps[k][0] = Math.min(h.n, CAPS[k]); }
        return json({ caps, users: r.results.map(x => ({ ...pub(x), seen: Math.max(x.seen || 0, x.lastv || 0), banned: !!x.banned, d30: x.d30, posts: x.np, shows: x.ns, cmts: x.nc, synced: x.synced || 0 })) });
      }
      if(m === "GET" && (pm = /^admin\/users\/([A-Za-z0-9_-]{6,24})$/.exec(path))){
        const t = await db.prepare(`SELECT * FROM users WHERE id = ?`).bind(pm[1]).first();
        if(!t) return fail("no_user", 404);
        const all = q => db.prepare(q).bind(t.id).all().then(r => r.results);
        const [visits, sync, posts, shows, pc, sc, likes, sess] = await Promise.all([
          all(`SELECT day, first, last, n, dev FROM visits WHERE user_id = ? ORDER BY day DESC LIMIT 120`),
          db.prepare(`SELECT rev, code, updated FROM sync WHERE user_id = ?`).bind(t.id).first(),
          all(`SELECT p.*, '' AS a_name, '' AS a_island, '' AS a_fruit FROM posts p WHERE p.user_id = ? ORDER BY p.created DESC LIMIT 200`),
          all(`SELECT s.*, '' AS a_name, '' AS a_island, '' AS a_fruit FROM shows s WHERE s.user_id = ? ORDER BY s.created DESC LIMIT 200`),
          all(`SELECT c.id, c.body, c.created, c.post_id, p.type, p.items FROM comments c LEFT JOIN posts p ON p.id = c.post_id WHERE c.user_id = ? ORDER BY c.created DESC LIMIT 100`),
          all(`SELECT c.id, c.body, c.created, c.show_id, s.kind, s.title FROM show_cmts c LEFT JOIN shows s ON s.id = c.show_id WHERE c.user_id = ? ORDER BY c.created DESC LIMIT 100`),
          db.prepare(`SELECT COUNT(*) AS n FROM show_likes WHERE user_id = ?`).bind(t.id).first(),
          db.prepare(`SELECT COUNT(*) AS n, MAX(created) AS last FROM sessions WHERE user_id = ? AND expires > ?`).bind(t.id, Date.now()).first(),
        ]);
        return json({
          user: { ...pub(t), seen: t.seen, banned: !!t.banned, fails: t.fails, locked: t.lock_until > Date.now() },
          visits, sync: sync || null,
          posts: posts.map(postOut), shows: shows.map(showOut),
          comments: [...pc.map(c => ({ id: c.id, body: c.body, created: c.created, on: "trade", ref: c.post_id, type: c.type || "", items: c.items ? JSON.parse(c.items) : [] })),
                     ...sc.map(c => ({ id: c.id, body: c.body, created: c.created, on: "show", ref: c.show_id, kind: c.kind || "", title: c.title || "" }))].sort((a, b) => b.created - a.created).slice(0, 100),
          likesGiven: likes.n, devices: sess.n, lastSignin: sess.last || 0,
        });
      }
      if(m === "GET" && path === "admin/reqs"){
        const w = await db.prepare(REQ_SQL + ` WHERE r.status = 'wait' ORDER BY r.created`).all();
        const d = await db.prepare(REQ_SQL + ` WHERE r.status IN ('ok', 'no') ORDER BY r.done DESC LIMIT 30`).all();
        return json({ wait: w.results.map(reqOut), done: d.results.map(reqOut) });
      }
      if(m === "POST" && (pm = /^admin\/reqs\/([A-Za-z0-9_-]{6,24})$/.exec(path))){
        const b = await body(req), r = await db.prepare(`SELECT * FROM reqs WHERE id = ?`).bind(pm[1]).first();
        if(!r || r.status !== "wait") return fail("no_req", 404);
        const ok = !!b.ok, now = Date.now(), qs = [];
        if(ok){
          if(r.on_t === "post"){
            const p = await db.prepare(`SELECT id FROM posts WHERE id = ?`).bind(r.ref).first(); if(!p) return fail("no_post", 404);
            if(r.kind === "del") qs.push(...delPostQs(db, p.id));
            else { const v = await postInput(JSON.parse(r.data || "{}")); if(v.err) return fail(v.err);
              qs.push(db.prepare(`UPDATE posts SET type = ?, items = ?, pay = ?, body = ?, updated = ? WHERE id = ?`).bind(v.type, JSON.stringify(v.items), JSON.stringify(v.pay), v.body, now, p.id)); }
          } else {
            const c = await db.prepare(`SELECT * FROM comments WHERE id = ?`).bind(r.ref).first(); if(!c) return fail("no_comment", 404);
            qs.push(...delCmtQs(db, c));
          }
        }
        const what = REQ_WHAT[r.kind + "." + r.on_t], kind = ok ? "rqok" : "rqno", nid = rand(9);
        qs.push(db.prepare(`UPDATE reqs SET status = ?, done = ?, done_by = ? WHERE id = ?`).bind(ok ? "ok" : "no", now, u.id, r.id),
          db.prepare(`DELETE FROM notifs WHERE on_t = 'trade' AND ref = ? AND kind IN ('rqdel', 'rqedit', 'rqcdel') AND actor = ?`).bind(r.post_id, r.user_id));
        if(r.user_id !== u.id) qs.push(db.prepare(`INSERT INTO notifs (id, user_id, kind, on_t, ref, cmt, actor, body, created) VALUES (?, ?, ?, 'trade', ?, '', ?, ?, ?)`).bind(nid, r.user_id, kind, r.post_id, u.id, what, now));
        await db.batch(qs);
        if(r.user_id !== u.id) pushNotifs(ctx, db, url, { on: "trade", ref: r.post_id, cmt: "", body: what, now, rows: [[r.user_id, kind, nid]] }, u, "거래 · " + what + " 요청");
        return json({ ok: true, status: ok ? "ok" : "no" });
      }
      if(m === "POST" && path === "admin/reset"){
        const b = await body(req), t = await db.prepare(`SELECT id, role FROM users WHERE id = ?`).bind(String(b.id || "")).first();
        if(!t) return fail("no_user", 404);
        if(t.id === u.id) return fail("self");
        const ABC = "abcdefghjkmnpqrstuvwxyz23456789", bytes = crypto.getRandomValues(new Uint8Array(10));
        const temp = [...bytes].map(x => ABC[x % ABC.length]).join("");
        await db.batch([
          db.prepare(`UPDATE users SET pw = ?, must_change = 1, fails = 0, lock_until = 0 WHERE id = ?`).bind(await hashPw(temp), t.id),
          db.prepare(`DELETE FROM sessions WHERE user_id = ?`).bind(t.id),
        ]);
        return json({ temp });
      }
    }
    return fail("not_found", 404);
  }catch(e){
    if(e && e.status) return fail(e.message, e.status);
    return fail("server", 500, { detail: String((e && e.message) || e).slice(0, 200) });
  }
}

async function getSync(req, env, url){
  const u = await currentUser(req, env, url); if(!u) return fail("signin", 401);
  const r = await env.DB.prepare(`SELECT rev, code, updated FROM sync WHERE user_id = ?`).bind(u.id).first();
  return json(r || { rev: 0 });
}
