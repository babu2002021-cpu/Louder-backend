// Louder backend: auth, wallet, calls with per-minute billing, host earnings, payouts.
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { Pool } = require('pg');
const { RtcTokenBuilder, RtcRole } = require('agora-token');

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'change-me';
const DEV = process.env.DEV_MODE !== 'false';          // DEV: fixed OTP 123456, free test coins, hosts auto-approved
const ADMIN_KEY = process.env.ADMIN_KEY || '';
const AGORA_APP_ID = process.env.AGORA_APP_ID || '';
const AGORA_CERT = process.env.AGORA_APP_CERTIFICATE || '';
const SHARE = parseFloat(process.env.HOST_SHARE || '0.5');       // host share of call revenue
const COIN_PAISE = parseInt(process.env.COIN_PAISE || '100', 10); // 1 coin = Rs 1
const RZP_KEY = process.env.RAZORPAY_KEY_ID || '';
const RZP_SECRET = process.env.RAZORPAY_KEY_SECRET || '';
const MIN_WITHDRAW = 4000; // paise = Rs 40

const PACKS = [
  { id: 1, coins: 50, bonus: 0, price: 4900 },
  { id: 2, coins: 120, bonus: 10, price: 9900 },
  { id: 3, coins: 300, bonus: 40, price: 24900 },
  { id: 4, coins: 700, bonus: 120, price: 49900 },
];

const dbUrl = process.env.DATABASE_URL || '';
const pool = new Pool({
  connectionString: dbUrl,
  ssl: dbUrl && !/localhost|127\.0\.0\.1/.test(dbUrl) ? { rejectUnauthorized: false } : false,
});
const q = (t, p) => pool.query(t, p);

// ---------- Push notifications (Firebase Cloud Messaging) ----------
let fcm = null;
try {
  if (process.env.FIREBASE_SERVICE_ACCOUNT) {
    const fb = require('firebase-admin');
    fb.initializeApp({ credential: fb.credential.cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT)) });
    fcm = fb.messaging();
    console.log('FCM push is ready');
  } else console.log('FCM push is off (FIREBASE_SERVICE_ACCOUNT not set)');
} catch (e) { console.error('FCM init failed:', e.message); }

async function pushIncoming(hostId, callId, kind, callerName) {
  if (!fcm) return;
  try {
    const r = await q('SELECT fcm_token FROM users WHERE id=$1', [hostId]);
    const token = r.rows[0] && r.rows[0].fcm_token;
    if (!token) return;
    await fcm.send({
      token,
      data: { type: 'incoming_call', callId: String(callId), caller: String(callerName), kind: String(kind) },
      android: { priority: 'high', ttl: 40000 },
    });
  } catch (e) {
    console.error('push failed:', e.code || e.message);
    if (e.code === 'messaging/registration-token-not-registered')
      await q('UPDATE users SET fcm_token=NULL WHERE id=$1', [hostId]).catch(() => {});
  }
}
const httpErr = (status, message) => Object.assign(new Error(message), { status });
const wrap = (fn) => (req, res) => fn(req, res).catch((e) => {
  if (!e.status) console.error(e);
  res.status(e.status || 500).json({ error: e.status ? e.message : 'Server error' });
});
async function withTx(fn) {
  const c = await pool.connect();
  try { await c.query('BEGIN'); const r = await fn(c); await c.query('COMMIT'); return r; }
  catch (e) { await c.query('ROLLBACK'); throw e; }
  finally { c.release(); }
}

const SCHEMA = `
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  phone TEXT UNIQUE NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('user','host')),
  display_name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE IF NOT EXISTS host_profiles (
  user_id UUID PRIMARY KEY REFERENCES users(id),
  kyc_status TEXT NOT NULL DEFAULT 'pending',
  is_online BOOLEAN NOT NULL DEFAULT false,
  last_seen TIMESTAMPTZ DEFAULT now(),
  coins_per_min INTEGER NOT NULL DEFAULT 6,
  rating NUMERIC(2,1) NOT NULL DEFAULT 4.8,
  languages TEXT[] NOT NULL DEFAULT '{Tamil}'
);
CREATE TABLE IF NOT EXISTS wallets (
  user_id UUID PRIMARY KEY REFERENCES users(id),
  coins INTEGER NOT NULL DEFAULT 0 CHECK (coins >= 0),
  earnings_paise INTEGER NOT NULL DEFAULT 0 CHECK (earnings_paise >= 0)
);
CREATE TABLE IF NOT EXISTS ledger (
  id BIGSERIAL PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id),
  kind TEXT NOT NULL,
  coins_delta INTEGER NOT NULL DEFAULT 0,
  paise_delta INTEGER NOT NULL DEFAULT 0,
  ref_id TEXT,
  created_at TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE IF NOT EXISTS calls (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  caller_id UUID NOT NULL REFERENCES users(id),
  host_id UUID NOT NULL REFERENCES users(id),
  kind TEXT NOT NULL CHECK (kind IN ('voice','video')),
  channel TEXT NOT NULL,
  rate_coins_per_min INTEGER NOT NULL,
  host_paise_per_min INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'ringing',
  billed_minutes INTEGER NOT NULL DEFAULT 0,
  end_reason TEXT,
  hb_caller TIMESTAMPTZ DEFAULT now(),
  hb_host TIMESTAMPTZ DEFAULT now(),
  created_at TIMESTAMPTZ DEFAULT now(),
  started_at TIMESTAMPTZ,
  ended_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS payouts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  host_id UUID NOT NULL REFERENCES users(id),
  amount_paise INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'requested',
  created_at TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE IF NOT EXISTS payments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id),
  pack_id INTEGER NOT NULL,
  order_id TEXT UNIQUE,
  payment_id TEXT UNIQUE,
  amount_paise INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'created',
  created_at TIMESTAMPTZ DEFAULT now()
);
ALTER TABLE users ADD COLUMN IF NOT EXISTS fcm_token TEXT;
CREATE TABLE IF NOT EXISTS blocks (blocker_id UUID NOT NULL, blocked_id UUID NOT NULL, PRIMARY KEY (blocker_id, blocked_id));
CREATE TABLE IF NOT EXISTS reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  reporter_id UUID NOT NULL, reported_id UUID NOT NULL, call_id UUID, reason TEXT,
  status TEXT NOT NULL DEFAULT 'open', created_at TIMESTAMPTZ DEFAULT now()
);
`;

const app = express();
app.use(cors());
app.use(express.json());

function auth(role) {
  return (req, res, next) => {
    try {
      const t = (req.headers.authorization || '').replace('Bearer ', '');
      req.user = jwt.verify(t, JWT_SECRET);
      if (role && req.user.role !== role) return res.status(403).json({ error: 'Wrong account type' });
      next();
    } catch { res.status(401).json({ error: 'Please log in again' }); }
  };
}
const admin = (req, res, next) =>
  ADMIN_KEY && req.headers['x-admin-key'] === ADMIN_KEY ? next() : res.status(401).json({ error: 'Admin only' });

app.get('/health', (_req, res) => res.json({ ok: true, dev: DEV }));

// ---------- Auth ----------
const otps = new Map();
app.post('/auth/otp/send', wrap(async (req, res) => {
  const phone = String(req.body.phone || '');
  if (!/^\d{10}$/.test(phone)) throw httpErr(400, 'Enter a 10 digit phone number');
  if (!DEV) throw httpErr(501, 'SMS provider is not configured yet');
  otps.set(phone, { otp: '123456', exp: Date.now() + 10 * 60 * 1000 });
  res.json({ ok: true, devOtp: '123456' });
}));

app.post('/auth/otp/verify', wrap(async (req, res) => {
  const { phone, otp, role, name, adult, languages } = req.body;
  if (!/^\d{10}$/.test(String(phone || ''))) throw httpErr(400, 'Enter a 10 digit phone number');
  if (!['user', 'host'].includes(role)) throw httpErr(400, 'Choose user or host');
  if (adult !== true) throw httpErr(400, 'You must be 18 or older');
  const rec = otps.get(phone);
  if (!rec || rec.otp !== String(otp) || rec.exp < Date.now()) throw httpErr(400, 'Wrong or expired OTP');
  otps.delete(phone);
  let u = (await q('SELECT * FROM users WHERE phone=$1', [phone])).rows[0];
  if (u && u.role !== role) throw httpErr(409, `This number is registered as a ${u.role}`);
  if (u && u.status !== 'active') throw httpErr(403, 'Account suspended');
  if (!u) {
    const langs = Array.isArray(languages) && languages.length ? languages : ['Tamil'];
    u = await withTx(async (c) => {
      const r = await c.query('INSERT INTO users(phone, role, display_name) VALUES($1,$2,$3) RETURNING *',
        [phone, role, (name || '').trim() || (role === 'host' ? 'Host' : 'User') + phone.slice(-4)]);
      await c.query('INSERT INTO wallets(user_id, coins) VALUES($1,$2)', [r.rows[0].id, DEV && role === 'user' ? 100 : 0]);
      if (role === 'host')
        await c.query('INSERT INTO host_profiles(user_id, kyc_status, languages) VALUES($1,$2,$3)',
          [r.rows[0].id, DEV ? 'approved' : 'pending', langs]);
      return r.rows[0];
    });
  }
  const token = jwt.sign({ id: u.id, role: u.role }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ token, user: { id: u.id, role: u.role, name: u.display_name } });
}));

async function todayPaise(id) {
  const r = await q(`SELECT COALESCE(SUM(paise_delta),0)::int AS t FROM ledger
    WHERE user_id=$1 AND kind='call_earning'
    AND created_at >= (date_trunc('day', now() AT TIME ZONE 'Asia/Kolkata') AT TIME ZONE 'Asia/Kolkata')`, [id]);
  return r.rows[0].t;
}

app.get('/me', auth(), wrap(async (req, res) => {
  const r = await q(`SELECT u.display_name AS name, u.role, w.coins, w.earnings_paise,
    COALESCE((SELECT hp.is_online FROM host_profiles hp WHERE hp.user_id=u.id), false) AS online
    FROM users u JOIN wallets w ON w.user_id=u.id WHERE u.id=$1`, [req.user.id]);
  if (!r.rows[0]) throw httpErr(401, 'Please log in again');
  res.json({ ...r.rows[0], today_paise: await todayPaise(req.user.id) });
}));

app.post('/me/fcm', auth(), wrap(async (req, res) => {
  const t = String(req.body.token || '').slice(0, 400);
  if (!t) throw httpErr(400, 'Missing token');
  await q('UPDATE users SET fcm_token=NULL WHERE fcm_token=$1 AND id<>$2', [t, req.user.id]);
  await q('UPDATE users SET fcm_token=$1 WHERE id=$2', [t, req.user.id]);
  res.json({ ok: true });
}));
app.delete('/me/fcm', auth(), wrap(async (req, res) => {
  await q('UPDATE users SET fcm_token=NULL WHERE id=$1', [req.user.id]);
  res.json({ ok: true });
}));

// ---------- User side ----------
app.get('/packs', (_req, res) => res.json(PACKS));

app.get('/hosts', auth('user'), wrap(async (req, res) => {
  const lang = req.query.lang ? String(req.query.lang) : null;
  const r = await q(`SELECT u.id, u.display_name, h.coins_per_min, h.rating::float AS rating, h.languages
    FROM host_profiles h JOIN users u ON u.id=h.user_id
    WHERE h.kyc_status='approved' AND h.is_online AND (h.last_seen > now() - interval '45 seconds' OR (u.fcm_token IS NOT NULL AND h.last_seen > now() - interval '12 hours')) AND u.status='active'
    AND NOT EXISTS (SELECT 1 FROM calls c WHERE c.host_id=u.id AND c.status IN ('ringing','active'))
    AND NOT EXISTS (SELECT 1 FROM blocks b WHERE b.blocker_id=u.id AND b.blocked_id=$1)
    AND ($2::text IS NULL OR $2 = ANY(h.languages))
    ORDER BY h.coins_per_min, u.display_name`, [req.user.id, lang]);
  res.json(r.rows);
}));

// Test top-up (DEV only). Real UPI payments use /payments/order + /payments/verify below.
app.post('/dev/credit', auth('user'), wrap(async (req, res) => {
  if (!DEV) throw httpErr(403, 'Online payment is not enabled yet');
  const p = PACKS.find((x) => x.id === Number(req.body.packId));
  if (!p) throw httpErr(400, 'Unknown pack');
  const coins = p.coins + p.bonus;
  await withTx(async (c) => {
    await c.query('UPDATE wallets SET coins=coins+$1 WHERE user_id=$2', [coins, req.user.id]);
    await c.query(`INSERT INTO ledger(user_id,kind,coins_delta) VALUES($1,'dev_credit',$2)`, [req.user.id, coins]);
  });
  res.json({ ok: true });
}));

app.post('/payments/order', auth('user'), wrap(async (req, res) => {
  if (!RZP_KEY || !RZP_SECRET) throw httpErr(501, 'Razorpay is not configured');
  const p = PACKS.find((x) => x.id === Number(req.body.packId));
  if (!p) throw httpErr(400, 'Unknown pack');
  const basic = Buffer.from(`${RZP_KEY}:${RZP_SECRET}`).toString('base64');
  const r = await fetch('https://api.razorpay.com/v1/orders', {
    method: 'POST',
    headers: { Authorization: 'Basic ' + basic, 'Content-Type': 'application/json' },
    body: JSON.stringify({ amount: p.price, currency: 'INR', receipt: 'r' + Date.now() }),
  });
  const o = await r.json();
  if (!r.ok) throw httpErr(502, (o.error && o.error.description) || 'Payment gateway error');
  await q('INSERT INTO payments(user_id, pack_id, order_id, amount_paise) VALUES($1,$2,$3,$4)', [req.user.id, p.id, o.id, p.price]);
  res.json({ orderId: o.id, keyId: RZP_KEY, amount: p.price });
}));

app.post('/payments/verify', auth('user'), wrap(async (req, res) => {
  const { orderId, paymentId, signature } = req.body;
  const expected = crypto.createHmac('sha256', RZP_SECRET).update(`${orderId}|${paymentId}`).digest('hex');
  if (expected !== signature) throw httpErr(400, 'Payment signature mismatch');
  await withTx(async (c) => {
    const r = await c.query(`UPDATE payments SET status='paid', payment_id=$2 WHERE order_id=$1 AND user_id=$3 AND status='created' RETURNING pack_id`,
      [orderId, paymentId, req.user.id]);
    if (!r.rows[0]) throw httpErr(409, 'Order already processed');
    const p = PACKS.find((x) => x.id === r.rows[0].pack_id);
    const coins = p.coins + p.bonus;
    await c.query('UPDATE wallets SET coins=coins+$1 WHERE user_id=$2', [coins, req.user.id]);
    await c.query(`INSERT INTO ledger(user_id,kind,coins_delta,ref_id) VALUES($1,'recharge',$2,$3)`, [req.user.id, coins, orderId]);
  });
  res.json({ ok: true });
}));

app.post('/blocks', auth(), wrap(async (req, res) => {
  await q('INSERT INTO blocks VALUES($1,$2) ON CONFLICT DO NOTHING', [req.user.id, req.body.userId]);
  res.json({ ok: true });
}));
app.post('/reports', auth(), wrap(async (req, res) => {
  await q('INSERT INTO reports(reporter_id, reported_id, call_id, reason) VALUES($1,$2,$3,$4)',
    [req.user.id, req.body.userId, req.body.callId || null, String(req.body.reason || '').slice(0, 500)]);
  res.json({ ok: true });
}));

// ---------- Host side ----------
app.post('/host/online', auth('host'), wrap(async (req, res) => {
  const on = req.body.online === true;
  const r = await q(`UPDATE host_profiles SET is_online=$2, last_seen=now() WHERE user_id=$1 AND kyc_status='approved'`, [req.user.id, on]);
  if (!r.rowCount) throw httpErr(403, 'Your KYC is not approved yet');
  res.json({ ok: true });
}));

app.get('/host/incoming', auth('host'), wrap(async (req, res) => {
  await q('UPDATE host_profiles SET last_seen=now() WHERE user_id=$1 AND is_online', [req.user.id]);
  const r = await q(`SELECT c.id, c.kind, u.display_name AS caller FROM calls c JOIN users u ON u.id=c.caller_id
    WHERE c.host_id=$1 AND c.status='ringing' ORDER BY c.created_at DESC LIMIT 1`, [req.user.id]);
  res.json({ call: r.rows[0] || null });
}));

app.get('/host/earnings', auth('host'), wrap(async (req, res) => {
  const w = await q('SELECT earnings_paise FROM wallets WHERE user_id=$1', [req.user.id]);
  const p = await q('SELECT amount_paise FROM payouts WHERE host_id=$1 ORDER BY created_at DESC LIMIT 20', [req.user.id]);
  res.json({ earnings_paise: w.rows[0].earnings_paise, today_paise: await todayPaise(req.user.id), payouts: p.rows.map((x) => x.amount_paise) });
}));

app.post('/host/withdraw', auth('host'), wrap(async (req, res) => {
  const id = req.user.id;
  await withTx(async (c) => {
    const w = await c.query('SELECT earnings_paise FROM wallets WHERE user_id=$1 FOR UPDATE', [id]);
    const amt = w.rows[0].earnings_paise;
    if (amt < MIN_WITHDRAW) throw httpErr(400, 'Minimum withdrawal is ₹40');
    await c.query('UPDATE wallets SET earnings_paise=0 WHERE user_id=$1', [id]);
    await c.query('INSERT INTO payouts(host_id, amount_paise) VALUES($1,$2)', [id, amt]);
    await c.query(`INSERT INTO ledger(user_id,kind,paise_delta) VALUES($1,'withdrawal',$2)`, [id, -amt]);
  });
  res.json({ ok: true });
}));

// ---------- Calls ----------
async function settle(c, id, endNow, reason) {
  const call = (await c.query('SELECT * FROM calls WHERE id=$1 FOR UPDATE', [id])).rows[0];
  if (!call || call.status !== 'active') return call;
  const elapsed = (Date.now() - new Date(call.started_at).getTime()) / 1000;
  const due = Math.floor(elapsed / 60) + 1;       // each minute is charged when it starts
  let billed = call.billed_minutes;
  let end = null;
  while (billed < due) {
    const w = await c.query('UPDATE wallets SET coins=coins-$1 WHERE user_id=$2 AND coins>=$1 RETURNING coins',
      [call.rate_coins_per_min, call.caller_id]);
    if (!w.rows[0]) { end = 'low_balance'; break; }
    await c.query('UPDATE wallets SET earnings_paise=earnings_paise+$1 WHERE user_id=$2', [call.host_paise_per_min, call.host_id]);
    await c.query(`INSERT INTO ledger(user_id,kind,coins_delta,paise_delta,ref_id) VALUES($1,'call_charge',$2,0,$3),($4,'call_earning',0,$5,$3)`,
      [call.caller_id, -call.rate_coins_per_min, call.id, call.host_id, call.host_paise_per_min]);
    billed++;
  }
  if (!end && endNow) end = reason || 'normal';
  if (end) await c.query(`UPDATE calls SET status='ended', ended_at=now(), end_reason=$2, billed_minutes=$3 WHERE id=$1`, [id, end, billed]);
  else await c.query('UPDATE calls SET billed_minutes=$2 WHERE id=$1', [id, billed]);
  return { ...call, billed_minutes: billed, status: end ? 'ended' : 'active', end_reason: end };
}

async function getCall(req) {
  const r = await q('SELECT * FROM calls WHERE id=$1', [req.params.id]);
  const call = r.rows[0];
  if (!call || (call.caller_id !== req.user.id && call.host_id !== req.user.id)) throw httpErr(404, 'Call not found');
  return call;
}

app.post('/calls', auth('user'), wrap(async (req, res) => {
  const { hostId, kind } = req.body;
  if (!['voice', 'video'].includes(kind)) throw httpErr(400, 'Bad call type');
  const h = (await q(`SELECT h.coins_per_min FROM host_profiles h JOIN users u ON u.id=h.user_id
    WHERE u.id=$1 AND u.status='active' AND h.kyc_status='approved' AND h.is_online AND (h.last_seen > now() - interval '45 seconds' OR (u.fcm_token IS NOT NULL AND h.last_seen > now() - interval '12 hours'))`, [hostId])).rows[0];
  if (!h) throw httpErr(409, 'Host is offline now');
  const busy = await q(`SELECT 1 FROM calls WHERE status IN ('ringing','active') AND (host_id=$1 OR caller_id=$1 OR caller_id=$2)`, [hostId, req.user.id]);
  if (busy.rowCount) throw httpErr(409, 'Host is busy or you are already in a call');
  const blocked = await q('SELECT 1 FROM blocks WHERE blocker_id=$1 AND blocked_id=$2', [hostId, req.user.id]);
  if (blocked.rowCount) throw httpErr(403, 'You cannot call this host');
  const rate = h.coins_per_min;
  const w = (await q('SELECT coins FROM wallets WHERE user_id=$1', [req.user.id])).rows[0];
  if (w.coins < rate * 2) throw httpErr(402, `Not enough coins. You need at least ${rate * 2} coins.`);
  const r = await q(`INSERT INTO calls(caller_id, host_id, kind, channel, rate_coins_per_min, host_paise_per_min)
    VALUES($1,$2,$3,$4,$5,$6) RETURNING id`,
    [req.user.id, hostId, kind, 'c' + crypto.randomBytes(8).toString('hex'), rate, Math.floor(rate * COIN_PAISE * SHARE)]);
  const caller = await q('SELECT display_name FROM users WHERE id=$1', [req.user.id]);
  pushIncoming(hostId, r.rows[0].id, kind, caller.rows[0].display_name);
  res.json({ callId: r.rows[0].id });
}));

app.get('/calls/history', auth(), wrap(async (req, res) => {
  const host = req.user.role === 'host';
  const r = await q(`SELECT c.id, c.kind, c.billed_minutes, c.rate_coins_per_min, c.host_paise_per_min, u.display_name AS other
    FROM calls c JOIN users u ON u.id = c.${host ? 'caller_id' : 'host_id'}
    WHERE c.${host ? 'host_id' : 'caller_id'}=$1 AND c.status='ended' AND c.billed_minutes>0
    ORDER BY c.created_at DESC LIMIT 50`, [req.user.id]);
  res.json(r.rows.map((x) => ({
    id: x.id, other: x.other, minutes: x.billed_minutes, kind: x.kind,
    label: host ? '+₹' + ((x.billed_minutes * x.host_paise_per_min) / 100).toFixed(2).replace(/\.00$/, '')
                : '−' + x.billed_minutes * x.rate_coins_per_min + ' coins',
  })));
}));

app.get('/calls/:id', auth(), wrap(async (req, res) => {
  const c = await getCall(req);
  res.json({ status: c.status, endReason: c.end_reason, kind: c.kind, channel: c.channel });
}));

app.post('/calls/:id/accept', auth('host'), wrap(async (req, res) => {
  const out = await withTx(async (c) => {
    const r = await c.query(`UPDATE calls SET status='active', started_at=now(), hb_caller=now(), hb_host=now()
      WHERE id=$1 AND host_id=$2 AND status='ringing' RETURNING id`, [req.params.id, req.user.id]);
    if (!r.rows[0]) throw httpErr(409, 'Call is no longer available');
    return settle(c, req.params.id, false);
  });
  res.json({ status: out.status, endReason: out.end_reason });
}));

app.post('/calls/:id/decline', auth('host'), wrap(async (req, res) => {
  await q(`UPDATE calls SET status='declined', ended_at=now(), end_reason='declined' WHERE id=$1 AND host_id=$2 AND status='ringing'`, [req.params.id, req.user.id]);
  res.json({ ok: true });
}));

app.post('/calls/:id/token', auth(), wrap(async (req, res) => {
  const c = await getCall(req);
  if (c.status !== 'active') throw httpErr(409, 'Call is not active');
  if (!AGORA_APP_ID) throw httpErr(501, 'Agora is not configured on the server');
  const uid = c.caller_id === req.user.id ? 1 : 2;
  const ttl = 3600;
  const token = AGORA_CERT
    ? RtcTokenBuilder.buildTokenWithUid(AGORA_APP_ID, AGORA_CERT, c.channel, uid, RtcRole.PUBLISHER, ttl, ttl)
    : '';
  res.json({ appId: AGORA_APP_ID, token, channel: c.channel, uid });
}));

app.post('/calls/:id/heartbeat', auth(), wrap(async (req, res) => {
  const c = await getCall(req);
  const col = c.caller_id === req.user.id ? 'hb_caller' : 'hb_host';
  const out = await withTx(async (cl) => {
    await cl.query(`UPDATE calls SET ${col}=now() WHERE id=$1`, [c.id]);
    const s = await settle(cl, c.id, false);
    const w = await cl.query('SELECT coins FROM wallets WHERE user_id=$1', [c.caller_id]);
    return { s, coins: w.rows[0].coins };
  });
  res.json({ status: out.s.status, endReason: out.s.end_reason, coins: c.caller_id === req.user.id ? out.coins : null });
}));

app.post('/calls/:id/end', auth(), wrap(async (req, res) => {
  const c = await getCall(req);
  if (c.status === 'ringing') {
    await q(`UPDATE calls SET status='missed', ended_at=now(), end_reason='cancelled' WHERE id=$1`, [c.id]);
    return res.json({ ok: true });
  }
  await withTx((cl) => settle(cl, c.id, true, 'normal'));
  res.json({ ok: true });
}));

// ---------- Admin (send header x-admin-key) ----------
app.get('/admin/hosts', admin, wrap(async (_req, res) => {
  const r = await q(`SELECT u.id, u.phone, u.display_name, h.kyc_status FROM host_profiles h JOIN users u ON u.id=h.user_id ORDER BY u.created_at DESC LIMIT 200`);
  res.json(r.rows);
}));
app.post('/admin/hosts/:id/kyc', admin, wrap(async (req, res) => {
  await q('UPDATE host_profiles SET kyc_status=$2 WHERE user_id=$1', [req.params.id, req.body.status === 'approved' ? 'approved' : 'rejected']);
  res.json({ ok: true });
}));
app.get('/admin/payouts', admin, wrap(async (_req, res) => {
  const r = await q(`SELECT p.id, u.display_name, u.phone, p.amount_paise, p.status FROM payouts p JOIN users u ON u.id=p.host_id ORDER BY p.created_at DESC LIMIT 200`);
  res.json(r.rows);
}));
app.post('/admin/payouts/:id/paid', admin, wrap(async (req, res) => {
  await q(`UPDATE payouts SET status='paid' WHERE id=$1`, [req.params.id]);
  res.json({ ok: true });
}));
app.get('/admin/reports', admin, wrap(async (_req, res) => {
  res.json((await q(`SELECT * FROM reports ORDER BY created_at DESC LIMIT 200`)).rows);
}));
app.post('/admin/users/:id/suspend', admin, wrap(async (req, res) => {
  await withTx(async (c) => {
    await c.query(`UPDATE users SET status='suspended' WHERE id=$1`, [req.params.id]);
    await c.query('UPDATE host_profiles SET is_online=false WHERE user_id=$1', [req.params.id]);
  });
  res.json({ ok: true });
}));

// ---------- Background sweeper: missed calls, dropped calls, billing ----------
setInterval(async () => {
  try {
    await q(`UPDATE calls SET status='missed', ended_at=now(), end_reason='no_answer' WHERE status='ringing' AND created_at < now() - interval '45 seconds'`);
    const act = await q(`SELECT id, hb_caller, hb_host FROM calls WHERE status='active'`);
    for (const c of act.rows) {
      const stale = Date.now() - Math.min(new Date(c.hb_caller).getTime(), new Date(c.hb_host).getTime()) > 30000;
      await withTx((cl) => settle(cl, c.id, stale, stale ? 'network' : null));
    }
  } catch (e) { console.error('sweeper', e.message); }
}, 10000);

(async () => {
  if (!dbUrl) console.warn('DATABASE_URL is not set');
  else await q(SCHEMA);
  app.listen(PORT, () => console.log(`Louder backend on :${PORT} (dev=${DEV})`));
})().catch((e) => { console.error(e); process.exit(1); });
