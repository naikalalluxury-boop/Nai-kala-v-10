// Nai Kala v10 — Render-ready Node server with REAL email OTP.
//
// Serves the v10 single-file site (public/index.html) + these APIs:
//   POST /api/otp/request {kind:'admin'|'wholesale'|'me', email}
//   POST /api/otp/verify  {kind, email, otp}
//   POST /api/order       {order:{...}}
//   GET  /api/health
//
// OTP: 6 digit, 5-min expiry, 30s resend limit, max 5 verify tries, one-time.
// kind='admin' forces the mail to ADMIN_EMAIL (naikalalluxury@gmail.com).
// Other kinds mail the OTP to the email the user entered at signup/login.
// The code is NEVER returned in an API response.
//
// Mail: Resend (RESEND_API_KEY) and/or Brevo (BREVO_API_KEY, HTTPS API).
// Admin mails try Resend first; customer/wholesale mails try Brevo first —
// Resend's free test sender (onboarding@resend.dev) only reaches the
// account owner's own inbox, so customer OTPs need Brevo or a verified
// domain in Resend. Gmail SMTP is NOT used: Render free blocks outbound
// SMTP ports 25/465/587 (connection just times out). No provider set =>
// the mail text prints to the server console only (testing mode) and the
// API still returns ok.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import PDFDocument from "pdfkit";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT) || 8000;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "naikalalluxury@gmail.com").trim().toLowerCase();
const CONTACT_EMAIL = (process.env.CONTACT_EMAIL || "adminnaikala8@gmail.com").trim().toLowerCase();
const PUBLIC_DIR = path.join(__dirname, "public");
// Phone upload se files seedhi repo root me aa jayein to bhi chale:
// pehle public/index.html, nahi mila to repo root wali index.html.
const INDEX_FILE = fs.existsSync(path.join(PUBLIC_DIR, "index.html"))
  ? path.join(PUBLIC_DIR, "index.html")
  : path.join(__dirname, "index.html");
const OTP_TTL = 5 * 60 * 1000, RESEND_MS = 30 * 1000, MAX_TRIES = 5;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const KINDS = new Set(["admin", "wholesale", "me"]);

/* ---------- mail ---------- */
const RESEND_KEY = process.env.RESEND_API_KEY || "";
const BREVO_KEY = process.env.BREVO_API_KEY || "";
// Brevo sender: the verified sender in the Brevo account (Nai Kala account = ADMIN_EMAIL).
const BREVO_SENDER = (process.env.BREVO_SENDER || ADMIN_EMAIL).trim().toLowerCase();

async function viaResend(to, subject, text, html, attachments) {
  const r = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${RESEND_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify(Object.assign({ from: process.env.MAIL_FROM || "Nai Kala <onboarding@resend.dev>", to: [to], subject, text }, html ? { html } : {}, (attachments && attachments.length) ? { attachments: attachments.map((a) => ({ filename: a.filename, content: a.content })) } : {})),
    signal: AbortSignal.timeout(15_000),
  });
  if (!r.ok) throw new Error(`resend ${r.status}: ${(await r.text()).slice(0, 200)}`);
}
async function viaBrevo(to, subject, text, html, attachments) {
  const r = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: { "api-key": BREVO_KEY, "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(Object.assign({ sender: { name: "Nai Kala", email: BREVO_SENDER }, to: [{ email: to }], subject, textContent: text }, html ? { htmlContent: html } : {}, (attachments && attachments.length) ? { attachment: attachments.map((a) => ({ name: a.filename, content: a.content })) } : {})),
    signal: AbortSignal.timeout(15_000),
  });
  if (!r.ok) throw new Error(`brevo ${r.status}: ${(await r.text()).slice(0, 200)}`);
}
// toAdmin=true: Resend first, then Brevo. Otherwise: Brevo first, then Resend.
// Gmail SMTP is NOT used — Render free blocks outbound SMTP ports 25/465/587.
async function sendMail(to, subject, text, toAdmin = false, html = "", attachments = []) {
  const R = RESEND_KEY ? ["resend", viaResend] : null;
  const B = BREVO_KEY ? ["brevo", viaBrevo] : null;
  const chain = (toAdmin ? [R, B] : [B, R]).filter(Boolean);
  if (!chain.length) {
    console.log(`\n[DEV MAIL -> ${to}]\nSubject: ${subject}\n${text}\n`);
    if (html) console.log(`[DEV MAIL html invoice: ${html.length} chars]`);
    if (attachments && attachments.length) console.log(`[DEV MAIL attachments: ${attachments.map((a) => a.filename + " (" + a.content.length + " b64 chars)").join(", ")}]`);
    return "console";
  }
  let last;
  for (const [name, fn] of chain) {
    try { await fn(to, subject, text, html, attachments); return name; }
    catch (e) { last = e; console.error(`mail via ${name} failed:`, e.message); }
  }
  throw last;
}

/* ---------- OTP store (in memory) ---------- */
const sha = (s, salt = "") => crypto.createHash("sha256").update(salt + ":" + s).digest();
const mask = (e) => e.replace(/^(.).*(@.*)$/, "$1•••••$2");
const otps = new Map(); // "kind:email" -> {hash, salt, expires, tries, lastSent}
const adminTokens = new Map(); // token -> expiresAt (12h admin session)
setInterval(() => { const n = Date.now(); for (const [k, v] of otps) if (v.expires < n) otps.delete(k); for (const [k, v] of adminTokens) if (v < n) adminTokens.delete(k); }, 60_000).unref();

// Light abuse guard: max 20 OTP requests per IP per 15 min.
const ipHits = new Map();
function ipLimited(ip) {
  const n = Date.now(), a = (ipHits.get(ip) || []).filter((t) => n - t < 15 * 60_000);
  a.push(n); ipHits.set(ip, a);
  return a.length > 20;
}

async function requestOtp(body, ip) {
  const kind = String(body.kind || "");
  if (!KINDS.has(kind)) return { status: 400, body: { ok: false, error: "Galat request." } };
  const email = kind === "admin" ? ADMIN_EMAIL : String(body.email || "").trim().toLowerCase();
  if (!EMAIL_RE.test(email)) return { status: 400, body: { ok: false, error: "Sahi email likhiye." } };
  if (ipLimited(ip)) return { status: 429, body: { ok: false, error: "Bahut zyada OTP requests — baad me try karein." } };
  const key = kind + ":" + email, now = Date.now();
  const prev = otps.get(key);
  if (prev && now - prev.lastSent < RESEND_MS)
    return { status: 429, body: { ok: false, retryInSec: Math.ceil((RESEND_MS - (now - prev.lastSent)) / 1000), error: "Naya OTP bhejne ke liye thoda ruk jaiye." } };
  const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
  const salt = crypto.randomBytes(16).toString("hex");
  otps.set(key, { hash: sha(code, salt), salt, expires: now + OTP_TTL, tries: 0, lastSent: now });
  const label = kind === "admin" ? "Admin Login" : kind === "wholesale" ? "Wholesale" : "Customer Login";
  try {
    await sendMail(email, `Nai Kala — ${label} OTP`,
      `Aapka Nai Kala OTP: ${code}\n\nYe 5 minute tak valid hai, sirf ${MAX_TRIES} try milte hain.\nAgar aapne request nahi kiya to is mail ko ignore karein — OTP kisi ko na dein.\n\n— Nai Kala`, kind === "admin");
  } catch (e) {
    otps.delete(key);
    console.error("OTP mail error:", e.message);
    return { status: 502, body: { ok: false, error: "Email nahi bheja ja saka — baad mein dobara koshish karein." } };
  }
  return { status: 200, body: { ok: true, sentTo: mask(email), expiresInSec: OTP_TTL / 1000 } };
}

function verifyOtp(body) {
  const kind = String(body.kind || "");
  if (!KINDS.has(kind)) return { status: 400, body: { ok: false, error: "Galat request." } };
  const email = kind === "admin" ? ADMIN_EMAIL : String(body.email || "").trim().toLowerCase();
  const code = String(body.otp || "").trim();
  const key = kind + ":" + email, c = otps.get(key), now = Date.now();
  if (!c || c.expires < now) { otps.delete(key); return { status: 400, body: { ok: false, expired: true, error: "OTP expire ho gaya — naya OTP bhejein." } }; }
  if (!/^\d{6}$/.test(code)) return { status: 400, body: { ok: false, error: "6 digit ka OTP likhiye" } };
  const good = crypto.timingSafeEqual(sha(code, c.salt), c.hash);
  if (!good) {
    c.tries++;
    if (c.tries >= MAX_TRIES) { otps.delete(key); return { status: 429, body: { ok: false, attemptsLeft: 0, error: "Bahut galat try — naya OTP mangaiye" } }; }
    return { status: 401, body: { ok: false, attemptsLeft: MAX_TRIES - c.tries, error: `OTP galat hai (${MAX_TRIES - c.tries} try baaki)` } };
  }
  otps.delete(key); // one-time use
  if (kind === "admin") { const tok = crypto.randomBytes(24).toString("hex"); adminTokens.set(tok, Date.now() + 12 * 60 * 60 * 1000); return { status: 200, body: { ok: true, adminToken: tok } }; }
  return { status: 200, body: { ok: true } };
}

/* ---------- order mail (never blocks checkout) ---------- */
const cleanStr = (v, n) => (typeof v === "string" ? v.slice(0, n) : "");

/* ---------- Upstash Redis (durable store — survives Render restarts) ----------
   Free tier: https://upstash.com — create a Redis database, copy its REST URL
   and REST token into Render Environment as UPSTASH_REDIS_REST_URL and
   UPSTASH_REDIS_REST_TOKEN. No URL/token (or Redis down) => the server keeps
   working exactly as before (memory + data/*.json files). When Redis has data
   it is the source of truth; every persist writes through to it (fire-and-
   forget — a Redis failure never blocks a request). No new npm packages:
   plain fetch against the Upstash REST API (POST JSON-array command body). */
const UPSTASH_URL = (process.env.UPSTASH_REDIS_REST_URL || "").trim();
const UPSTASH_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || "";
const redisOn = Boolean(UPSTASH_URL && UPSTASH_TOKEN);
const NK_REDIS = { settings: "nk:settings", orders: "nk:orders", credits: "nk:credits" };
async function redisCmd(cmd, args, timeoutMs) {
  if (!redisOn) return null;
  try {
    const r = await fetch(UPSTASH_URL, {
      method: "POST",
      headers: { Authorization: "Bearer " + UPSTASH_TOKEN, "Content-Type": "application/json" },
      body: JSON.stringify([cmd].concat(args)),
      signal: AbortSignal.timeout(timeoutMs || 3000),
    });
    if (!r.ok) { console.error("redis " + cmd + " failed: HTTP " + r.status); return null; }
    const j = await r.json();
    if (j && j.error) { console.error("redis " + cmd + " error:", String(j.error).slice(0, 200)); return null; }
    return (j && "result" in j) ? j.result : null;
  } catch (e) { console.error("redis " + cmd + " failed:", e.message); return null; }
}
async function redisGet(key) { return redisCmd("GET", [key], 3000); }
async function redisSet(key, value) {
  const ok = await redisCmd("SET", [key, value], 10000);
  return ok === "OK";
}
async function loadFromRedis() {
  if (!redisOn) return false;
  const [s, o, c] = await Promise.all([redisGet(NK_REDIS.settings), redisGet(NK_REDIS.orders), redisGet(NK_REDIS.credits)]);
  let loaded = false;
  if (typeof s === "string") { try { const obj = JSON.parse(s); if (obj && typeof obj === "object" && obj.data && typeof obj.data === "object") { serverSettings = obj; loaded = true; } } catch (_) {} }
  if (typeof o === "string") { try { const arr = JSON.parse(o); if (Array.isArray(arr)) { serverOrders = arr; loaded = true; } } catch (_) {} }
  if (typeof c === "string") { try { const obj = JSON.parse(c); if (obj && typeof obj === "object") { credits = obj; loaded = true; } } catch (_) {} }
  if (loaded) console.log("redis: settings/orders/credits loaded from Upstash (durable store)");
  else console.log("redis: Upstash empty or unreachable — using file/memory state (will seed on next save)");
  return loaded;
}

/* ---------- order store: server-side record (mail stays the permanent backup) ---------- */
const ORDERS_FILE = path.join(__dirname, "data", "orders.json");
let serverOrders = [];
try { const raw = fs.readFileSync(ORDERS_FILE, "utf8"); const arr = JSON.parse(raw); if (Array.isArray(arr)) serverOrders = arr; } catch (_) {}
function persistOrders() { try { fs.mkdirSync(path.dirname(ORDERS_FILE), { recursive: true }); fs.writeFileSync(ORDERS_FILE, JSON.stringify(serverOrders)); } catch (e) { console.error("orders persist failed:", e.message); } redisSet(NK_REDIS.orders, JSON.stringify(serverOrders)); }

/* ---------- public settings store: Admin changes go live for all customers ---------- */
const SETTINGS_FILE = path.join(__dirname, "data", "settings.json");
const SETTINGS_KEYS = ["secImg", "prices", "dp", "extra", "madd", "newSecs", "pay", "secOn", "acct", "bank", "coupons", "qr", "music", "soc", "itemImg", "disc", "gift", "rv", "rvd", "wh", "catImg", "del", "sale", "ship", "share", "stock"];
let serverSettings = { updatedAt: 0, data: {} };
try { const raw = fs.readFileSync(SETTINGS_FILE, "utf8"); const obj = JSON.parse(raw); if (obj && typeof obj === "object" && obj.data && typeof obj.data === "object") serverSettings = obj; } catch (_) {}
function persistSettings() { try { fs.mkdirSync(path.dirname(SETTINGS_FILE), { recursive: true }); fs.writeFileSync(SETTINGS_FILE, JSON.stringify(serverSettings)); } catch (e) { console.error("settings persist failed:", e.message); } redisSet(NK_REDIS.settings, JSON.stringify(serverSettings)); }
function pickSettings(input) {
  const out = {};
  if (!input || typeof input !== "object") return out;
  for (const k of SETTINGS_KEYS) { if (input[k] === undefined) continue; if (k === "pay" && (!Array.isArray(input[k]) || !input[k].length)) continue; if (k === "gift" && (typeof input[k] !== "object" || input[k] === null || !Object.keys(input[k]).length)) continue; if (k === "stock") { if (typeof input[k] !== "object" || input[k] === null || Array.isArray(input[k])) continue; const clean = {}; for (const sk of Object.keys(input[k])) { if (!/^\d+-\d+$/.test(sk)) continue; const v = Math.floor(Number(input[k][sk])); if (Number.isFinite(v) && v >= 0) clean[sk] = v; } out[k] = clean; continue; } out[k] = input[k]; }
  return out;
}
function saveSettingsApi(req, body) {
  if (!requireAdmin(req)) return { status: 401, body: { ok: false, error: "Admin login dobara karein" } };
  const picked = pickSettings(body && body.settings);
  if (!Object.keys(picked).length) return { status: 400, body: { ok: false, error: "Koi setting nahi mili" } };
  serverSettings = { updatedAt: Date.now(), data: { ...(serverSettings.data || {}), ...picked } };
  persistSettings();
  return { status: 200, body: { ok: true, updatedAt: serverSettings.updatedAt } };
}
function storeOrder(o) {
  if (!o || !o.id) return false;
  if (serverOrders.find((x) => x.id === o.id)) return false;
  const c = (o.customer && typeof o.customer === "object") ? o.customer : {};
  serverOrders.push({ id: cleanStr(o.id, 40), date: cleanStr(o.date, 40) || new Date().toISOString(), total: Number(o.total) || 0, method: cleanStr(o.method, 80), mid: cleanStr(o.mid, 40), stage: cleanStr(o.stage, 20), tier: cleanStr(o.tier, 20), subtotal: Number(o.subtotal) || 0, discount: Number(o.discount) || 0, delivery: Number(o.delivery) || 0, shot: cleanStr(o.shot, 250000), utr: cleanStr(o.utr, 40), items: (Array.isArray(o.items) ? o.items : []).slice(0, 50).map((x) => ({ k: cleanStr(x.k, 60), name: cleanStr(x.name, 120), qty: Math.max(1, Number(x.qty) || 1), price: Number(x.price) || 0 })), customer: { name: cleanStr(c.name, 80), phone: cleanStr(c.phone, 20), email: cleanStr(c.email, 200), address: cleanStr(c.address, 300), city: cleanStr(c.city, 80), pin: cleanStr(c.pin, 10), loginId: cleanStr((c.loginId || o.loginId || ""), 20) }, receivedAt: new Date().toISOString() });
  if (serverOrders.length > 1000) serverOrders.splice(0, serverOrders.length - 1000);
  persistOrders();
  return true;
}
function listOrders(req) {
  const tok = String(req.headers["x-admin-token"] || "");
  const exp = tok && adminTokens.get(tok);
  if (!exp || exp < Date.now()) return { status: 401, body: { ok: false, error: "Admin login dobara karein" } };
  return { status: 200, body: { ok: true, orders: serverOrders.slice().reverse() } };
}
function trackOrderApi(req, url) {
  const id = String(url.searchParams.get("id") || "").trim().slice(0, 40);
  if (!id) return { status: 400, body: { ok: false } };
  const rec = serverOrders.find((x) => x.id === id);
  if (!rec) return { status: 200, body: { ok: false } };
  return { status: 200, body: { ok: true, id: rec.id, stage: rec.stage || "placed" } };
}
/* ---------- admin order actions: stage + cancel (real mails to customer) ---------- */
function requireAdmin(req) {
  const tok = String(req.headers["x-admin-token"] || "");
  const exp = tok && adminTokens.get(tok);
  return !!(exp && exp >= Date.now());
}
const ORDER_STAGES = new Set(["placed", "confirmed", "dispatched", "delivered"]);
function stageMail(rec, st) {
  const NL = String.fromCharCode(10);
  const c = rec.customer || {};
  const name = cleanStr(c.name, 80) || "customer";
  const id = cleanStr(rec.id, 40);
  const rs = (n) => "Rs. " + (Number(n) || 0).toLocaleString("en-IN");
  const itemLines = (Array.isArray(rec.items) ? rec.items : []).map((x) => { const q = Math.max(1, Number(x.qty) || 1); const p = Number(x.price) || 0; return "- " + cleanStr(x.name, 120) + " x" + q + " @ " + rs(p) + " = " + rs(p * q); });
  const items = itemLines.join(NL);
  const sub = (rec.subtotal != null ? Number(rec.subtotal) : Number(rec.total)) || 0;
  const money = ["Subtotal: " + rs(sub), Number(rec.discount) > 0 ? "Discount: -" + rs(rec.discount) : "", Number(rec.delivery) > 0 ? "Delivery: " + rs(rec.delivery) : "", "Total: " + rs(rec.total)].filter(Boolean);
  if (st === "cancelled") {
    return { subject: `Nai Kala — Order Cancellation Notice (Order ID: ${id})`, text: ["Dear " + name + ",", "", "This is to formally inform you that your order with Nai Kala has been cancelled.", "", "Order ID: " + id, "Items:", items, ""].concat(money, ["Status: Cancelled", "", "If any payment has already been processed for this order, the refund will be initiated to your original payment method within 5-7 business days.", "", "If you have any questions, please reply to this email or contact us at " + CONTACT_EMAIL + " (WhatsApp: +91 83687 00294).", "", "Warm regards,", "Nai Kala Support Team"]).join(NL) };
  }
  const subj = { confirmed: "Payment Confirmed", dispatched: "Order Dispatched", delivered: "Order Delivered" }[st] || "Order Update";
  const line = { confirmed: "Aapka Nai Kala order " + id + " ka PAYMENT CONFIRM ho gaya hai! Hamare karigars aapke order ko pack kar rahe hain.", dispatched: "Khushkhabri! Aapka Nai Kala order " + id + " DISPATCH ho chuka hai aur delivery ke liye nikal gaya hai!", delivered: "Aapka Nai Kala order " + id + " DELIVER ho gaya hai. Nai Kala se shopping ke liye dhanyawad!" }[st] || ("Aapke order " + id + " ka status: " + st);
  return { subject: `Nai Kala — Order ${id}: ${subj}`, text: ["Namaste " + name + ",", "", line, "", "Order ID: " + id, "Stage: " + subj, "Items:", items, ""].concat(money, ["", "— Nai Kala"]).join(NL) };
}
async function setOrderStageApi(req, body) {
  if (!requireAdmin(req)) return { status: 401, body: { ok: false, error: "Admin login dobara karein" } };
  const id = cleanStr(body.id, 40);
  const st = cleanStr(body.stage, 20);
  const rec = serverOrders.find((x) => x.id === id);
  if (!rec) return { status: 404, body: { ok: false, error: "Order nahi mila" } };
  if (!ORDER_STAGES.has(st)) return { status: 400, body: { ok: false, error: "Galat stage" } };
  rec.stage = st; persistOrders();
  if (st === "confirmed") { awardCredit(rec).catch(function(e){ console.error("credit award failed:", e.message); }); }
  let viaCustomer = null;
  const c = rec.customer || {};
  if (c.email && EMAIL_RE.test(c.email) && st !== "placed") {
    const m = stageMail(rec, st);
    try { viaCustomer = await sendMail(c.email, m.subject, m.text, false); console.log(`[order ${id}] stage ${st} mail via ${viaCustomer}`); } catch (e) { console.error(`[order ${id}] stage mail failed:`, e.message); }
  }
  let viaAdmin = null;
  const inv = typeof body.invoiceHtml === "string" ? body.invoiceHtml.slice(0, 400000) : null;
  let pdfAtt = [];
  try { const pb = await makeInvoicePDF(rec); if (pb && pb.length > 500) pdfAtt = [{ filename: "Nai-Kala-Invoice-" + id + ".pdf", content: pb.toString("base64") }]; } catch (_) {}
  viaAdmin = await notifyAdminStage(rec, st, inv, pdfAtt);
  return { status: 200, body: { ok: true, id, stage: st, mail: { customer: viaCustomer, admin: viaAdmin } } };
}
async function cancelOrderApi(req, body) {
  if (!requireAdmin(req)) return { status: 401, body: { ok: false, error: "Admin login dobara karein" } };
  const id = cleanStr(body.id, 40);
  const rec = serverOrders.find((x) => x.id === id);
  if (!rec) return { status: 404, body: { ok: false, error: "Order nahi mila" } };
  rec.stage = "cancelled"; rec.creditBlocked = true; try { stockRestoreForOrder(rec); } catch (e) { console.error("[order " + id + "] stock restore failed:", e.message); } persistOrders();
  let viaCustomer = null;
  const c = rec.customer || {};
  if (c.email && EMAIL_RE.test(c.email)) {
    const m = stageMail(rec, "cancelled");
    try { viaCustomer = await sendMail(c.email, m.subject, m.text, false); console.log(`[order ${id}] cancel mail via ${viaCustomer}`); } catch (e) { console.error(`[order ${id}] cancel mail failed:`, e.message); }
  }
  let viaAdmin = null;
  const inv = typeof body.invoiceHtml === "string" ? body.invoiceHtml.slice(0, 400000) : null;
  let pdfAtt = [];
  try { const pb = await makeInvoicePDF(rec); if (pb && pb.length > 500) pdfAtt = [{ filename: "Nai-Kala-Invoice-" + id + ".pdf", content: pb.toString("base64") }]; } catch (_) {}
  viaAdmin = await notifyAdminStage(rec, "cancelled", inv, pdfAtt);
  return { status: 200, body: { ok: true, id, stage: "cancelled", mail: { customer: viaCustomer, admin: viaAdmin } } };
}
async function notifyAdminStage(rec, st, invoiceHtml, pdfAtt) {
  const NL = String.fromCharCode(10);
  const c = rec.customer || {};
  const id = cleanStr(rec.id, 40);
  const rs = (n) => "Rs. " + (Number(n) || 0).toLocaleString("en-IN");
  const itemLines = (Array.isArray(rec.items) ? rec.items : []).map((x) => { const q = Math.max(1, Number(x.qty) || 1); const p = Number(x.price) || 0; return "- " + cleanStr(x.name, 120) + " x" + q + " @ " + rs(p) + " = " + rs(p * q); });
  const items = itemLines.join(NL);
  const sub = (rec.subtotal != null ? Number(rec.subtotal) : Number(rec.total)) || 0;
  const money = ["Subtotal: " + rs(sub), Number(rec.discount) > 0 ? "Discount: -" + rs(rec.discount) : "", Number(rec.delivery) > 0 ? "Delivery: " + rs(rec.delivery) : "", "Total: " + rs(rec.total)].filter(Boolean);
  const subj = { confirmed: "Payment Confirmed", dispatched: "Order Dispatched", delivered: "Order Delivered", cancelled: "Order Cancelled" }[st] || st;
  const text = ["Order " + id + " — " + subj, "", "Customer: " + cleanStr(c.name, 80), "Phone: " + cleanStr(c.phone, 20), "Email: " + cleanStr(c.email, 120), "Address: " + cleanStr(c.address, 300) + ", " + cleanStr(c.city, 80) + " " + cleanStr(c.pin, 10), "Items:", items, ""].concat(money, ["Status: " + subj, "", "Poora bill (screenshot ke saath) is mail ke saath attached HTML me hai."]).join(NL);
  try { const via = await sendMail(ADMIN_EMAIL, `Nai Kala — Order ${id}: ${subj} (Admin Copy)`, text, true, invoiceHtml || "", pdfAtt || []); console.log(`[order ${id}] admin stage ${st} mail via ${via}`); return via; } catch (e) { console.error(`[order ${id}] admin stage mail failed:`, e.message); return null; }
}
async function deleteOrderApi(req, body) {
  if (!requireAdmin(req)) return { status: 401, body: { ok: false, error: "Admin login dobara karein" } };
  const id = cleanStr(body.id, 40);
  const idx = serverOrders.findIndex((x) => x.id === id);
  if (idx < 0) return { status: 404, body: { ok: false, error: "Order nahi mila" } };
  serverOrders.splice(idx, 1); persistOrders();
  return { status: 200, body: { ok: true, id } };
}
/* ---------- invoice PDF (admin Gmail copy) : order + payment screenshot ---------- */
const NK_LOGO_B64 = "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAkGBwgHBgkIBwgKCgkLDRYPDQwMDRsUFRAWIB0iIiAdHx8kKDQsJCYxJx8fLT0tMTU3Ojo6Iys/RD84QzQ5Ojf/2wBDAQoKCg0MDRoPDxo3JR8lNzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzf/wAARCADwAPADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD20nAqswaV+BgDoafuL8bflqRECgAdqBjFi2rgUnGTkYAp7lt3y88Uo2qpJP1JoAQyKo5pqZkJOePSk8sSg8nBPbipkTYMCgAChelLnig9Ki5J9qBEmc9OlBOBTd3IAo2g8mgBy0tZTazH/aT2cMZl8sfOy/wkdQfzFX2uIxA827KKpc49AM1EakZNpPYpwa3HyzRwpuldUX1Y4qjca5ZQKTvaTH9xc15n4k8WqZDNc3CRBj8u44CA9BVjQbh7q4iEkhk3ZwQcjtzXm18dVWsFp3Z108NB6SevY9TRt8auQRuAOD2pwpEGEUY7ClPFeotjiYtNzRupjPxTAJcMpFIGwMHiowScHHPv0FLtLfeJNIYkj5HsKZHh23HPHQUrIxON3FPVQFwOKAH7gKNu7Ge1CgZzjrTs4pgBpKTrSnpQAFsDmq8j5OVbjGKc7ncEAzmmtEAvoaQDEXc3qKmXCrlsetMjbaM4HNJKS7YB4HOMcmgC6FAGBTC4DbeaQy9cdPWk+VevJNMQskmF+QZNRtHvK7jnHrSrGxbJPHpU22kMVRgUpNJUbtjvgUxDg2SRUb5J9BSqd6k8gdqVslcd6BiLzUOoXLQWVxLChkkSMlUXkk1S1zV7XR7TzLmdI3f5YlY8s3+HqaxrLWLdVXddOrRKzSIVy4A6nA6jmsalZR06mkKblqYM+vTxbY7fDXe9XYyL8zKD0yAD+ddXb3UjTgvDIY5ISGIOVf26Y7/zrn9O+wQXk99b2zSTXVw07B1BKZ7KBwBxyfetuOeazgZ/s7OCcuvnZ2qcnoO1cEE37/Mdc7bWPNdf8L3Nzrl3aWtrJdRRgLl0LBQRwcjoQD1rpfDXhjVLOwdLeDy5BHsjMzFFXjHHBPH61qTeIYLryRNMsYZwFSTpkjjL9a3fPn+SQODGyAKPRh1HpnvUpwqLlbbiuhLi4S50tWcxD4P1xAN97EW9ruT/AOIq0uj+IbTmKWV/+uV6D+jBa663mEkecgkcHBqTdXYsJRaul+LMniKidmckNW1rThm+EgQdTcwYH/fa5X8zWnY69byqpuUMaseJFO9D+IrXLYYEcVm3GjWdwzSohtp26y2+EJ/3h91vxBo9hUh/Dn8nqL2kJfFH7jWSRZFVo2DIeQQcg07PFcpKuoaKxl4aAcmaJTs/7aJ1X/eGR67a19O1WG9G37kwGSmc5HqD3FVDEe9yVFaX4P0JlS05ou6NInnikTn/AApgB71IK6TIcT6UfWkzxRmgBxqGSULwOp7UskgUcnmq6K0pLY6/pQBKu7cDjJPYdqc7NjnApyr5ahRz/Wjy9xy3WkBAoMjD+6KsqgAwBQRgcUgbj3pgOcBgADj6dqekYUevuabFFs5zUvSgQYoNJuGaYxz0oAR3Cio2AkwT09KHxnnnHc9qYsm8hRwB+tAydeBWN4j16LR4NqASXTjKRk8Af3m9v51Z1fUo9Ms2mYbnPyxp/eauX0HSm1e6bVNU/eQl8ordJmHc/wCyOgHfHoOeatVlzeyp7v8ABG1OCtzz2/MyE0O81hW1nW2kkhf7sZOGlHsP4U+nJ7etGnri5vYoLWeNXAgnljTHlRFT93t+XoK7fXVgksXkuJDH5XzLICeD07dQelcTdT3Qitxa3atGzld5Tbuc5xgZ47VhOnGm7LX82bwm5otTXUNnEkNnsMpwqiI587Axk55Bx17Vf0uEbla/v3hJ6LGCqr7bsf4VB4esTJJ5uokyTlcNn+E9wK1p9GvYLWeKGW3lt35UyD51OfXvWkIO3Nb5ESkr2uUdQ8Lu+oTSaZcBHePc3mMThjx+tWdOgJsri1knLkttkAGDE3YkdSQaeBJYXdvbQSxQzSwpukl6NjOFGeOlUrWT7Xr8sgjjYZVTh9gJA5P/ANas5U4KV7a3KUpNWvodPbRLbQLEpyF6k9z3NSl6rB8AAdB6mkknSJGkkYKqjJJruVkjlerJ2OaTdjpWHb6wJZJQWkBDcKqbsKelTDV7UEiS5RdvXepH9Kn2kSvZs2lfPsawdU0UxH7XpSlGU7jBHxz/AHo/Q+q9D7HrfXUbNo1ZbqAkgE/PipEvYjwksLfRx/jU1Iwqx5ZDi5Qd0Q6Fq66jFskIFwoyccBx/eH9R2Nauea5nXrN7WRdY08hSp3zBemf7/07N7c9jnb069S/tEuEGN3DL/dYdRUUZyT9lPfo+6/zHUgmueO35FvNMeQDIByQORTsE1Qtv3uq3ynBWMRAEE9dpyPw/rW7drGSVyyqs+WJ/HFTAiNeQBgU8AYxS4HpxVCGxuJOR0qSkUYHTFIx5460AONRORnAOKR2OcCgRcEknmkBb6U0sKVwx6YqNnGdvJpiI9+ZODxT2dQpOegqMRFuWHWnPGu3A4oGQrmUktyKlIA5/WnKqqOKyfENzKthNBaAtdSKFUDsGOCfyzUzkoRcmVGPM7HOzs3iPXvKVj9jizkj+4Dyfqx4/wD1V1WVjRUjUKigBVAwAB0FY2i2b6NYIbiMefPLiQBhlOPlGfpz+Jq1dXMkW14kaTn5tq5wPWuWhanFym/eer/ryNqvvNRjstipcajG9+LO7kgVJJNqI55JAz0PB7VzniqO6R7P7beJFbK/mq0KDBC89TgCtzTZ9I1jVLi3liEl7bKHfHy7l6Z+oq/q/hy1udFvLAqwtJELgD5jG45yuT0I7fWonF1Itp6GkZKm0mjmvDFzMunRi4lMshJYSkY3qScHH0xWzqd1fQNGIyxjfBVlHK+oIPB/SsqRlMaeXZXIRBhWaVIwR9PmNW7TUtWMJKW8cdrF87b2Z8gdu38qyVd25Ff7jTk15mkbd7fW40uWa+hWRo13KHiKktjgYPPXFc94adsIJ7TbIQWy3BU9z75rN0HV7rxFOJrmcRyn5ooFI8vGRjcSMk118Zhk8/CziZG2soXIB9j3FXGoqk15fiRKHJFruTh+OK5a+1eS6kEYzjdgBVyie5PeugWSub8Qw3Ikklt4JJHDbxsU4x749s8V01W7aGNNK+pb8MXkduAs/ltMS48xhtzk8ZPYVoXU8M8s0CSIERlZXZNwZe+D3APGa5Y263MsUsrhckPIAORx0x+NdBaqluqm3ikZFcuq4AwCOR/9asYts1aW5ozxQm2V7lreQIMk7OQD2596g0kW9xD5qoixMeAIscZx17Grd0FntBEsX2dioAZeQDjv6VX0rT7WONoHRpJEYMXLHDZGc/59Kr7ViehtQxRxRCFFBiUbQDyCKwNM/wCJNr76cxP2a5AMJJ/L+q/gK31NZXiW3inht5yf3lvLxj0I6foD+FaVYcyTjuv6f4GcJWunsy/cXqysYLaUoQfmkXB/AZ/nVqzgRUAEkh9y+a5S1uBGQSc1u2V6Dglh9K1bRPK7Gs6FBnqPWkFOimWRe1REYbbnHPHPWqTM7EhYAHNRhwWOOtLt5+Y9qdkYAA60ANAZXyfmz09qfyev5U2R1gQEkbmYKoJxkntUuMmgBxbsKiiQ7iSP/r1MBig8UxCHiq19O1vaTTRwvO8aFlijGWcjsPep2aoJHoY0clp3ijV9RiH2PRbiRlXEjyhYVDgkMMt6ccYrM1yXWLySSGewtPN2ASbJnfYp6cgqO9dy78ZrnNJmil8Rasl0nySSKil+nC44/KuCtRfKouTdzrpVFdtR2Oes/wC1zchdQ1K5jRsRqIpASxAOO369a2dS8P2Dw+ZdzT7iMASSvKSfXBOAe/StwLZ2skryBHZT8nt9K5u/nkdyyzFZnbPIyAPTFKFGMVeWr8ypVHJ+7oQaQ0Fl4ht1tYo4P3TbtiBScFeuPrXf3MubSRucbCePpXm91ZS6VH9vmMk1zIcM4/hHUD2FbuleKDqDQ2Vshw64Zz1PHP0Ao9oqd4vf/MUoOdpIzoL/ABKlpPEkkhVmGFKnCjJyRxWyl4zwrb28Cbn4Xcc59a0DpC20730/74qowqZ5x6iotNuPOkkmcr5j/KkZXAUe3Yjjn8KxVKorKUrX+8tzjLWKHWOl20NtLaRLiRxiWVVwV9MccHjp2rRjswNrLPM2Fxyw59zx1qs0jlhb2q736sSevqT/AJ7VaS1fZumuZ4z22sAAa66dKKWxhOb7mPfRSW8x3jhiSCBUAlIq7cyPcPNZTMDNEA6OBjev07ehrJDHOMVqmRYoyRQ210QGVF4Yb2z9R71sWM8Dk7XmYYxlICRisq9tQbhZlJywwcdePftWvZWcYDAruKOoJZmOQce9QosttWNVZreQBDKCx/gdChP51AjiNQMbQDgD05qW+sUW1k2lgo6jcSMcdj0PuKzbyfybbep5H3R/ePpVK6epDszQuLgQQSSnGEUnk4rPupbfUNJmT7SiXIAlIDg7sdvy4qsSNY054njEc2wBiwDbGJPSqT6Tfxi5H2iAwyMmAyDIUIQQOPXBptvoCSII7VzcSbbVyocgFycda3LG0YEFoIM+7Gr4G0YVlUAD7+e4oA5HMYJHo1HKPmLMcHlgZQL67JP8aqQanG95tuHCrFxuJA57nmh1AB5iOACeD61iSaTO+ovOkkYt3nSTYEBO0A5B47nFKzWwLXc7DcJHXYwK9QQeCKcjCTDqQR2rHgZrW1ZLGBZLiNBxwm8lhz6dK0dPL+T+9GGz9304FaKVzNqxn+KEEi2abrhWMpw0P0/n/wDXrYtFCW0ajzOFx+8J3fjmqGsn97YqO82f0rRZ8EgdaEveuDeiRKTio3Jpc4GTUbN3qyRjPgc1BI9LK/OKZggAj7zEY9s/5/SgBkpKqCRz1x7etcT9rjtrm4t7rhzIXDN/EexFdffTqssqj+FtoH0FcprqWywvPcKGI+6MdT2FcmJXNFOL1R00PdeuxJb3SXUz7SGCKPmDZxmsTUtR8vV7URqTEsgEjY4UHpn8a2tFtP8AiXwTqqpu4baOOTg/risTVzFp7zQEYEjh2J+vH5VzxUuX3jZtX0NnWbyO7sQHAwrDGF3fpWF4fdLCaaVpSsoOMEYG3sa3bYQw2YnQKrLghj2qld6Z5t4+5vMWSEYbbwSOOveiopOpGXUcGlFx6HaaTq4ZVV2z9a0ri1gvY8xOYZMfKydj9OhrzG21BtPmW2uXIyfkc9vY11um6tuKozYNdUKkZrlkc86bi7oW/wBKm062M/mBwjDedp3HPGe+RzTvD2q/amm8+RXVgyptYlcdQDn+LGfyrXub4xwDewwa5OPVFu4NRS3U4jldkZB2B6g/Un8DXNVpxo1Iyjp5GkJOpFqQWeqC48RyFWzHEVhB/vDnJ/Pj8Kv3sfk3kq++fzrmNAh2LHs+8d8eP9pTuH6Zrqdad2tra+i+467X9j2rak3Z3JqLVWKdyfu54GDz+FbVpwJwBwGT+lc6t2LksuACinp710Nqu37R/vJ1/CtoszaNTUjixuT/ALJ/kK5i/kH2RGIztOR7HBrptSObC7x2Q/yrlLgM9gAMZbI57cVRKLHh2aWS1ndlyw4bHcjPSm2t9dPcSw3ZBQxsy4GNpA6e9S+HoWS3lzJnoQwGAetC2aefPcJdGY/N+6IGFBHTP4VL3RS2ZduJtiSySDhUU4Hfj/8AVXPXGo35nDoSqAHag6EfTvW9eRF4pF6/6sAVhX1jcfbkuN0Qt1HKkHd0PTtis6nM3ZFwslqbOmXwvrV3K7SowwHY5pdTnuoYFNt8r4yzHnj2rM0GTymvVbGPlPIrW1KONraNZrswJuVt/Hzf7P40224islIdY3sz6ebtI/3hhGEJ4B3EflWraTCS3STaFMgDED6Vn2MCx2zwrMCoi++Rx94n+tX7GIw28cblSyKFJXoauN7kStYoa4kjXVkUlKZc8bQfTmtmJGRcO29u7YxmsbXLiJL6yWRwu3LHPv8A/qrZikSVA8bBl9atW5mQ78qCXkEZqvlsHPSrJQVBJ1NWSV3NLG++WE9mkOPoBgfzqOf7rY44qG2aQ28DKjM0chzgZ4NZzdi4K5lXrvJq09vHy5cnnoBgc1n6jp32i+RGDFI4mbk9TwM/zrqHtVivZbnYQZQM5HpVd4Q0srY5MZx+lZQp6XZo5lXSLYLpk8QH3ZWx+PP865D4h2wIjm6AnaT65Ga77T4SrXKn+9nHauV8fWrSaNIyjcUGc/7p/wAM1NWJVNmR4au2vtKiDclDsfPqP8ir+r6iUtlGyRriPc2VPJwOxJyc8Z9KqeCo4bfQEZuHldnYnr14/QCujvbS2k2QT2z3E5AYW0Z2lR2Lt/CPbrWFSK9m23Y1jK01oczaRfblkYwzNI65CEAsp9D7Z/PFOstG1+yX9zaTyIDlVZT+h7VswS6jqRaHRVUxBiHltT5FsD3BkwXkP+7ke4q3H4Kmm+e+1U7j1EEOf/HpCxNRSpzcVaL9dv8ANlTqRvq/1MPxTH4mk0glLS5ATG5IkJcrnnke1S+DzHBbyIR5YVjIySDG5SMMCD0ro4fCH2fDWusXsbDoSkeP0Aq19i1m2x5j2mpov/PRTFJ+BOR+orWVKbd2v1/yM1VilZP9Dl/shsb+dbfJjJFxbt/eA7flkfhXTW8cNxbPbSDNpdLuj/2T3FRXNvDfSQxwK9peRMXFtcDaWH8W09GH0JosVaNpbGUFOd8Oeq/56VpBNbkyaaOYtIJrTU760lGTGo2t/eHOCK6y1zifGT8ydvpWdc7Li+EkpSPYNrZPPXkVrWdzaKB+9TH0Y1pAiRfvQWs7lcHlG/8AQa5ZkcWYBR+M/wAJ9K6tp4JoWjSdAWUr6Y/OsAC8tpDHLKmV77Bgj14q3IhITRI0W1ljIYe2COOarWZhOozxwscxK8bjGACAD+PWtBLmcfMsiNx12feqt9supXlBMeAmVATHfvUtXdy07GtOsax7m4VwuPesaKLzrlLucytaqwSNY+jE9Sfx/lU+qXskFpEqbXYqu7I6cVam1FLbTCpRWGwAMTgbif6AE/QUtLtvoGttC9OiyIseAyMcbJF+Y49/WoEXypomnRWUqRtcA7Mnp04BrnrHxPHeSpHB5kkcTAyZUhtpBHHqa6JJI2WSRX3jB2kdxj0o5lLVCcWtyv8A2YyRyxwsphZdqhm5UZzjp0q5Y+bBAiTrgqACc57VIJQcZB2njIIHfrUiupGCQOeM0JJO4m21YzdXYHULPuAp/nW0vQfSsm8sy9xHdJkiPIZM9ueav28rSQq7AAn0NXF+8TJaImdqqzOkMUks0ixxopZ3c4VQOpJ7CpT8xrgviE9xrmu6T4Os5WiS7/0i9deoiBOB/wCOk/XbWknZDpU+eVuhVuvGOteIbqWz8CaZ50cZ2vqNyoCA+wbgfjk+1UrzwZ8Rr5fNuPEqF/8Anml5Ig/8dUCvUtM0610uxhs7GBYbeFdqIvb3PqfU1aqOS+7NliFB/u4pLz1Z89apL4+8HyB7y+1KGMnCymczRMfqcj8DW54a+LL+asPia2R1PH2y2Taw/wB5OhH0x9K9X8S3drYaBf3d/bC6tYoS80BAO9R1GDxXhfjvwhbWVpD4h8NyG50K7wQQcm3J/hPfGeOeQeD2znKMoapnZRq0sQuWrFJ90e4afNDcql5ZzJPbTruSSM5VhUOqWK3cLRMuY5OoNeH/AA68aTeGL8W90zSaVcN++j6+Wf76j1Hcdx+FfQcHl3CJKjrJE6hkZTkMp6Eexqk1NHJXoSw8/I5Wa3j0WzFyyxmXcIrRWHAbH3j6hQCfwqPTLP8AtmWSxDSfYYyGvpN3z3LsMiMn3GGf2Kr0JqL4g3OzU7KJv9XFA0hH1OP5L+tdP4YszZaHapIP30i+dKfV3+Y/zx+FccKaniLdI/mOUrUlLqzQiiSGNI40VEQBVRRhVA6ADsKxLzxNDZa4+nXNtIIwExOnzcsOhHp7irPiiHUJdJdtJnliuYiH2xHmRR1X645HuK4hbi4u4obxXN1NER5+4ZcqDkMPUDkHuOPetMVXlTtGK1/rQihSU9ZGh/bd7H4zEjlzbyP5Hk54EeeG9M5+bPpW3YeLINQ8QDSra1l2bXJnc7clfReuPc1y8tt8ufMVYhcf67t9n/1mc/p9eKpmeezFxqLs9ncz5EAXiQITkk+meAB16+ormjiKlN3b0vf/AIBu6UZ7bnqVxbw3MRjnjWRM5wex9R6H3FVpbHzNqSuX2f6qY/fT2PqP8+9VfCcGow6NGdYnmlupSZCspyY1PRfy5PuTWzXqJcyu0cL912RytxpaLfPJdEKzc/L0Pv8AjWhbQ2SYG1Tjuc1p3VtFcx7ZVBxyD6VQ+xxRtjy+RU8ttiua5bWO0YceWD9SKxb/AEi4BnkSYTRsdyoOCo9PetxreEgExLyOwqGa0i2sF3JkcFWNJryBPzObtkKxyKrdRwPSmWgdZblOMBOTitRNLZY8R3CkkdWjNINNuE3lXhJI7ZGfrRylcxk66ZIoojEA/QFT6bah1Jzc+FraSQAOZwAB0AwQcf4mtHVLG5dcooKDrhhk8e5rOv7xV0t45rCQCNWEGCMcge/bHWs5R1ZaeiM/w/AY4pZtmFLH5vYDmuw08JJp8xwC4U/MOvQ1iaosGmeDVlMbM6KAEXqzH/65qH4fanNqWkvFPhbhS0TAjA9VP5H9KqCUXyik21c6ISDmIjOFB49CP8asxS7kXJYkDv0xXOy65ZjVJbCaG5iuICEZgAwOB2wf6Vbi1fTZnCJdjLD5VKFf6VPOrhys2kkdIzM/+ryckngD3/xp1qWEKg4wCcc+9VtYlVdDIj+6/wAh+n+R+tS2rBrdCpyGAYfiM1pHSVjN7F7FcNdILL4y2M9wcR3+ltFAT0LqTkfXA/Wu+Vaw/GPhpPEenxLFObXULWQTWV2o5hkH9D3H+FayVxU5KL166G8abXF23izXNLQW3ifwzqDzpx9r0uL7RDL/ALWAcrn0rSttZ1XWXCWGkXWm2x+/d6igRgP+mcWSSfdsAe/Si4nBoX4if8iNrn/Xm9eRfB7WJm1eXw1cxrdaZqMcm+CToGCk5H1AwfwPavW/iF8vgTWxknFk4yTkmvEvg8f+Lh6b/uzf+i2rOXxI68Ok6E7lTx14Yk8MauYkLSWM+ZLSY/xLnlT/ALSng/ge9d38F/GOSPDeoyepsnY/iY/6j8R6V2njjw/bazYPY3ZEcV02YJyP+Pa5x8p/3W6H3+tfOl7bXuh6tJbXCvbXtpLg4OCrA5BB/Ig1l8MtDqhUWJo8k9z3P4koTq1qe0ltt/8AHj/jXogAX5R0HFeQ/wDCQf8ACY6DYan8v2yyIgvox/CWI2uB/dbH4Hiuz+J/iO68MeGXvNPQG5lmWCN2GRGSCd2O/Tj3NKlpUm/Q4qkJNQh11R1eOOhrH1XQYLotcWiRW96Tu80qwDH/AGgpB/HrXlvgbw5c+PNGu9T1PxJq63iXBiXbISi4UEHB69egxWFo/jXX/BuvzWF/eS3trbTtDPBK5cEA4JQnkHuP1rWTjJWktGVDDyu1CWqPRvF194h0DwW909naS3Ud6A/khnRYcffzwwOcc5yM1H8J531+yudW1PTIUmjn228+HO4YySN5PIPcVa+KOt61o2gwaroV7BHbOVSRWgDMd4JDAnj2xiud+DPiLV9a13UU1TUJ7lFtQyo5+VSHA4A4HU9KXLFSWg1GToSkeuivHPjnp1vZT6dqVqDDPdNIk+wkCQqFIYj15IzXsleSftBHFjov/Xab/wBBWrqK8WZ4OXLWic38HNNt9Z8UynUVM6WtuZkjdiVL7lAJHfGTXsPjPWNL0TRJ7jV1EscgMaW3Vrhj0QDvnv6V4j8KvEdh4Z1DVNR1FzsWyKxxr96Vy64Ufl+Fdd8ONds/GXjC51DXju1SFc6bbMf3MMf8Wwd3HUk/XtxNN2VjoxcHKq59EHgP4ZsY11TxQsgeQ7odOMjbYx1Hmc8n/Z/P0r0+OF4o1iglWKNAFVPKGFA6Ae1XiK4X4reLLrwppFsdOiU3d5IyJK67liCjJOO55GM+9XZJHHzSqysdgEue8sRH/XLP9aCk3962P1QivMPCehar4y8Kpq8vi/WotQleRVVJdsKMpIA2jGR05GK5Twt8Sde0bWVstdunvrMTeVMJjuePnBZW68eh4NK5aot3SeqPSfiP4m1bwrp8V3badYXNvI/ltM0jZjcgkAqMcHHXNcp8PfEus+L9bvEvI7KRbe382O32BE3bgOvJ7966D44oF8EZB/5fIv5NXG/ABd3iHUx/05D/ANGLSfxWLgl7Fytqem+LNP1PVdLitYbSEOHDMftAAGAeOnNVvBvh640sSTahDKsrtykbBkAHQgjqa5D4sePdW0bWTomjyG1EcSvLcbQXbcM4XPQAd+uat+LPC2q6Z4YfXdK8W65LPBCs8i3FwcOvBOAPukZzjnpS5Ve5Ci+VXdrm5remXZ125urWyuHWTayuVyM4GenOBTrTTDZWxaRGeXheYyDgnmuX+FXxE1PVNWTQ9cm+0PMrG3ucAPuAztbHBBAPPWvSNWbWkmD6UySIEUmJ9oDHeNw3HkZTPPY4qPZRlqOblTfKwt4QmiyRPOkrbc4PtVi1wIhgVJpf202EB1LYLzb+98sfLnJ6fhipyu7IwPritlGxg5FvpTTwM0pph5OBVkCcnnpRjmlPTFAGKQznfiLx4F1z/rzevD/g4f8Ai4em/wC7N/6LavUfir4kVNDv9D06zvbu+uE8p/KtZCkSnBJLYwTjsM9a8i8FS6j4Z8UWOrT6RfvFCxEiC3fJVlKnGR15zWcviR20F+6ku59MXttFe2sttcLuilUqw/qPevJfH/hafXreRQm7xDpqY4HN/bjoR6uB+fI+noumeLdE1MqtveFJG/5ZzxPEwPphgKm1zShqCRzQN5d5Ad0MgOD9Cf8AOPzqasW/ejuvx/roY0punKz0PmTwtrF3omtwT220h2EU0MgykqMQGVh6fyIBr6I+IXiLRNB0cprtut6tySsdkVDGbHc54AHHNef+LfBseq6imo2Cx2mqCZTc274SOdgQSQeiP6g8N1B9b3x08N6nqL2OrafBJcwwRNFNHEpZky2Q2B1HY+mBU0qilFuJ0VOWdSPNoM8Faz4l8UJJa+GLbTfDuj2zYaSKDzCGPOBnhm7ngV5d4xiktvFOrwTXD3Mkd1IrzSABpCDySBxzXV/DXxrqnh61uNIstDl1Jp5fMiSPcrK5ABzgHI4HpisPxl4e8SW+uzz6vp0puL1jOWt4y8ZZ+SoI7gnGPb8ap6o1h7lR7JHqvxUOPhZafW1/9Brl/wBn858Ran/15D/0Na0PGmo6tq3w6sdOn8P30F9I8RSGOJ5D5aLje2F+XJ6Kee9ZnwZjvdC8Sz/2ppeowRXVv5KStaSbVfcCMnHAPPNU/iTMo6UJRPdq8j/aF/48NE/67Tf+grXrleOfHCS61m4sNO0vTNQuWs2kaaWO0kKAsAAoOMHp1HFVPY5sP/ETOQ+Fvhuz8U32q6dejBNiWhlHWJ964Yf1HcZrnrqDU/CniFonLW2oWM2Qy9iOQR6gjn3Brt/hAL7w74nkl1XSdSht7m3MHmmzkIRtykZwvTjGa7v4teBz4k08ajpsWdVtFwFHWePrs+o6j8R3rNRvE7JV+WrZ7M3vAniq28W6Gl5HtS6jwl1CD9x/b/ZPUfl2rO+JfiPw7o2nR2uv2SajJN88NmVBJxxuJP3R2z1614T4P8S3vhHXEvbcEpny7i3Y4EiZ5U+hHY9j+Ndb8T7GbxXcW3inw6smoafJbrFKsS7pLZ1z8rqOR1/n7VSldGToKNRdjrPBOp+J/Fll/wASdLDw5odu/lIbeASSMepCbuO/Jx1PevFdUQx65do0jSFbpwXfq2HPJ9zXpnwy8TeJrDSf7C03w1JeOJGaG4lLRRxbjk7yRjAPPUHtXFeJ/Cuv6X4guYbqxuLiV5S6zQQMyTZOcrge/TtSeqRpStGo1oewfHP/AJERP+vuH+TVxn7Pv/Ix6n/15f8AtRa2/iVqWq654Ks7Kbw/fQalNOkzW8UTy+XGoIBZguASf4eoHWsT4Mx3ugeJpjqul6jBFdW/kpK1nJtVtykZ44Bx1pv4jKKtQaOi+JXjPwvYaqLeTRLbWNWtflLyqAkJ67S3ViPToKNYPi7W/AepatrV9Bp1m9k0sen2luNzpjI3u2SAfQc/SvO/H/hDWtK8RX8stlcT2txcPLFcxxl1cMxPJHQ84INd/Z6x4t8Z+FZNFg0AWQe28qe/uWZUcBeiKQPmbAHUgZou23cHCMYxcTzv4U/8lC0b/rq//oDV9MgZr5n8IWOv6H4wsrhNAvp7m1mObYxMpOQVPzYwOvXpX0rbNI8ETTxrHKUBdFbcFbHIz3x604bE4rWSaJccUg44FLTM46csas5ScDuetIcCnGq08RlbInmj7YRgB/KhgiXOaXI9arfY2P8Ay+XQ/wCBr/8AE0fY2/5/Lr/vtf8ACld9h2RZ5PcgfWhmCgszYA6ktgCq62jBgftl0cHoXGD+lZ/iPSptSNk8UdtcLbSs72t0SIpcoVGcA8gnIyD39jRdgkrmwzBcBnxngZPWjI9ua5PxB4UuNXstOgSa2hNpaSRFVTKFmCABdwJVflI3A7hkEGrOtaHqN/rFhf2t3DCunhWhicMxdi37zLdgUG3OD1PSncdl3NXUdOtL/wCWfCy7cBlI3Y9CD1HsRWMthq+n5/su9iliX/ln5gwP+AtnH4MKu22giPxNe6zLIpMojWFAikqAm05JXIP0OPWoR4cSKy8QQ20drDJqfmCJkj27VaIKA2B/eBPHrWM6MJvma17rRlxm4q19BI9Q8RpnzNHgf1YTomff7xq1Fca9KVD22n2YY8b52lY/RQAD+dZPiTwte6rKs1peRwSJYC0G4ttfLAuGA7EDg9QQDU+v+H7zUNX+2Wz2hDLCqtcLua22OWJQYIO7IzgqcqOcU402urYNxfY6CGKSIF7m6aRu5wEQfgP6k1MrgjIcEdOGqO7gjuraWCaNJEkUgq6hlP1BrEtfD722laDZxeQjafNFLOUGBIVjZWI46ktnmtdjPRnQbh6jrjrSb137N43f3d3P5Vxk3g++k1174XsQtW1JL8wfNkupUA/98bhj121qWWiXFv4svdVdbd4bhgUbcN6ARquMbM9VPRwMHpSuU4rudBu4zu49c03zEKFw67B1bcMD8a56HR9R/wCEa1LR5vso86O4SCVZGOfMZyNw28Y3DpmoW8OXD+GBpZitlkE6yYWUBWwQc5WMDPHQoR65p3FyruZ3jb4aaN4lka9ST+z9Rc8zxgFZT23r3PuMH61wNv8ADnx34YvTc+H7uFmH8dvchNw9GV8A/Q5r0nVPDF9d6DpdkGsmubNGUuQVjUlcAhNpVgO4IHsVrodXs5b7Q72xjdBNPavCrkEKGZSM/TJqXFM1jWlFWvdHn9hrnxTjQC68PWFyB/y1eZE/VXx+lbtnc+Pr1Q0lvoGnRnq7SSTsPoFIH60kPhS9TwxqOmF7ZZbq4jmRQ2VUL5eQTsA52HomOec8mrmqeHbrUfD9po6SwWkQfNwVG/IGSoAUID820ngdO9CuJyi30NTTrC6gYSajqk15N1wFWGNfoi/+zE1omRVIDOAT2Lc1zOr6Lq19a22JbR7v+z5rK5Z2ZVzIFBkXA5wVzg469au3mgxXOp6RdtFbyfYQwZpIwWYbMLjjsefamZtLqzZ3Dsw64696CfU1jDRFHiY6rkeSYf8AVbjjz/u+ZjpnZ8ua0pYDI+4XE8Y/uowA/lQKyJck9zj60h4qubVv+fy6/wC+1/8AiaY9u3a7u/8Avtf/AImld9h2RO57ZqRFAFV7a3aJyzTTSZHR2BH8qtdqpEsbM2Pu9TRGp6mmDLyeg9DU44FMCC+vLewtmuLuVYol6sa8k8U/F+W11JoNEjimgQf6wkYP44P+eKzvjP4sF9dJpFjKTAgBkKnhh1H59foB615ZXJKbm9Hoelh8LHl5pnqen/FXxRql4trp9lDJM2SFBUYA6kkjAHuagl+L/iGCV4prWNJEYqyMACpHUEbap/Dewnjs5tQkg3Ws8yw7yeDtVmORySM47dRWR8QbO5j1SG/nhMcd5EChLhi235Tk+uNvX1FZ3961397NVTpOduVHQn4y67/z7wD8R/8AE0f8Lk13/nhD+n/xNcboZ097S+t9TaKJJVURzlcvEw3NlR1wcBT/ALw9K2ZrTw7e3vnSXFtbwloAI4ZgoVdsYcdOvLnPPKn8dOXzf3sHCknblNn/AIXLrv8Az7w/mP8A4mk/4XJruf8AUQ/p/wDE1hK2gyW8MhMMEn2RoyNwfJKyZyMffB2YPfNYWtwWdtfmLT5BJCo++JA4Y5PIOB1GOO3NDj5v72EadJu3Kd1/wuTXf+eEI/L/AOJpR8ZNc728J/Ef/E1wer8TW/8A16Q/+gCvQ/DngeCLTjNfWsLTfZRPLc327yLfcAyhVUjeQM7skYyMZqJPl3b+9jcKKV3Eh/4XJrmf+PaD8x/8TR/wuTXP+faH8x/8TWd4/wBFs9P021vrOxjsEvZyY4GB83YF4bBOVBzkr6kemK59PD081vG1tMss72guxAEIYpu2kA9yDzj0pxvJXTf3sFCi1dxOx/4XLrn/AD7Q/mP/AIml/wCFy63jm1g/Mf8AxNcJJomoxttktip68uvIxnI55AHU9B3p39gaoSi/ZTukJCLvXLYx0GcnqPzFPlfd/eyvZUOyO6Hxm1r/AJ9If++h/wDE0n/C5da/59Yf++h/8TXDHQdT3qiW/mFlRhscHO4KRjnnG9c+mRmq15YXVkENzFsD52ncCGwcHGD68Ucr7v72CpUHskehn4y61/z6Q/8AfQ/+JpB8Zdbzj7JCT6ZH/wATXBakMW+ne9r/AO1HrrfA+hWFrPb6pr8S3EEsO+CEHAV9wA35wDkcgd/wqXp1f3smVOko35TRb4x64jFWtIQwOCCRkf8AjtJ/wuXWv+fWH/vof/E1X8e6HY6hczalokH2Z0ieS7iJ4dww+6BnDY3Ejjp71xOk6bJqks0MMiLKkLSorZ/eFf4R7ntRHXq/vYRp0XG/Kd//AMLm1r/n1g/76H/xNIfjLrf/AD6wfmP/AImuJuPD97FHbNEonM1uJiE/gzu+Xnq2EY4HpUc2g6nCSJLUgjOcOpxjdnof9h/yquV9397K9nQ7I7r/AIXLrf8Az6wf99f/AGNJ/wALk1v/AJ9YPzH/AMTXESeH9ViOHs2znBAdTjkjnB4wQc+lKPDuqZO+3EYAYlnkUAbQ5Oef+mb/AJUcr7v72L2dDsj07wx8XpLnUVg1qGKGB+koYAL+gr1awuIb22S4tpFlicZDLXybd2s9lN5N1GY5AASp6jPrXpXwa8WjT7uTSL+Yi2l+aIseEPf8P/r04zcHq9DHEYaLjzQPczxUMjMchKV3J+7zQibVJPGeTXUeYSoO9OoprNimB5H8ZPCTTCPU9Ot8uCcqg5Oeqj/0ID/e9q8ZKMsvluNjZwQ4xj619c3Kx3EbRSKrow+ZXAIP4VwniX4W2Gs3xu4pRCWABGSDjsO+QO3Gccc1zSptO8djvoYpRjyzK50u6tLVCiWz2/kn9zavuiZ3KszjHzD5lBGARyfwzvGenSt4W1G4mhtF2K0kTzyBWjDbAUReecIoGSDmn/8ACmLYAf6c3HT94eP/AB2kPwXtcY+3N/32f/iawVKad7f195SqU7/EeW6JeWUFnf2uo8w3KqvyJl0K7mDL6cgA89GNa95eeHb+7+03bICfKBREkUYCwggADHGJh+Iru/8AhS1r/wA/rf8Afw//ABNKPgra9Tet/wB9n/4mtve/lKdak3fmPMru40ptMkW2EUMxjK+XGJPmYTZGSc5+THWsGva/+FLWv/P63/fw/wDxNIfgtb/8/wAf++z/APE0nzP7JccRSitzyHU5UlkhMbBgttEpx2IQAiu+0bx5pKabGL+GWG7V4nulit1kW88sYU5JG1jheeQNvvXQf8KWtv8An9P/AH2f/iaP+FLW3/P6f++z/wDE1MoSlvFkutRas2eN3VzLdTvLNLJIzMTukcseTnqauxa7qMKxCCcRmJFjR0RQ2xW3BScZI3c47969XHwXtu96f+/h/wDiaX/hS9r2vW/GQ/8AxNVafZlfWKL3Z5P/AG7fDbhoVCszIFgQBdwwyjA4UjqOhp0fiHUopUlSZN6KVUmJTgZU45HbauPYYr1b/hS1t/z+H/v4f/iaD8Frb/n8/wDIh/8Aiafv9mHt6B5SniHU0MZWdQY8bD5a8YCj07hEB9doqpPf3FxbpbyOPKR2dVCgAMepr2D/AIUtb/8AP5/5EP8A8TS/8KYtOn2w/wDfw/8AxNL3+zBYiijyG/ljkhsAjBjHbbXA7He5x+RH512FrfW0enQxtrFmHit4xCplb93IIJVyPl4IZ15/HtXXH4L23/P4f+/h/wDiaP8AhS9rjm9b/v4f/iaTjJ9H+BLr0mrXOTF/b/YVjk1uzaV4CtwfObMjeRJGMnbzyVGTXEWd5PYy+bavskGMOBypDBgR6cgV7H/wpe1PS9b/AL+H/wCJo/4Uta/8/h/7+H/4mhRkuj/AI16S6nlH9v6lsVPtHCjAOwZH3uc46/vH5/2qVvEOpMHBljw+7I8lP4ixPbj77/8AfRr1b/hS1r/z+H/v4f8A4mj/AIUvaj/l9P8A38P/AMTVe/2Y/b0Dyv8A4STU95fzY9xJz+5XnJJIIxyCScj3qOPXtQjjEcbxKgXaFEK4x8/GMdP3j/nXq5+C9qP+X04/66H/AOJpP+FMWxOPth/77b/4mj3+zD29A8guru51GWLzSZHRBHGqr0UZwAB9TXrXwd8IvGZNU1G3w3ARXHQ9gf5kf7tbvhv4V2Gkagt1NL523oMkk+ozxgHvxntxXfQxJAixxIqIowqIAAB7CnGm5O8tjGvik48sCRVCjFNJzkYyKXdk4HWkwTwPzroOAnNRSnap7mpCR3qLG9skgjtimBXhkcL/AMes35r/AI1KZ5B/y6zfmn/xVT4xSE5NTyvuO/kVTcS9fsk35p/8VQs8uebSf80/+KqfvxTwKOV9wuuxEkzswU20yg/xErgfkax/GCmHTP7ThkeG4snV1kRsHYWAdehByCeMHnHGa3qgvLeO8tJrWcExzIUbB5wRjj3p20BOzucDo+reI7rU7W3e6uiryIHJiUDb8pfOYh2DjqOo9Oei1/V7yxu5EgK+X9nZk2KGZJAjt84PO04GGGcYII5zVu18PaZZXVpcW0AjltYTEhUAbgQAWbj5m46+59a02miT78qL9WApWsXKSb0Rz8vihoYpmewZmgDeZtk4ON/KnHK/Jye24VabVZ5VsyIhbxzXMkMs2Q6oFDYKkjGGIABI7/Sr9xNZTwvDPNA8UilXVpBgg9R1pft1oOPtUHT/AJ6r/jSuu4tOiOePiS9+xOHt1jmCNtm7HG4q2wjoyrnr/EKsHxMbcuJLVpFRny6uM8GXHAHQCPr7itxbu3Ks4njKgZLBwQKz/wDhJNPeUxWf2i8deG+ywlwPx6VLnFbspK+0S4t7I2ktex2xlkETOsELhjIRnAVuhzjg+9U9V1K5g0qyukja2lnmhWSKXaWjDn5lJ6Aj16cU5vEFiEl3eck0a7jBLEyOR64I5HqRwO9Mt/EljPbQyKJ2mlXIt44meQYODwB0zkbuh7Ue1he1xKEt7GbbeJrp7CCae1AZVQykNt3sY2cgKQcD5eufTHFXLLxALi9gtTbBHkYqSZhgYzyOOeg4468ZwanPiOwjlCXguLNm6G6gZAfx6Vbb+z3mS8ZrcvtAWUuMYHTvjjJ+maanF7MbVt4mZd6/JZ3t0HgD2whY27D5d7xkCQZ5/vDHH8Jp15qt4umXUyxxxzwXqQBFO4MpdAeoHUMefxrV/tCyHW8tv+/y/wCNKL60b7t1AfpKp/rTuu5PyMGDxFPELkT2xlaOeUBVIUhA5UAYHzEYyT6HNOPiplX95YgMeF/f/KD8v3iQNo+YDPrXQJPE/wB2VG+jA1J0phePYaHJjD7Tkrnb36dKrtcuBk2sw/FP/iqnZwOp61Hu3nJ6UNeZKIftEp5+yzY+q/409ZpOv2Sf80/+KqZRnknipPpRyvuF12K/2iT/AJ9J/wA0/wDiqY87gE/ZJvzT/wCKq0elR43tweBS5X3C67BGpIBYYz2qTpQBgU13A+vpViHt+dAoooADUZ6fSnE1Edx6HFAD05qSmq2aOc+1ACk0dqMYpDzQAfWmsR6Z/ClJxxRgd6AI9iHqin6qKZJbW8gw8Ebf8BFTdaTaSTSaAoHRdMkIaSzjkx2kyw/InFS39k8+mTWlpILVnTajIuAv4DH049auqMCnUuSNmrD5ne9zlNUiktbKG0vN8srRt9mMYZ1jdQNo3MCzM2eSSBjPpTdEika3mtLQNb3ix/6UGDCNmJK7Nw5G0AbSCeAK6e8tory1ltpwTFKpVtpwcH0NM0+zi0+yitLfeY4xgF23MxJyST3JJJP1rP2XvX6GntPdt1ItMs5LXS4bS8m+1Mq4dnGQeenPUDpz6VENC0sSF1sYUb/pmCg/IECtLGaXFackbJWM+Z3uQRWdtEMR28S/8BBqUJGvREH0UU48U007JCuAx6AUyRwo9/SkdznC9aQLyS3OKAIlDk5JINSRx8YPJ7mnZCnpyakTpzQAuMCilprNgUwI5iegzTol2rjNC88kDNI7beB1oAV2CgmokUsSzDrShSzZY59KlAoA/9k=";

// Premium invoice PDF — mirrors the customer invoiceHTML design
// (dark teal + gold header, logo watermark, gold-bordered table, PAID seal,
// Authorised Signatory, thank-you footer). Devanagari is intentionally NOT
// used: PDFKit built-in fonts have no Devanagari glyphs.
function makeInvoicePDF(o) {
  return new Promise((resolve) => {
    let doc;
    try { doc = new PDFDocument({ size: "A4", margin: 0 }); } catch (e) { return resolve(null); }
    const chunks = [];
    doc.on("data", (c) => chunks.push(c));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", () => resolve(null));
    try {
      const c = (o.customer && typeof o.customer === "object") ? o.customer : {};
      const items = Array.isArray(o.items) ? o.items : [];
      const rs = (n) => "Rs. " + (Number(n) || 0).toLocaleString("en-IN");
      const dt = o.date ? new Date(o.date) : new Date();
      const dstr = dt.toLocaleDateString("en-IN", { day: "numeric", month: "short", year: "numeric" });
      const TEAL = "#0b3b45", GOLD = "#d4af37", GOLDL = "#f4e2a6", CREAM = "#fffdf7";
      const CREAM2 = "#faf5e6", BORD = "#d9bd78", BROWN = "#8a6d2b", GREEN = "#1a7f4b", RED = "#a32";
      const PW = 595.28, PH = 841.89;
      const CX0 = 28, CY0 = 28, CW = 539, CH = 786;
      const LX = 44, RX = 551;
      const verified = !!o.verified || o.stage === "confirmed" || o.stage === "dispatched" || o.stage === "delivered";
      const isX = (o.stage || o.status || "") === "cancelled";
      const isCod = o.method === "cod";
      const sCol = isX ? RED : (isCod ? GREEN : (verified ? GREEN : BROWN));
      const sT = isX ? "CANCELLED" : (isCod ? (verified ? "ORDER CONFIRMED" : "ORDER PLACED") : (verified ? "PAYMENT VERIFIED" : "PAYMENT RECEIVED"));
      const sB = isX ? "VOID" : (isCod ? "COD" : (verified ? "PAID" : "RECEIVED"));
      const sub = items.reduce((s, it) => s + (Number(it.price) || 0) * (Number(it.qty) || 1), 0);
      const disc = Number(o.discount) || 0;
      const del = Number(o.delivery) || 0;
      const tot = Number(o.total) || (sub - disc + del);

      function frame(first) {
        doc.rect(0, 0, PW, PH).fill("#efe9da");
        doc.rect(CX0, CY0, CW, CH).fill(CREAM);
        doc.rect(CX0, CY0, CW, CH).lineWidth(1.5).stroke("#b58b3c");
        doc.rect(CX0 + 8, CY0 + 8, CW - 16, CH - 16).lineWidth(0.75).stroke(BORD);
        // faded logo watermark
        doc.save();
        doc.translate(PW / 2, PH / 2).rotate(-22);
        doc.fillColor(TEAL).opacity(0.05).font("Times-Bold").fontSize(78);
        doc.text("NAI KALA", -260, -30, { width: 520, align: "center" });
        doc.restore();
        doc.opacity(1);
        if (first) {
          doc.rect(CX0, CY0, CW, 104).fill(TEAL);
          try {
            const lg = Buffer.from(NK_LOGO_B64, "base64");
            doc.save();
            doc.circle(78, 80, 34).clip();
            doc.image(lg, 44, 46, { width: 68, height: 68 });
            doc.restore();
            doc.circle(78, 80, 34).lineWidth(2).stroke(GOLD);
          } catch (_) {}
          doc.fillColor(GOLD).font("Times-Bold").fontSize(26);
          doc.text("NAI KALA", 128, 56, { width: 220 });
          doc.fillColor(GOLDL).font("Helvetica").fontSize(8.5);
          doc.text("NAI FOUNDATION  ·  WHITE MARBLE DECOR", 128, 88, { width: 260, characterSpacing: 1.5 });
          doc.fillColor(GOLDL).font("Times-Bold").fontSize(15);
          doc.text("INVOICE", 380, 48, { width: 155, align: "right" });
          doc.fillColor("#ffffff").font("Helvetica").fontSize(10);
          doc.text(o.id || "", 380, 70, { width: 155, align: "right" });
          doc.text(dstr, 380, 86, { width: 155, align: "right" });
          doc.text(c.name || "", 380, 102, { width: 155, align: "right" });
        } else {
          doc.rect(CX0, CY0, CW, 44).fill(TEAL);
          doc.fillColor(GOLDL).font("Times-Bold").fontSize(13);
          doc.text("NAI KALA  —  INVOICE  (continued)", LX, CY0 + 14, { width: 320 });
          doc.fillColor("#ffffff").font("Helvetica").fontSize(10);
          doc.text(o.id || "", 380, CY0 + 15, { width: 155, align: "right" });
        }
      }

      function infoBox(x, y, w, h, title, lines) {
        doc.roundedRect(x, y, w, h, 6).fill(CREAM2);
        doc.roundedRect(x, y, w, h, 6).lineWidth(0.75).stroke(BORD);
        doc.fillColor(BROWN).font("Helvetica-Bold").fontSize(9);
        doc.text(title, x + 12, y + 10, { width: w - 24, characterSpacing: 1 });
        doc.fillColor(TEAL).font("Helvetica").fontSize(10.5);
        let yy = y + 28;
        lines.forEach((ln) => {
          if (!ln) return;
          doc.text(ln, x + 12, yy, { width: w - 24 });
          yy += doc.heightOfString(ln, { width: w - 24 }) + 3;
        });
      }

      const COLS = [
        { x: LX, w: 28, a: "left", t: "#" },
        { x: LX + 28, w: 232, a: "left", t: "Item" },
        { x: LX + 260, w: 60, a: "right", t: "Qty" },
        { x: LX + 320, w: 87, a: "right", t: "Rate" },
        { x: LX + 407, w: 100, a: "right", t: "Amount" }
      ];
      function tableHead(y) {
        doc.rect(LX, y, 507, 22).fill(TEAL);
        doc.fillColor(GOLDL).font("Helvetica-Bold").fontSize(10.5);
        COLS.forEach((col) => {
          doc.text(col.t, col.x + (col.a === "right" ? 0 : 6), y + 6, { width: col.w - (col.a === "right" ? 6 : 12), align: col.a });
        });
        return y + 22;
      }
      function tableRow(y, i, it, alt) {
        if (alt) doc.rect(LX, y, 507, 20).fill(CREAM2);
        doc.fillColor(TEAL).font("Helvetica").fontSize(10.5);
        const nm = String(it.name || "Item");
        const disp = nm.length > 42 ? nm.slice(0, 41) + "…" : nm;
        doc.text(String(i + 1), COLS[0].x + 6, y + 5, { width: 22 });
        doc.text(disp, COLS[1].x + 6, y + 5, { width: 226 });
        doc.text(String(it.qty || 1), COLS[2].x, y + 5, { width: 54, align: "right" });
        doc.text(rs(it.price), COLS[3].x, y + 5, { width: 81, align: "right" });
        doc.text(rs((Number(it.price) || 0) * (Number(it.qty) || 1)), COLS[4].x, y + 5, { width: 94, align: "right" });
        doc.strokeColor("#e6d9b5").lineWidth(0.5).moveTo(LX, y + 20).lineTo(RX, y + 20).stroke();
        return y + 20;
      }
      function totalsBlock(y) {
        const rows = [["Subtotal", rs(sub)]];
        if (disc > 0) rows.push(["Discount", "- " + rs(disc)]);
        rows.push(["Delivery", del > 0 ? rs(del) : "FREE"]);
        doc.fillColor(TEAL).font("Helvetica").fontSize(12);
        let yy = y + 6;
        rows.forEach((r) => {
          doc.text(r[0], 351, yy, { width: 100, align: "right" });
          doc.text(r[1], 451, yy, { width: 100, align: "right" });
          yy += 20;
        });
        doc.strokeColor(GOLD).lineWidth(2).moveTo(351, yy + 2).lineTo(RX, yy + 2).stroke();
        doc.fillColor(TEAL).font("Times-Bold").fontSize(15);
        doc.text("Total", 351, yy + 10, { width: 100, align: "right" });
        doc.text(rs(tot), 451, yy + 10, { width: 100, align: "right" });
        return yy + 34;
      }
      function seal(cx, cy, r) {
        doc.save();
        doc.translate(cx, cy).rotate(-8);
        doc.circle(0, 0, r).lineWidth(2.5).stroke(sCol);
        doc.circle(0, 0, r - 7).lineWidth(1).stroke(sCol);
        doc.fillColor(sCol);
        doc.moveTo(0, -32).lineTo(5, -27).lineTo(0, -22).lineTo(-5, -27).closePath().fill(sCol);
        doc.font("Helvetica-Bold").fontSize(10);
        doc.text(sT, -r + 6, -8, { width: 2 * r - 12, align: "center" });
        doc.font("Helvetica").fontSize(9);
        doc.text(sB, -r + 6, 10, { width: 2 * r - 12, align: "center", characterSpacing: 2 });
        doc.restore();
      }
      function footerBand() {
        doc.rect(CX0, CY0 + CH - 28, CW, 28).fill(TEAL);
        doc.fillColor(GOLDL).font("Helvetica").fontSize(8.5);
        doc.text("THANK YOU FOR SHOPPING WITH NAI KALA  ·  HANDCRAFTED WITH LOVE IN INDIA", CX0, CY0 + CH - 18, { width: CW, align: "center", characterSpacing: 1 });
      }

      // ---------- page 1 ----------
      frame(true);
      const billLines = [c.name || "", c.address || "", c.phone || "", c.email || ""].filter(Boolean);
      infoBox(LX, 150, 246, 104, "BILLED TO", billLines);
      const payLines = [isCod ? "Cash on Delivery (COD)" : "UPI / Bank Transfer"];
      if (isCod) payLines.push("Pay on delivery");
      else if (o.utr) payLines.push("UTR: " + o.utr);
      else payLines.push("Awaiting confirmation");
      infoBox(305, 150, 246, 104, "PAYMENT", payLines);

      let y = tableHead(270);
      items.forEach((it, i) => {
        if (y + 20 > 640) { doc.addPage(); frame(false); y = tableHead(96); }
        y = tableRow(y, i, it, i % 2 === 1);
      });
      if (y > 600) { doc.addPage(); frame(false); y = 96; }
      y = totalsBlock(y + 4);
      if (y > 640) { doc.addPage(); frame(false); y = 96; }
      const sealY = y + 78;
      seal(112, sealY, 58);
      doc.fillColor(TEAL).font("Times-Italic").fontSize(20);
      doc.text("Nai Kala", 351, sealY - 34, { width: 200, align: "right" });
      doc.fillColor("#666666").font("Helvetica").fontSize(10);
      doc.text("Authorised Signatory", 351, sealY - 8, { width: 200, align: "right" });
      doc.text(dstr, 351, sealY + 8, { width: 200, align: "right" });
      footerBand();

      // ---------- payment proof (screenshot) — part of the same invoice ----------
      // Field is `shot` (stored by storeOrder); accept `screenshot` as a fallback.
      const shotSrc = (typeof o.shot === "string" && o.shot) ? o.shot : ((typeof o.screenshot === "string" && o.screenshot) ? o.screenshot : "");
      const isShot = typeof shotSrc === "string" && shotSrc.indexOf("data:image/") === 0 && shotSrc.indexOf(";base64,") !== -1;
      if (isShot) {
        try {
          const b64 = shotSrc.split(",")[1];
          const buf = Buffer.from(b64, "base64");
          let imgW = 300, imgH = 240;
          try { const im = doc.openImage(buf); const sc = Math.min(300 / im.width, 240 / im.height); imgW = Math.round(im.width * sc); imgH = Math.max(60, Math.round(im.height * sc)); } catch (_) {}
          const PROOF_H = 18 + imgH + 16 + 18; // label + image + UTR + padding
          let py = sealY + 58 + 14;
          let newPage = false;
          if (py + PROOF_H > 780) { doc.addPage(); frame(false); py = 110; newPage = true; }
          doc.roundedRect(LX, py, 507, PROOF_H, 6).fill(CREAM2);
          doc.roundedRect(LX, py, 507, PROOF_H, 6).lineWidth(0.75).stroke(BORD);
          doc.fillColor(BROWN).font("Helvetica-Bold").fontSize(10);
          doc.text("PAYMENT PROOF  —  SCREENSHOT", LX + 12, py + 10, { width: 483, characterSpacing: 1 });
          const imgX = LX + 12 + Math.max(0, Math.round((483 - imgW) / 2));
          doc.image(buf, imgX, py + 32, { fit: [300, 240] });
          doc.fillColor(TEAL).font("Helvetica").fontSize(10);
          if (o.utr) doc.text("UTR / Txn ID: " + o.utr, LX + 12, py + 32 + imgH + 8, { width: 483 });
          if (newPage) footerBand();
        } catch (_) {}
      }
      doc.end();
    } catch (e) { try { doc.end(); } catch (_) {} return resolve(null); }
  });
}
/* ===== v10.8 security: order validation + customer cancel (2h window, server-side) ===== */
const CANCEL_WINDOW_MS = 2 * 60 * 60 * 1000; // customer cancel sirf 2 ghante ke andar
const ORDER_RATE = new Map(); // ip -> [timestamps] — order placement + customer cancel spam guard
function orderRateLimited(ip) {
  const now = Date.now(); const arr = (ORDER_RATE.get(ip) || []).filter((t) => now - t < 5 * 60 * 1000);
  if (arr.length >= 10) return true;
  arr.push(now); ORDER_RATE.set(ip, arr); return false;
}
function validateOrder(o) {
  if (!Array.isArray(o.items) || o.items.length === 0) return { error: "Cart khaali hai — order place nahi ho sakta", status: 400 };
  const total = Number(o.total);
  if (!Number.isFinite(total) || total <= 0) return { error: "Order total galat hai", status: 400 };
  const mid = String(o.mid || "");
  if (!mid) return { error: "Payment option chuniye", status: 400 };
  const utr = String(o.utr || "").trim();
  if (mid === "upi" || mid === "bank" || mid === "wholesale") {
    if (!/^\d{12}$/.test(utr)) return { error: "12 digit ka UTR likhiye", status: 400 };
  } else if (mid === "razorpay") {
    if (!/^pay_[A-Za-z0-9]{6,}$/.test(utr)) return { error: "Sahi Razorpay Payment ID likhiye", status: 400 };
  } else if (mid.indexOf("c_") === 0) {
    if (utr && !/^[A-Za-z0-9]{6,30}$/.test(utr)) return { error: "Sahi UTR / Reference likhiye", status: 400 };
  }
  if (mid === "upi" || mid === "bank" || mid === "razorpay" || mid === "wholesale") {
    const shot = o.shot;
    if (typeof shot !== "string" || !shot.startsWith("data:image/") || shot.length < 500) return { error: "Payment screenshot upload karna zaroori hai", status: 400 };
  }
  if (utr) {
    const dup = serverOrders.find((x) => x.utr && x.utr === utr && x.id !== o.id);
    if (dup) return { error: "Ye UTR pehle se use ho chuka hai — dobara check karein", status: 409, duplicateUtr: true };
  }
  return null;
}
async function cancelCustomerOrderApi(req, body) {
  if (orderRateLimited(clientIp(req))) return { status: 429, body: { ok: false, error: "Bahut saari koshishein — thoda ruk kar dobara try karein" } };
  const id = cleanStr(body && body.id, 40);
  const loginId = cleanStr(body && body.loginId, 20);
  const rec = serverOrders.find((x) => x.id === id);
  if (!rec) return { status: 404, body: { ok: false, error: "Order nahi mila" } };
  if (!rec.customer || !rec.customer.loginId || rec.customer.loginId !== loginId) return { status: 403, body: { ok: false, error: "Ye order aapka nahi hai" } };
  if (rec.stage === "cancelled") return { status: 400, body: { ok: false, error: "Order pehle se cancelled hai" } };
  if (rec.stage !== "placed") return { status: 400, body: { ok: false, error: "Order confirm ho chuka hai — cancel nahi ho sakta" } };
  const placedAt = new Date(rec.receivedAt || rec.date || 0).getTime();
  if (!placedAt || Date.now() - placedAt > CANCEL_WINDOW_MS) return { status: 400, body: { ok: false, error: "2 ghante ke baad cancel nahi ho sakta" } };
  rec.stage = "cancelled";
  rec.creditBlocked = true;
  try { stockRestoreForOrder(rec); } catch (e) { console.error("[order " + rec.id + "] stock restore failed:", e.message); }
  persistOrders();
  try { let pa = []; try { const pb = await makeInvoicePDF(rec); if (pb && pb.length > 500) pa = [{ filename: "Nai-Kala-Invoice-" + rec.id + ".pdf", content: pb.toString("base64") }]; } catch (_) {} await notifyAdminStage(rec, "cancelled", null, pa); } catch (_) {}
  return { status: 200, body: { ok: true, id: rec.id, stage: "cancelled" } };
}
/* ---------- stock: Admin-set quantities, auto-decrement on order, restore on cancel ---------- */
function stockKeyFromCartKey(k) {
  if (!k || typeof k !== "string") return null;
  const p = k.split("|");
  if (p.length !== 3) return null; // gift add-on keys (s|gift|...) and others are skipped
  if (!/^\d+$/.test(p[1]) || !/^\d+$/.test(p[2])) return null;
  return p[1] + "-" + p[2];
}
function stockCheckForOrder(o) {
  const st = (serverSettings.data && serverSettings.data.stock) || {};
  const items = Array.isArray(o.items) ? o.items : [];
  for (const x of items) {
    const sk = stockKeyFromCartKey(x.k);
    if (!sk) continue;
    const avail = st[sk];
    if (avail == null) continue; // no entry = unlimited
    const q = Math.max(1, Number(x.qty) || 1);
    if (q > Math.floor(Number(avail) || 0)) return "Out of Stock — " + cleanStr(x.name, 60) + " abhi available nahi hai";
  }
  return null;
}
function stockDecrementForOrder(o) {
  const data = serverSettings.data || {};
  const st = data.stock;
  if (!st || typeof st !== "object") return;
  const items = Array.isArray(o.items) ? o.items : [];
  let changed = false;
  for (const x of items) {
    const sk = stockKeyFromCartKey(x.k);
    if (!sk) continue;
    if (st[sk] == null) continue;
    const q = Math.max(1, Number(x.qty) || 1);
    st[sk] = Math.max(0, Math.floor(Number(st[sk]) || 0) - q);
    changed = true;
  }
  if (changed) { serverSettings.updatedAt = Date.now(); persistSettings(); }
}
function stockRestoreForOrder(rec) {
  if (!rec || rec.stockRestored) return;
  const data = serverSettings.data || {};
  const st = data.stock;
  if (!st || typeof st !== "object") return;
  const items = Array.isArray(rec.items) ? rec.items : [];
  let changed = false;
  for (const x of items) {
    const sk = stockKeyFromCartKey(x.k);
    if (!sk) continue;
    if (st[sk] == null) continue; // entry deleted by Admin = back to unlimited, nothing to restore
    const q = Math.max(1, Number(x.qty) || 1);
    st[sk] = Math.max(0, Math.floor(Number(st[sk]) || 0)) + q;
    changed = true;
  }
  if (changed) { serverSettings.updatedAt = Date.now(); persistSettings(); }
  rec.stockRestored = true;
}
async function handleOrder(body, req) {
  const o = (body && body.order && typeof body.order === "object") ? body.order : {};
  if (!o || !o.id) return { status: 400, body: { ok: false, error: "Order ID missing" } };
  if (req && orderRateLimited(clientIp(req))) return { status: 429, body: { ok: false, error: "Bahut saare orders — thoda ruk kar dobara try karein" } };
  const bad = validateOrder(o);
  if (bad) return { status: bad.status || 400, body: { ok: false, error: bad.error, duplicateUtr: !!bad.duplicateUtr } };
  const stockBad = stockCheckForOrder(o);
  if (stockBad) return { status: 400, body: { ok: false, error: stockBad } };
  if (!storeOrder(o)) return { status: 409, body: { ok: false, error: "Ye order pehle se place ho chuka hai", duplicate: true } };
  try { stockDecrementForOrder(o); } catch (e) { console.error("[order " + cleanStr(o.id, 40) + "] stock decrement failed:", e.message); }
  const invoiceHtml = typeof body.invoiceHtml === "string" ? body.invoiceHtml.slice(0, 400000) : "";
  const customerInvoiceHtml = typeof body.customerInvoiceHtml === "string" ? body.customerInvoiceHtml.slice(0, 400000) : "";
  const lines = [];
  lines.push("Nai Kala — New Order " + cleanStr(o.id, 40));
  lines.push("Total: " + String(Number(o.total) || 0));
  lines.push("Payment: " + cleanStr(o.method, 80));
  if (o.utr) lines.push("UTR: " + cleanStr(o.utr, 40));
  lines.push("");
  (Array.isArray(o.items) ? o.items : []).slice(0, 50).forEach((x) => {
    const q = Math.max(1, Number(x.qty) || 1), p = Number(x.price) || 0;
    lines.push(`- ${cleanStr(x.name, 120)} x${q} @ ${p} = ${p * q}`);
  });
  lines.push("Subtotal: " + String(Number(o.subtotal != null ? o.subtotal : o.total) || 0));
  if (Number(o.discount) > 0) lines.push("Discount: -" + String(Number(o.discount) || 0));
  if (Number(o.delivery) > 0) lines.push("Delivery: " + String(Number(o.delivery) || 0));
  lines.push("");
  const c = (o.customer && typeof o.customer === "object") ? o.customer : {};
  lines.push(`Customer: ${cleanStr(c.name, 80)} · ${cleanStr(c.phone, 20)} · ${cleanStr(c.email, 200)}`);
  lines.push(`Address: ${cleanStr(c.address, 300)}, ${cleanStr(c.city, 80)} ${cleanStr(c.pin, 10)}`);
  lines.push(`Date: ${cleanStr(o.date, 40) || new Date().toISOString()}`);
  let viaAdmin = null, viaCustomer = null;
  const NL = String.fromCharCode(10);
  let pdfAtt = [];
  try {
    const pdfBuf = await makeInvoicePDF(o);
    if (pdfBuf && pdfBuf.length > 500) pdfAtt = [{ filename: "Nai-Kala-Invoice-" + cleanStr(o.id, 40) + ".pdf", content: pdfBuf.toString("base64") }];
  } catch (e) { console.error(`[order ${cleanStr(o.id, 40)}] invoice pdf failed:`, e.message); }
  try {
    viaAdmin = await sendMail(ADMIN_EMAIL, `New order ${cleanStr(o.id, 40)}`, lines.join(NL), true, invoiceHtml, pdfAtt);
    console.log(`[order ${cleanStr(o.id, 40)}] mail via ${viaAdmin}`);
  } catch (e) {
    console.error(`[order ${cleanStr(o.id, 40)}] mail failed:`, e.message);
  }
  if (c.email && EMAIL_RE.test(c.email)) {
    const clines = [];
    clines.push("Namaste " + (cleanStr(c.name, 80) || "customer") + ",");
    clines.push("");
    clines.push("Aapka order " + cleanStr(o.id, 40) + " humein mil gaya hai — payment verify hone ke baad order confirm hoga aur aapko mail aayegi.");
    clines.push("Total: " + String(Number(o.total) || 0));
    if (o.utr) clines.push("UTR: " + cleanStr(o.utr, 40));
    clines.push("");
    (Array.isArray(o.items) ? o.items : []).slice(0, 50).forEach((x) => { const q = Math.max(1, Number(x.qty) || 1), p = Number(x.price) || 0; clines.push("- " + cleanStr(x.name, 120) + " x" + q + " = Rs. " + (p * q)); });
    clines.push("Subtotal: Rs. " + (Number(o.subtotal != null ? o.subtotal : o.total) || 0));
    if (Number(o.discount) > 0) clines.push("Discount: -Rs. " + (Number(o.discount) || 0));
    if (Number(o.delivery) > 0) clines.push("Delivery: Rs. " + (Number(o.delivery) || 0));
    clines.push("");
    clines.push("Deliver to: " + cleanStr(c.address, 300) + ", " + cleanStr(c.city, 80) + " " + cleanStr(c.pin, 10));
    clines.push("Aapka invoice is mail ke saath hai. Track Order ke liye site par apna Order ID use karein.");
    clines.push("");
    clines.push("Dhanyavaad,");
    clines.push("Nai Kala");
    try {
      viaCustomer = await sendMail(c.email, `Nai Kala — Order ${cleanStr(o.id, 40)} Received`, clines.join(NL), false, customerInvoiceHtml || invoiceHtml);
      console.log(`[order ${cleanStr(o.id, 40)}] customer mail via ${viaCustomer}`);
    } catch (e) {
      console.error(`[order ${cleanStr(o.id, 40)}] customer mail failed:`, e.message);
    }
  }
  return { status: 200, body: { ok: true, id: cleanStr(o.id, 40), mail: { admin: viaAdmin, customer: viaCustomer } } };
}

/* ---------- credits / loyalty: per owner-confirmed order, credits = max(0, floor(total/100) - 3) — Rs 400-499 = 1, 500-599 = 2, 600-699 = 3, ... ; target 30 = FREE Taj Mahal (3 inch) ---------- */
const CREDITS_FILE = path.join(__dirname, "data", "credits.json");
const CREDIT_MIN_TOTAL = 400, CREDIT_TARGET = 30;
let credits = {};
try { const raw = fs.readFileSync(CREDITS_FILE, "utf8"); const obj = JSON.parse(raw); if (obj && typeof obj === "object") credits = obj; } catch (_) {}
function persistCredits() { try { fs.mkdirSync(path.dirname(CREDITS_FILE), { recursive: true }); fs.writeFileSync(CREDITS_FILE, JSON.stringify(credits)); } catch (e) { console.error("credits persist failed:", e.message); } redisSet(NK_REDIS.credits, JSON.stringify(credits)); }
function creditKey(id) { return String(id || "").trim().slice(0, 20); }
async function awardCredit(rec) {
  if (!rec || rec.stage !== "confirmed") return;
  if (rec.tier === "wholesaler" || rec.mid === "wholesale") return; // retail loyalty only
  if (rec.credited) return; // ek order ka credit sirf ek baar
  if (rec.creditBlocked) return; // cancelled order kabhi credit nahi kamata
  if (Number(rec.total) < CREDIT_MIN_TOTAL) return;
  const c = rec.customer || {};
  const loginId = creditKey(c.loginId);
  if (!loginId) return;
  rec.credited = true; persistOrders();
  const r = credits[loginId] || (credits[loginId] = { loginId, name: "", username: "", email: "", phone: "", credits: 0, giftPending: false, giftsGiven: 0, creditedOrderIds: [], updatedAt: Date.now() });
  r.name = cleanStr(c.name, 80) || r.name;
  r.email = cleanStr(c.email, 200).toLowerCase() || r.email;
  r.phone = cleanStr(c.phone, 20) || r.phone;
  var earned = Math.max(0, Math.floor(Number(rec.total) / 100) - 3); // Rs 400-499 = 1, 500-599 = 2, 600-699 = 3, ...
  r.credits = Math.max(0, Number(r.credits) || 0) + earned;
  if (!Array.isArray(r.creditedOrderIds)) r.creditedOrderIds = [];
  r.creditedOrderIds.push(rec.id);
  r.updatedAt = Date.now();
  let giftNow = false;
  if (r.credits >= CREDIT_TARGET && !r.giftPending) { r.giftPending = true; giftNow = true; }
  persistCredits();
  if (giftNow) { await notifyGiftPending(loginId, r, rec.id); r.credits = 0; persistCredits(); } // gift pending hote hi balance 0 — excess over 30 lost; pending gift record + owner mail survive
}
async function notifyGiftPending(loginId, r, orderId) {
  const NL = String.fromCharCode(10);
  const text = ["Nai Kala — Credit pura ho gaya! (FREE Taj Mahal 3 inch gift pending)", "", "Customer: " + (r.name || "") + " (" + loginId + ")" + (r.username ? " @" + r.username : ""), "Phone: " + (r.phone || ""), "Email: " + (r.email || ""), "Credits: " + String(Number(r.credits) || 0) + "/30", "", "Is customer ke 30 credits pure ho gaye hain — inhe FREE Taj Mahal (3 inch) gift dena hai.", "Admin panel (Credits tab) me jaakar 'Gift diya' dabayein jab gift de dein.", "", "Order: " + (orderId || "")].join(NL);
  try { const via = await sendMail(ADMIN_EMAIL, "Nai Kala — Credit pura! " + (r.name || loginId) + " — FREE Taj Mahal (3 inch) gift pending", text, true); console.log("[credits " + loginId + "] 30/30 gift mail via " + via); } catch (e) { console.error("[credits " + loginId + "] gift mail failed:", e.message); }
}
function getCreditsApi(req, url) {
  const loginId = creditKey(url.searchParams.get("loginId"));
  const email = String(url.searchParams.get("email") || "").trim().toLowerCase().slice(0, 200);
  const username = cleanStr(url.searchParams.get("username"), 20);
  if (!loginId) return { status: 400, body: { ok: false, error: "Login ID chahiye" } };
  const rec = credits[loginId];
  if (rec) {
    if (username && !rec.username) { rec.username = username; persistCredits(); }
    if (rec.email && email && rec.email !== email) return { status: 403, body: { ok: false, error: "Ye credits aapke nahi hain" } };
    if (rec.email && !email) return { status: 403, body: { ok: false, error: "Email verify karein" } };
    return { status: 200, body: { ok: true, loginId, name: rec.name || "", username: rec.username || "", credits: Number(rec.credits) || 0, giftPending: !!rec.giftPending, giftsGiven: Number(rec.giftsGiven) || 0, target: CREDIT_TARGET, minTotal: CREDIT_MIN_TOTAL } };
  }
  const ord = serverOrders.find((x) => x.customer && x.customer.loginId === loginId);
  if (ord && ord.customer.email && email && ord.customer.email !== email) return { status: 403, body: { ok: false, error: "Ye credits aapke nahi hain" } };
  return { status: 200, body: { ok: true, loginId, name: (ord && ord.customer.name) || "", username: username || "", credits: 0, giftPending: false, giftsGiven: 0, target: CREDIT_TARGET, minTotal: CREDIT_MIN_TOTAL } };
}
function listCreditsApi(req) {
  if (!requireAdmin(req)) return { status: 401, body: { ok: false, error: "Admin login dobara karein" } };
  const list = Object.values(credits).map((r) => ({ loginId: r.loginId, name: r.name || "", username: r.username || "", email: r.email || "", phone: r.phone || "", credits: Number(r.credits) || 0, giftPending: !!r.giftPending, giftsGiven: Number(r.giftsGiven) || 0, updatedAt: r.updatedAt || 0 }));
  list.sort((a, b) => (b.giftPending - a.giftPending) || (b.credits - a.credits));
  return { status: 200, body: { ok: true, credits: list, target: CREDIT_TARGET, minTotal: CREDIT_MIN_TOTAL } };
}
async function giftGivenApi(req, body) {
  if (!requireAdmin(req)) return { status: 401, body: { ok: false, error: "Admin login dobara karein" } };
  const loginId = creditKey(body && body.loginId);
  const rec = loginId && credits[loginId];
  if (!rec) return { status: 404, body: { ok: false, error: "Customer nahi mila" } };
  if (!rec.giftPending) return { status: 400, body: { ok: false, error: "Is customer ka gift pending nahi hai" } };
  // credits ko chhedein nahi — threshold par balance pehle hi 0 ho chuka tha; pending ke dauraan jama hue credits barkaraar rehte hain, koi subtraction nahi
  rec.creditedOrderIds = [];
  rec.giftsGiven = (Number(rec.giftsGiven) || 0) + 1;
  rec.giftPending = false;
  rec.updatedAt = Date.now();
  persistCredits();
  return { status: 200, body: { ok: true, loginId, credits: rec.credits, giftsGiven: rec.giftsGiven, giftPending: rec.giftPending } };
}

await loadFromRedis();

/* ---------- http ---------- */
/* ===== SPLIT HOSTING (CORS): frontend Vercel par, backend Render par =====
   NK_CORS_ORIGINS me frontend ka link daalna, e.g. "https://nai-kala.vercel.app".
   Khaali ho to CORS bilkul band rehta hai — behavior aaj jaisa hi rahega. */
const NK_CORS_ORIGINS = ["https://nai-kala.vercel.app", "https://nai-kala.naikalalluxury.workers.dev", "https://nai-kala.pages.dev", "https://naikala.new.tg", "https://naikala.sitey.one", "https://naikala.sitey.my", "https://naikalaadmin.vercel.app"]; // LIVE FRONTENDS — Vercel + Cloudflare Workers + custom domains
const corsOrigin = (req) => { const o = String(req.headers.origin || ""); if (!o) return ""; return NK_CORS_ORIGINS.filter(Boolean).includes(o) ? o : ""; };
const sameOrigin = (req) => { const o = req.headers.origin; if (!o) return true; try { return new URL(o).host === req.headers.host; } catch { return false; } };
const readBody = (req, max = 1e6) => new Promise((resolve) => {
  let n = 0; const chunks = [];
  req.on("data", (c) => { n += c.length; if (n > max) { resolve({}); req.destroy(); } else chunks.push(c); });
  req.on("end", () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString() || "{}")); } catch { resolve({}); } });
  req.on("error", () => resolve({}));
});
const sendJson = (res, { status, body }) => { res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" }); res.end(JSON.stringify(body)); };
const clientIp = (req) => String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() || req.socket.remoteAddress || "";

http.createServer(async (req, res) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "same-origin");
  const co = corsOrigin(req);
  if (co) { res.setHeader("Access-Control-Allow-Origin", co); res.setHeader("Vary", "Origin"); res.setHeader("Access-Control-Allow-Headers", "Content-Type, x-admin-token"); res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS"); }
  const url = new URL(req.url, "http://x");
  try {
    if (url.pathname.startsWith("/api/")) {
      if (req.method === "GET" && url.pathname === "/api/health") {
        const mail = [BREVO_KEY ? "brevo" : "", RESEND_KEY ? "resend" : ""].filter(Boolean).join("+") || "console";
        return sendJson(res, { status: 200, body: { ok: true, mail, admin: mask(ADMIN_EMAIL), contact: CONTACT_EMAIL, orders: serverOrders.length } });
      }
      if (req.method === "GET" && url.pathname === "/api/orders") return sendJson(res, listOrders(req));
      if (req.method === "GET" && url.pathname === "/api/settings/meta") return sendJson(res, { status: 200, body: { ok: true, updatedAt: serverSettings.updatedAt, keys: Object.keys(serverSettings.data) } });
      if (req.method === "GET" && url.pathname === "/api/settings") return sendJson(res, { status: 200, body: { ok: true, updatedAt: serverSettings.updatedAt, settings: serverSettings.data } });
      if (req.method === "GET" && url.pathname === "/api/track") return sendJson(res, trackOrderApi(req, url));
      if (req.method === "GET" && url.pathname === "/api/credits") return sendJson(res, getCreditsApi(req, url));
      if (req.method === "GET" && url.pathname === "/api/credits/list") return sendJson(res, listCreditsApi(req));
      if (req.method === "GET" && url.pathname === "/api/invoice") {
        if (!requireAdmin(req)) return sendJson(res, { status: 401, body: { ok: false, error: "Admin login dobara karein" } });
        const invId = String(url.searchParams.get("id") || "").trim().slice(0, 40);
        const invRec = serverOrders.find((x) => x.id === invId);
        if (!invRec) return sendJson(res, { status: 404, body: { ok: false } });
        const invPdf = await makeInvoicePDF(invRec);
        if (!invPdf || !invPdf.length) return sendJson(res, { status: 500, body: { ok: false } });
        res.writeHead(200, { "Content-Type": "application/pdf", "Content-Disposition": 'attachment; filename="Nai-Kala-Invoice-' + invId + '.pdf"', "Content-Length": invPdf.length, "Cache-Control": "no-store" });
        return res.end(invPdf);
      }
      if (req.method === "OPTIONS" && co) { res.writeHead(204); return res.end(); }
      if (req.method !== "POST") return sendJson(res, { status: 405, body: { ok: false } });
      if (!sameOrigin(req) && !co) return sendJson(res, { status: 403, body: { ok: false } });
      if (url.pathname === "/api/otp/request") return sendJson(res, await requestOtp(await readBody(req, 2000), clientIp(req)));
      if (url.pathname === "/api/otp/verify") return sendJson(res, verifyOtp(await readBody(req, 2000)));
      if (url.pathname === "/api/order") return sendJson(res, await handleOrder(await readBody(req, 1000000), req));
      if (url.pathname === "/api/order/cancel-customer") return sendJson(res, await cancelCustomerOrderApi(req, await readBody(req, 2000)));
      if (url.pathname === "/api/order/stage") return sendJson(res, await setOrderStageApi(req, await readBody(req, 1000000)));
      if (url.pathname === "/api/order/cancel") return sendJson(res, await cancelOrderApi(req, await readBody(req, 1000000)));
      if (url.pathname === "/api/order/delete") return sendJson(res, await deleteOrderApi(req, await readBody(req, 2000)));
      if (url.pathname === "/api/credits/gift-given") return sendJson(res, await giftGivenApi(req, await readBody(req, 2000)));
      if (url.pathname === "/api/admin/settings") return sendJson(res, saveSettingsApi(req, await readBody(req, 5000000)));
      return sendJson(res, { status: 404, body: { ok: false } });
    }
    if (req.method !== "GET" && req.method !== "HEAD") { res.writeHead(405); return res.end(); }
    if (url.pathname === "/favicon.ico") { res.writeHead(204); return res.end(); }
    const data = fs.readFileSync(INDEX_FILE);
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Content-Length": data.length, "Cache-Control": "no-cache" });
    if (req.method === "HEAD") return res.end();
    res.end(data);
  } catch (e) {
    console.error(e);
    if (!res.headersSent) res.writeHead(500);
    res.end("Server error");
  }
}).listen(PORT, "0.0.0.0", () => {
  const mail = [BREVO_KEY ? `Brevo ON (${BREVO_SENDER})` : "", RESEND_KEY ? "Resend ON" : ""].filter(Boolean).join(" + ") || "NOT set — OTP/order mails sirf server console me dikhenge (testing mode)";
  console.log("====================================================");
  console.log("  NAI KALA v10 — server (real email OTP)");
  console.log(`  Site: http://localhost:${PORT}`);
  console.log(`  Mail: ${mail}`);
  console.log(`  Redis: ${redisOn ? "Upstash ON (durable store)" : "OFF - memory + data/*.json only (set UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN for durability)"}`);
  console.log(`  Admin OTP jayega: ${mask(ADMIN_EMAIL)}`);
  console.log(`  Contact email: ${CONTACT_EMAIL}`);
  console.log("====================================================");
});
