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
const SETTINGS_KEYS = ["secImg", "prices", "dp", "extra", "madd", "newSecs", "pay", "secOn", "acct", "bank", "coupons", "qr", "music", "soc", "itemImg", "disc", "gift", "rv", "rvd", "wh", "catImg", "del"];
let serverSettings = { updatedAt: 0, data: {} };
try { const raw = fs.readFileSync(SETTINGS_FILE, "utf8"); const obj = JSON.parse(raw); if (obj && typeof obj === "object" && obj.data && typeof obj.data === "object") serverSettings = obj; } catch (_) {}
function persistSettings() { try { fs.mkdirSync(path.dirname(SETTINGS_FILE), { recursive: true }); fs.writeFileSync(SETTINGS_FILE, JSON.stringify(serverSettings)); } catch (e) { console.error("settings persist failed:", e.message); } redisSet(NK_REDIS.settings, JSON.stringify(serverSettings)); }
function pickSettings(input) {
  const out = {};
  if (!input || typeof input !== "object") return out;
  for (const k of SETTINGS_KEYS) { if (input[k] !== undefined) out[k] = input[k]; }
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
  serverOrders.push({ id: cleanStr(o.id, 40), date: cleanStr(o.date, 40) || new Date().toISOString(), total: Number(o.total) || 0, method: cleanStr(o.method, 80), mid: cleanStr(o.mid, 40), stage: cleanStr(o.stage, 20), tier: cleanStr(o.tier, 20), subtotal: Number(o.subtotal) || 0, discount: Number(o.discount) || 0, delivery: Number(o.delivery) || 0, shot: cleanStr(o.shot, 250000), utr: cleanStr(o.utr, 40), items: (Array.isArray(o.items) ? o.items : []).slice(0, 50).map((x) => ({ name: cleanStr(x.name, 120), qty: Math.max(1, Number(x.qty) || 1), price: Number(x.price) || 0 })), customer: { name: cleanStr(c.name, 80), phone: cleanStr(c.phone, 20), email: cleanStr(c.email, 200), address: cleanStr(c.address, 300), city: cleanStr(c.city, 80), pin: cleanStr(c.pin, 10), loginId: cleanStr((c.loginId || o.loginId || ""), 20) }, receivedAt: new Date().toISOString() });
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
  const total = String(Number(rec.total) || 0);
  const items = (Array.isArray(rec.items) ? rec.items : []).map((x) => cleanStr(x.name, 120) + " x" + Math.max(1, Number(x.qty) || 1)).join(", ");
  if (st === "cancelled") {
    return { subject: `Nai Kala — Order Cancellation Notice (Order ID: ${id})`, text: ["Dear " + name + ",", "", "This is to formally inform you that your order with Nai Kala has been cancelled.", "", "Order ID: " + id, "Items: " + items, "Order Amount: " + total, "Status: Cancelled", "", "If any payment has already been processed for this order, the refund will be initiated to your original payment method within 5-7 business days.", "", "If you have any questions, please reply to this email or contact us at " + CONTACT_EMAIL + " (WhatsApp: +91 83687 00294).", "", "Warm regards,", "Nai Kala Support Team"].join(NL) };
  }
  const subj = { confirmed: "Payment Confirmed", dispatched: "Order Dispatched", delivered: "Order Delivered" }[st] || "Order Update";
  const line = { confirmed: "Aapka Nai Kala order " + id + " ka PAYMENT CONFIRM ho gaya hai! Hamare karigars aapke order ko pack kar rahe hain.", dispatched: "Khushkhabri! Aapka Nai Kala order " + id + " DISPATCH ho chuka hai aur delivery ke liye nikal gaya hai!", delivered: "Aapka Nai Kala order " + id + " DELIVER ho gaya hai. Nai Kala se shopping ke liye dhanyawad!" }[st] || ("Aapke order " + id + " ka status: " + st);
  return { subject: `Nai Kala — Order ${id}: ${subj}`, text: ["Namaste " + name + ",", "", line, "", "Total: " + total, "", "— Nai Kala"].join(NL) };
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
  viaAdmin = await notifyAdminStage(rec, st, inv);
  return { status: 200, body: { ok: true, id, stage: st, mail: { customer: viaCustomer, admin: viaAdmin } } };
}
async function cancelOrderApi(req, body) {
  if (!requireAdmin(req)) return { status: 401, body: { ok: false, error: "Admin login dobara karein" } };
  const id = cleanStr(body.id, 40);
  const rec = serverOrders.find((x) => x.id === id);
  if (!rec) return { status: 404, body: { ok: false, error: "Order nahi mila" } };
  rec.stage = "cancelled"; rec.creditBlocked = true; persistOrders();
  let viaCustomer = null;
  const c = rec.customer || {};
  if (c.email && EMAIL_RE.test(c.email)) {
    const m = stageMail(rec, "cancelled");
    try { viaCustomer = await sendMail(c.email, m.subject, m.text, false); console.log(`[order ${id}] cancel mail via ${viaCustomer}`); } catch (e) { console.error(`[order ${id}] cancel mail failed:`, e.message); }
  }
  let viaAdmin = null;
  const inv = typeof body.invoiceHtml === "string" ? body.invoiceHtml.slice(0, 400000) : null;
  viaAdmin = await notifyAdminStage(rec, "cancelled", inv);
  return { status: 200, body: { ok: true, id, stage: "cancelled", mail: { customer: viaCustomer, admin: viaAdmin } } };
}
async function notifyAdminStage(rec, st, invoiceHtml) {
  const NL = String.fromCharCode(10);
  const c = rec.customer || {};
  const id = cleanStr(rec.id, 40);
  const items = (Array.isArray(rec.items) ? rec.items : []).map((x) => cleanStr(x.name, 120) + " x" + Math.max(1, Number(x.qty) || 1)).join(", ");
  const subj = { confirmed: "Payment Confirmed", dispatched: "Order Dispatched", delivered: "Order Delivered", cancelled: "Order Cancelled" }[st] || st;
  const text = ["Order " + id + " — " + subj, "", "Customer: " + cleanStr(c.name, 80), "Phone: " + cleanStr(c.phone, 20), "Email: " + cleanStr(c.email, 120), "Address: " + cleanStr(c.address, 300) + ", " + cleanStr(c.city, 80) + " " + cleanStr(c.pin, 10), "Items: " + items, "Total: " + String(Number(rec.total) || 0), "Status: " + subj, "", "Poora bill (screenshot ke saath) is mail ke saath attached HTML me hai."].join(NL);
  try { const via = await sendMail(ADMIN_EMAIL, `Nai Kala — Order ${id}: ${subj} (Admin Copy)`, text, true, invoiceHtml || ""); console.log(`[order ${id}] admin stage ${st} mail via ${via}`); return via; } catch (e) { console.error(`[order ${id}] admin stage mail failed:`, e.message); return null; }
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
function makeInvoicePDF(o) {
  return new Promise((resolve) => {
    let doc;
    try { doc = new PDFDocument({ size: "A4", margin: 50 }); } catch (e) { return resolve(null); }
    const chunks = [];
    doc.on("data", (c) => chunks.push(c));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", () => resolve(null));
    try {
      const c = (o.customer && typeof o.customer === "object") ? o.customer : {};
      const items = Array.isArray(o.items) ? o.items : [];
      const rs = (n) => "Rs. " + (Number(n) || 0).toLocaleString("en-IN");
      const dt = o.date ? new Date(o.date) : new Date();
      doc.fontSize(22).fillColor("#0d3b42").text("Nai Kala", { align: "center" });
      doc.fontSize(10).fillColor("#5d625f").text("White Marble Decor  |  WhatsApp +91 83687 00294  |  adminnaikala8@gmail.com", { align: "center" });
      doc.moveDown(0.6);
      doc.fontSize(16).fillColor("#1c1b18").text("INVOICE", { align: "center" });
      doc.moveDown(0.6);
      doc.fontSize(11).fillColor("#1c1b18");
      doc.text("Order ID: " + cleanStr(o.id, 40));
      doc.text("Date: " + dt.toLocaleString("en-IN"));
      doc.text("Payment: " + cleanStr(o.method, 80));
      if (o.utr) doc.text("UTR: " + cleanStr(o.utr, 40));
      doc.moveDown(0.5);
      doc.fontSize(12).text("Bill To:");
      doc.fontSize(11);
      doc.text(cleanStr(c.name, 80) || "Customer");
      if (c.phone) doc.text("Phone: " + cleanStr(c.phone, 20));
      if (c.email) doc.text("Email: " + cleanStr(c.email, 200));
      const addr = [cleanStr(c.address, 300), cleanStr(c.city, 80), cleanStr(c.pin, 10)].filter(Boolean).join(", ");
      if (addr) doc.text("Address: " + addr);
      doc.moveDown(0.7);
      // items table (one line per item)
      doc.fontSize(11).fillColor("#0d3b42").text("Items", { underline: true });
      doc.fillColor("#1c1b18");
      let y = doc.y + 4;
      items.slice(0, 50).forEach((x) => {
        const name = cleanStr(x.name, 60), qty = Math.max(1, Number(x.qty) || 1), price = Number(x.price) || 0;
        doc.text(name, 50, y, { width: 280 });
        doc.text("x" + qty, 340, y, { width: 40 });
        doc.text(rs(price * qty), 430, y, { width: 80, align: "right" });
        y += 16;
        if (y > 720) { doc.addPage(); y = 60; }
      });
      doc.y = y + 6;
      doc.text("Subtotal: " + rs(o.subtotal != null ? o.subtotal : o.total), { align: "right" });
      if (Number(o.discount) > 0) doc.text("Discount: -" + rs(o.discount), { align: "right" });
      if (Number(o.delivery) > 0) doc.text("Delivery: " + rs(o.delivery), { align: "right" });
      doc.fontSize(13).text("Total: " + rs(o.total), { align: "right" });
      doc.moveDown(0.5);
      doc.fontSize(10).fillColor("#5d625f").text("Thank you for shopping with Nai Kala. Track your order on the site with your Order ID.", { align: "center" });
      // payment screenshot on its own page (if one was uploaded)
      if (o.shot && typeof o.shot === "string") {
        const m = o.shot.match(/^data:image\/(jpeg|jpg|png);base64,([A-Za-z0-9+/=]+)$/);
        if (m) {
          try {
            const buf = Buffer.from(m[2], "base64");
            doc.addPage();
            doc.fontSize(13).fillColor("#1c1b18").text("Payment Screenshot", { align: "center" });
            doc.moveDown(0.5);
            doc.image(buf, 70, doc.y, { width: 450, align: "center" });
          } catch (_) { /* image unreadable - invoice still valid without it */ }
        }
      }
    } catch (e) { try { doc.end(); } catch (_) {} return resolve(null); }
    doc.end();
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
  persistOrders();
  try { await notifyAdminStage(rec, "cancelled", null); } catch (_) {}
  return { status: 200, body: { ok: true, id: rec.id, stage: "cancelled" } };
}
async function handleOrder(body, req) {
  const o = (body && body.order && typeof body.order === "object") ? body.order : {};
  if (!o || !o.id) return { status: 400, body: { ok: false, error: "Order ID missing" } };
  if (req && orderRateLimited(clientIp(req))) return { status: 429, body: { ok: false, error: "Bahut saare orders — thoda ruk kar dobara try karein" } };
  const bad = validateOrder(o);
  if (bad) return { status: bad.status || 400, body: { ok: false, error: bad.error, duplicateUtr: !!bad.duplicateUtr } };
  if (!storeOrder(o)) return { status: 409, body: { ok: false, error: "Ye order pehle se place ho chuka hai", duplicate: true } };
  const invoiceHtml = typeof body.invoiceHtml === "string" ? body.invoiceHtml.slice(0, 400000) : "";
  const customerInvoiceHtml = typeof body.customerInvoiceHtml === "string" ? body.customerInvoiceHtml.slice(0, 400000) : "";
  const lines = [];
  lines.push("Nai Kala — New Order " + cleanStr(o.id, 40));
  lines.push("Total: " + String(Number(o.total) || 0));
  lines.push("Payment: " + cleanStr(o.method, 80));
  if (o.utr) lines.push("UTR: " + cleanStr(o.utr, 40));
  lines.push("");
  (Array.isArray(o.items) ? o.items : []).slice(0, 50).forEach((x) => {
    lines.push(`- ${cleanStr(x.name, 120)} x${Math.max(1, Number(x.qty) || 1)} = ${Number(x.price) || 0}`);
  });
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
    (Array.isArray(o.items) ? o.items : []).slice(0, 50).forEach((x) => { clines.push("- " + cleanStr(x.name, 120) + " x" + Math.max(1, Number(x.qty) || 1)); });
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
