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
// Mail: Resend (RESEND_API_KEY) and/or Gmail SMTP (SMTP_USER/SMTP_PASS).
// Admin mails try Resend first; customer/wholesale mails try SMTP first —
// Resend's free test sender (onboarding@resend.dev) only reaches the
// account owner's own inbox, so customer OTPs need SMTP or a verified
// domain in Resend. No provider set => the mail text prints to the server
// console only (testing mode) and the API still returns ok.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import nodemailer from "nodemailer";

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
const smtpPort = Number(process.env.SMTP_PORT) || 465;
const smtp = (process.env.SMTP_USER && process.env.SMTP_PASS)
  ? nodemailer.createTransport({ host: process.env.SMTP_HOST || "smtp.gmail.com", port: smtpPort, secure: smtpPort === 465, auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } })
  : null;

async function viaResend(to, subject, text) {
  const r = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${RESEND_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({ from: process.env.MAIL_FROM || "Nai Kala <onboarding@resend.dev>", to: [to], subject, text }),
    signal: AbortSignal.timeout(15_000),
  });
  if (!r.ok) throw new Error(`resend ${r.status}: ${(await r.text()).slice(0, 200)}`);
}
async function viaSmtp(to, subject, text) {
  await smtp.sendMail({ from: `"Nai Kala" <${process.env.SMTP_FROM || process.env.SMTP_USER}>`, to, subject, text });
}
// toAdmin=true: Resend first, then SMTP. Otherwise: SMTP first, then Resend.
async function sendMail(to, subject, text, toAdmin = false) {
  const R = RESEND_KEY ? ["resend", viaResend] : null;
  const S = smtp ? ["smtp", viaSmtp] : null;
  const chain = (toAdmin ? [R, S] : [S, R]).filter(Boolean);
  if (!chain.length) {
    console.log(`\n[DEV MAIL -> ${to}]\nSubject: ${subject}\n${text}\n`);
    return "console";
  }
  let last;
  for (const [name, fn] of chain) {
    try { await fn(to, subject, text); return name; }
    catch (e) { last = e; console.error(`mail via ${name} failed:`, e.message); }
  }
  throw last;
}

/* ---------- OTP store (in memory) ---------- */
const sha = (s, salt = "") => crypto.createHash("sha256").update(salt + ":" + s).digest();
const mask = (e) => e.replace(/^(.).*(@.*)$/, "$1•••••$2");
const otps = new Map(); // "kind:email" -> {hash, salt, expires, tries, lastSent}
setInterval(() => { const n = Date.now(); for (const [k, v] of otps) if (v.expires < n) otps.delete(k); }, 60_000).unref();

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
  return { status: 200, body: { ok: true } };
}

/* ---------- order mail (never blocks checkout) ---------- */
const cleanStr = (v, n) => (typeof v === "string" ? v.slice(0, n) : "");
async function handleOrder(body) {
  const o = (body && body.order && typeof body.order === "object") ? body.order : {};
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
  try {
    const via = await sendMail(ADMIN_EMAIL, `New order ${cleanStr(o.id, 40)}`, lines.join("\n"), true);
    console.log(`[order ${cleanStr(o.id, 40)}] mail via ${via}`);
  } catch (e) {
    console.error(`[order ${cleanStr(o.id, 40)}] mail failed:`, e.message);
  }
  return { status: 200, body: { ok: true } };
}

/* ---------- http ---------- */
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
  const url = new URL(req.url, "http://x");
  try {
    if (url.pathname.startsWith("/api/")) {
      if (req.method === "GET" && url.pathname === "/api/health") {
        const mail = RESEND_KEY ? "resend" : smtp ? "smtp" : "console";
        return sendJson(res, { status: 200, body: { ok: true, mail, admin: mask(ADMIN_EMAIL), contact: CONTACT_EMAIL } });
      }
      if (req.method !== "POST") return sendJson(res, { status: 405, body: { ok: false } });
      if (!sameOrigin(req)) return sendJson(res, { status: 403, body: { ok: false } });
      if (url.pathname === "/api/otp/request") return sendJson(res, await requestOtp(await readBody(req, 2000), clientIp(req)));
      if (url.pathname === "/api/otp/verify") return sendJson(res, verifyOtp(await readBody(req, 2000)));
      if (url.pathname === "/api/order") return sendJson(res, await handleOrder(await readBody(req, 20000)));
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
  const mail = RESEND_KEY ? "Resend ON" : smtp ? `SMTP ON (${process.env.SMTP_USER})` : "NOT set — OTP/order mails sirf server console me dikhenge (testing mode)";
  console.log("====================================================");
  console.log("  NAI KALA v10 — server (real email OTP)");
  console.log(`  Site: http://localhost:${PORT}`);
  console.log(`  Mail: ${mail}`);
  console.log(`  Admin OTP jayega: ${mask(ADMIN_EMAIL)}`);
  console.log(`  Contact email: ${CONTACT_EMAIL}`);
  console.log("====================================================");
});
