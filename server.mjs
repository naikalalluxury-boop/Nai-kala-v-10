// Nai Kala v10 — Render-ready Node server with REAL email OTP.
//
// Serves the v10 single-file site (public/index.html) + these APIs:
//   POST /api/admin/open-code {code}  (secret gate; env NK_ADMIN_OPEN_CODE,
//        unset = inactive. Correct code -> gateToken, sent as header
//        x-nk-gate on admin OTP request/verify)
//   POST /api/otp/request {kind:'admin'|'wholesale'|'me', email}
//   POST /api/otp/verify  {kind, email, otp}
//   POST /api/order       {order:{...}}
//   GET  /api/health
//
// OTP: 6 digit, 5-min expiry, 30s resend limit, max 5 verify tries, one-time.
// kind='admin' forces the mail to the server-side ADMIN_EMAIL env var only.
// Other kinds mail the OTP to the email the user entered at signup/login.
// The code is NEVER returned in an API response.
//
// Mail: Resend (RESEND_API_KEY) and/or Brevo (BREVO_API_KEY, HTTPS API).
// Admin mails try Resend first; customer/wholesale mails try Brevo first —
// Resend's free test sender (onboarding@resend.dev) only reaches the
// account owner's own inbox, so customer OTPs need Brevo or a verified
// domain in Resend. Gmail SMTP is NOT used: Render free blocks outbound
// SMTP ports 25/465/587 (connection just times out). No provider set =>
// mail sending THROWS (fail closed), unless NK_DEV_MAIL=1 is set for an
// isolated local test, in which case mail text prints to that console only.
// Never set NK_DEV_MAIL (or any NK_TEST_* var) in production.
import http from "node:http";
import net from "node:net";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import PDFDocument from "pdfkit";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT) || 8000;
const ADMIN_EMAIL = String(process.env.ADMIN_EMAIL || "").trim().toLowerCase(); // env only, NO fallback: missing = Admin OTP fails closed, shop still serves
const CONTACT_EMAIL = (process.env.CONTACT_EMAIL || "adminnaikala8@gmail.com").trim().toLowerCase();
const PUBLIC_DIR = path.join(__dirname, "public");
// Phone upload se files seedhi repo root me aa jayein to bhi chale:
// pehle public/index.html, nahi mila to repo root wali index.html.
const INDEX_FILE = fs.existsSync(path.join(PUBLIC_DIR, "index.html"))
  ? path.join(PUBLIC_DIR, "index.html")
  : path.join(__dirname, "index.html");
const NK_DEV_MAIL = process.env.NK_DEV_MAIL === "1";
// Test-only overrides are honoured ONLY together with NK_DEV_MAIL=1 (isolated
// local mocks). Without that flag production ignores every NK_TEST_* var.
function testMs(name, fallback) { if (!NK_DEV_MAIL) return fallback; const n = Number(process.env[name]); return (Number.isFinite(n) && n >= 0) ? n : fallback; }
/* Real Google reCAPTCHA v2 checkbox. Both keys live only in Render
   Environment; the site key alone may be sent to the Admin page, the
   secret never leaves this server and is never logged. There are no
   fallback or test keys: missing keys disable Admin login only. */
const RECAPTCHA_SITE_KEY = String(process.env.RECAPTCHA_SITE_KEY || "").trim();
const RECAPTCHA_SECRET_KEY = String(process.env.RECAPTCHA_SECRET_KEY || "").trim();
const RECAPTCHA_HOSTNAME = "naikalaadmin.vercel.app";
function recaptchaSiteverifyUrl() {
  // Isolated tests may point siteverify at a loopback mock, and only
  // together with NK_DEV_MAIL=1. Production always uses Google.
  if (NK_DEV_MAIL) {
    try {
      const u = new URL(String(process.env.NK_TEST_RECAPTCHA_SITEVERIFY_URL || ""));
      if (u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "::1")) return u.toString();
    } catch (_) {}
  }
  return "https://www.google.com/recaptcha/api/siteverify";
}
const OTP_TTL = 5 * 60 * 1000, RESEND_MS = testMs("NK_TEST_OTP_RESEND_MS", 30 * 1000), MAX_TRIES = 5;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const KINDS = new Set(["admin", "wholesale", "me"]);

/* ---------- shared security helpers (contract with web/app, 2026-12-15) ---------- */
const ORDER_ID_RE = /^NK-\d{8}-\d{4,8}$/;
const LOGIN_ID_RE = /^[A-Za-z0-9_-]{1,24}$/;
const STOCK_KEY_RE = /^(?:\d+-\d+|[A-Za-z0-9_-]+\|\d+-\d+)$/; // marbles "ci-j", other sections "sec|ci-j"
const isPlainObject = (v) => !!v && typeof v === "object" && !Array.isArray(v);
function escapeHtml(v) { return String(v == null ? "" : v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function sha256Hex(v) { return crypto.createHash("sha256").update(String(v)).digest("hex"); }
// Strict image data URL: png/jpeg/webp only, canonical base64, magic bytes must
// match the declared type. Anything else (svg, html, javascript:, truncated or
// mislabelled data) is invalid.
function validImageDataUrl(v, maxChars) {
  if (typeof v !== "string" || !v || v.length > (maxChars || 2000000)) return false;
  const m = /^data:image\/(png|jpeg|webp);base64,([A-Za-z0-9+/]+={0,2})$/.exec(v);
  if (!m || m[2].length % 4 !== 0) return false;
  let buf; try { buf = Buffer.from(m[2], "base64"); } catch (_) { return false; }
  if (!buf.length || buf.toString("base64") !== m[2]) return false; // canonical only
  if (m[1] === "png") return buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47 && buf[4] === 0x0d && buf[5] === 0x0a && buf[6] === 0x1a && buf[7] === 0x0a;
  if (m[1] === "jpeg") return buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  return buf.length >= 12 && buf.toString("ascii", 0, 4) === "RIFF" && buf.toString("ascii", 8, 12) === "WEBP";
}
function httpsUrlOrBlank(v) {
  const t = typeof v === "string" ? v.trim().slice(0, 500) : "";
  if (!t) return "";
  try { const u = new URL(t); return u.protocol === "https:" ? t : ""; } catch (_) { return ""; }
}
function safeInvoiceFilename(id) { return "Nai-Kala-Invoice-" + String(id || "").replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 60) + ".pdf"; }
// Simple, honest device label from User-Agent: known browser + OS family only,
// no invented model/location, and nothing raw from the header is echoed.
function deviceFromUA(ua) {
  const t = String(ua || "").slice(0, 400);
  const browser = /Edg\//.test(t) ? "Edge" : /OPR\/|Opera/.test(t) ? "Opera" : /Firefox\//.test(t) ? "Firefox" : /Chrome\/|Chromium\//.test(t) ? "Chrome" : /Safari\//.test(t) ? "Safari" : "Unknown browser";
  const os = /Android/.test(t) ? "Android" : /iPhone|iPad|iPod/.test(t) ? "iPhone/iPad" : /Windows/.test(t) ? "Windows" : /Macintosh|Mac OS/.test(t) ? "Mac" : /Linux/.test(t) ? "Linux" : "Unknown device";
  return (browser + " · " + os).slice(0, 80);
}
function istTime(ms) { try { return new Intl.DateTimeFormat("en-IN", { timeZone: "Asia/Kolkata", dateStyle: "medium", timeStyle: "medium" }).format(new Date(ms)) + " IST"; } catch (_) { return new Date(ms).toISOString(); } }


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
    if (!NK_DEV_MAIL) throw new Error("mail provider not configured");
    console.log(String.fromCharCode(10) + "[DEV MAIL -> " + to + "]" + String.fromCharCode(10) + "Subject: " + subject + String.fromCharCode(10) + text + String.fromCharCode(10));
    if (attachments && attachments.length) console.log("[DEV MAIL attachments: " + attachments.map((a) => a.filename).join(", ") + "]");
    return "console";
  }
  let last;
  for (const [name, fn] of chain) {
    try { await fn(to, subject, text, html, attachments); return name; }
    catch (e) { last = e; console.error(`mail via ${name} failed:`, e.message); }
  }
  throw last;
}

/* ---------- OTP + Google reCAPTCHA + email approval + sessions ----------
   Admin entry is three server-verified steps: (1) Google reCAPTCHA v2,
   (2) email OTP, (3) a separate approve/deny email link. A correct OTP
   alone NEVER returns an Admin token. Pending challenges live in memory
   only (a restart cancels them); saved Admin sessions and a deny lock are
   written to the existing durable Upstash store when it is configured, so
   the owner's app login can survive a Render restart. Raw tokens/secrets/
   codes are never stored — token hashes only. */
const sha = (s, salt = "") => crypto.createHash("sha256").update(salt + ":" + s).digest();
const mask = (e) => e.replace(/^(.).*(@.*)$/, "$1•••••$2");
const otps = new Map();          // "kind:email" -> {hash, salt, expires, tries}
const otpState = new Map();      // "kind:email" -> {lastSent} — survives OTP burn/deletion, so cooldown cannot be reset by 5 wrong tries
const recaptchaTokenHashes = new Map(); // token hash -> expiry; raw tokens are never stored
const loginChallenges = new Map(); // pendingSecret hash -> challenge
const loginReview = new Map();     // review token hash -> pendingSecret hash
const adminSessions = new Map();   // token hash -> {id, createdAt, lastActiveAt, expiresAt, device, client, ip}
/* Session-store resilience (2026-12-16): a Redis hiccup at boot must never
   look like "every login died". Until the stored sessions have really been
   read, Admin auth answers 503 (transient), never 401, nothing is persisted
   over the unread store, and loading retries in the background. A token
   missing from memory triggers one fresh store read before any 401 (deploy
   overlap: the login may have been created by the other instance).
   Revocations keep an in-memory tombstone and revoke-all/deny keep a
   "revoked before" instant, so a merge reload can never resurrect them. */
const adminSessionTombstones = new Map(); // token hash -> keep-until
let adminSessionsLoaded = false, adminSessionsDirty = false;
let adminSessionLoadPromise = null, adminSessionLastLoadAt = 0, adminSessionReloadT = null;
let adminSessionsRevokedBefore = 0;
const nkSleep = (ms) => new Promise((r) => setTimeout(r, ms));
const LOGIN_CHALLENGE_TTL = testMs("NK_TEST_LOGIN_TTL_MS", 10 * 60 * 1000);
const ADMIN_LOCK_MS = 30 * 60 * 1000;
/* Session hardening (2026-12-15): 8-hour ABSOLUTE expiry (was 12) plus a
   30-minute IDLE expiry. Admin GET reads (me/orders/sessions/audit/invoice/
   credits/settings) NEVER refresh the idle timer, so background polling
   cannot keep a session alive forever; only mutating Admin endpoints and
   POST /api/admin/activity (sent by the client on real user interaction,
   throttled client-side) refresh lastActiveAt. No session-token rotation:
   the token is saved by the web Admin and the APK, and rotating it would
   need a client update protocol where concurrent polls could invalidate a
   just-saved login; absolute+idle expiry, revocation and step-up OTP give
   the protection without that breakage risk. Test overrides below are
   honoured ONLY with NK_DEV_MAIL=1 (see testMs); production ignores them. */
const ADMIN_SESSION_MS = testMs("NK_TEST_SESSION_MS", 8 * 60 * 60 * 1000);
const ADMIN_IDLE_MS = testMs("NK_TEST_IDLE_MS", 30 * 60 * 1000);
/* Owner request (2026-12-16): ONLY the Admin app gets 7 days and no idle
   lock. Web Admin is unchanged (30-minute idle, 8-hour absolute). The full
   Google reCAPTCHA + OTP + email Approve gate and step-up OTPs are unchanged;
   a longer app session is not a login bypass. */
const ADMIN_APP_SESSION_MS = testMs("NK_TEST_APP_SESSION_MS", 7 * 24 * 60 * 60 * 1000);
const adminSessionDuration = (client) => client === "app" ? ADMIN_APP_SESSION_MS : ADMIN_SESSION_MS;
let adminSessionPersistChain = Promise.resolve(false);
let adminSessionTouchPersistAt = 0;
function persistAdminSessions() {
  if (!redisOn) return Promise.resolve(false);
  if (!adminSessionsLoaded) { adminSessionsDirty = true; return Promise.resolve(false); } // never overwrite an unread store
  const snapshot = JSON.stringify({ v: 1, lockUntil: adminLockUntil, revokedBefore: adminSessionsRevokedBefore,
    sessions: [...adminSessions.entries()].map(([hash, x]) => ({ hash, id: x.id, createdAt: x.createdAt,
      lastActiveAt: x.lastActiveAt, expiresAt: x.expiresAt, device: x.device, client: x.client, ip: x.ip })) });
  // Serialise writes so a slow older snapshot can never overwrite a newer
  // logout/revocation. The snapshot holds token HASHES only, never tokens.
  // A failed write retries; if the store stays down the in-memory session
  // keeps working and the next successful load/persist writes it through.
  adminSessionPersistChain = adminSessionPersistChain
    .then(async () => {
      for (let i = 0; i < 3; i++) {
        if (i) await nkSleep(i === 1 ? 400 : 1200);
        if (await redisSet(NK_REDIS.adminSessions, snapshot)) return true;
      }
      adminSessionsDirty = true;
      console.error("admin sessions persist failed after retries (kept in memory)");
      return false;
    })
    .catch(() => false);
  return adminSessionPersistChain;
}
function restoreAdminSessions(obj) {
  if (!isPlainObject(obj) || !Array.isArray(obj.sessions)) return false;
  const n = Date.now();
  const rb = Number(obj.revokedBefore);
  if (Number.isFinite(rb) && rb > adminSessionsRevokedBefore) adminSessionsRevokedBefore = rb;
  const lock = Number(obj.lockUntil);
  if (Number.isFinite(lock) && lock > n && lock <= n + ADMIN_LOCK_MS + 5 * 60_000 && lock > adminLockUntil) adminLockUntil = lock; // merge: a reload never clears a live deny lock
  const ids = new Set();
  for (const x of obj.sessions.slice(0, 100)) {
    if (!isPlainObject(x)) continue;
    const hash = String(x.hash || ""), id = String(x.id || "");
    const client = x.client === "app" ? "app" : x.client === "web" ? "web" : "";
    const createdAt = Number(x.createdAt), lastActiveAt = Number(x.lastActiveAt), expiresAt = Number(x.expiresAt);
    if (!/^[a-f0-9]{64}$/.test(hash) || !/^[a-f0-9]{32}$/.test(id) || !client || ids.has(id) || adminSessions.has(hash) || adminSessionTombstones.has(hash)) continue;
    if (![createdAt, lastActiveAt, expiresAt].every(Number.isFinite)) continue;
    if (createdAt <= 0 || createdAt > n + 60_000 || expiresAt <= createdAt ||
        expiresAt - createdAt > adminSessionDuration(client) + 60_000 ||
        lastActiveAt < createdAt || lastActiveAt > expiresAt) continue;
    const session = { id, createdAt, lastActiveAt, expiresAt, client,
      device: String(x.device || "").slice(0, 80), ip: String(x.ip || "").slice(0, 60) };
    if (createdAt <= adminSessionsRevokedBefore) continue; // deny / revoke-all stays revoked
    if (sessionExpired(session, n)) continue;
    adminSessions.set(hash, session); ids.add(id);
  }
  return true;
}

let adminLockUntil = 0; // set by an email DENY; no unlock back door, it simply expires
let adminOtpSentAt = [], adminOtpFailures = [], adminAlertAt = 0;
function pruneAuth() {
  const n = Date.now();
  for (const [k, v] of otps) if (v.expires < n) otps.delete(k);
  for (const [k, v] of recaptchaTokenHashes) if (v < n) recaptchaTokenHashes.delete(k);
  for (const [k, v] of adminGateTokens) if (v < n) adminGateTokens.delete(k);
  for (const [k, v] of adminGateState) if (v.lockedUntil && v.lockedUntil < n) adminGateState.delete(k);
  for (const [k, v] of loginChallenges) if (v.expiresAt < n) { loginChallenges.delete(k); if (v.reviewHash) loginReview.delete(v.reviewHash); }
  for (const [k, v] of [...adminSessions]) if (sessionExpired(v, n)) removeAdminSession(k);
  for (const [k, v] of adminSessionTombstones) if (v < n) adminSessionTombstones.delete(k);
  pruneStepup(n);
}
setInterval(pruneAuth, 60_000).unref();

// Sliding-window rate limiter. Returns true when this hit exceeds max.
const ipHits = new Map(), verifyHits = new Map(), recaptchaHits = new Map(), recaptchaConfigHits = new Map(), pollHits = new Map();
function hitsLimited(map, key, max, windowMs) {
  const n = Date.now(), a = (map.get(key) || []).filter((t) => n - t < windowMs);
  a.push(n); map.set(key, a);
  return a.length > max;
}
/* Seconds until a sliding window drops below its cap, so a 429 client can
   wait the FULL remaining time instead of guessing/retrying early.
   windowRetryInSec: cap reached at length >= max (caller did not push).
   hitsRetryInSec: hitsLimited already pushed, cap exceeded at length > max. */
function windowRetryInSec(times, windowMs, max) {
  const n = Date.now(), a = (times || []).filter((t) => n - t < windowMs).sort((x, y) => x - y);
  if (a.length < max) return 1;
  return Math.max(1, Math.ceil((a[a.length - max] + windowMs - n) / 1000));
}
function hitsRetryInSec(map, key, max, windowMs) {
  return windowRetryInSec(map.get(key), windowMs, max + 1);
}
const ipLimited = (ip) => hitsLimited(ipHits, ip, 20, 15 * 60_000); // OTP requests per IP / 15 min
function adminConfigured() { return !!ADMIN_EMAIL && EMAIL_RE.test(ADMIN_EMAIL); }
function adminLockResponse() {
  const n = Date.now();
  if (adminLockUntil <= n) return null;
  return { status: 429, body: { ok: false, locked: true, retryInSec: Math.ceil((adminLockUntil - n) / 1000), error: "Admin login suraksha ke liye kuch der ke liye band hai — baad mein dobara try karein." } };
}

/* ----- real Google reCAPTCHA v2 ("I'm not a robot" checkbox) -----
   Google decides whether the checkbox passes at once or shows its own
   photo-selection challenge. This server only verifies Google's fresh,
   one-time response token; it never fakes or clones Google's UI. v2 has
   no action or score field, so success + exact hostname + a fresh
   challenge timestamp are the applicable siteverify checks. */
function recaptchaConfigured() { return !!(RECAPTCHA_SITE_KEY && RECAPTCHA_SECRET_KEY); }
function recaptchaSetupResponse() {
  return { status: 503, body: { ok: false, configured: false, error: "Google reCAPTCHA setup baki hai — Render Environment me RECAPTCHA_SITE_KEY aur RECAPTCHA_SECRET_KEY set karein." } };
}
function recaptchaConfigApi(req) {
  if (hitsLimited(recaptchaConfigHits, clientIp(req), 120, 15 * 60_000))
    return { status: 429, body: { ok: false, retryInSec: hitsRetryInSec(recaptchaConfigHits, clientIp(req), 120, 15 * 60_000), error: "Bahut zyada koshishein — baad mein dobara try karein." } };
  if (!recaptchaConfigured()) return recaptchaSetupResponse();
  return { status: 200, body: { ok: true, configured: true, siteKey: RECAPTCHA_SITE_KEY } }; // public site key only
}
async function verifyRecaptcha(body, ip) {
  const fail = (status, error, retryInSec) => ({ ok: false, response: { status, body: { ok: false, ...(retryInSec ? { retryInSec } : {}), error } } });
  if (!recaptchaConfigured()) return { ok: false, response: recaptchaSetupResponse() };
  if (hitsLimited(recaptchaHits, ip, 30, 15 * 60_000))
    return fail(429, "Bahut zyada human-check koshishein — baad mein dobara try karein.", hitsRetryInSec(recaptchaHits, ip, 30, 15 * 60_000));
  const token = typeof body.recaptchaToken === "string" ? body.recaptchaToken.trim() : "";
  if (token.length < 10 || token.length > 6000)
    return fail(403, "Google human check poora karein, phir OTP bhejein.");
  const hash = sha256Hex(token), n = Date.now();
  pruneAuth();
  if (recaptchaTokenHashes.has(hash))
    return fail(403, "Ye human check pehle use ho chuka hai — dobara Google check karein.");
  recaptchaTokenHashes.set(hash, n + 5 * 60_000); // consumed locally on ANY verify attempt
  const form = new URLSearchParams({ secret: RECAPTCHA_SECRET_KEY, response: token });
  const cleanIp = String(ip || "").replace(/^::ffff:/, "");
  if (net.isIP(cleanIp)) form.set("remoteip", cleanIp);
  let data = null;
  try {
    const r = await fetch(recaptchaSiteverifyUrl(), {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString(),
      signal: AbortSignal.timeout(8000),
    });
    if (!r.ok) return fail(502, "Google human check verify nahi ho paya — dobara check karke try karein.");
    data = await r.json();
  } catch (_) {
    return fail(502, "Google human check verify nahi ho paya — dobara check karke try karein.");
  }
  const challengedAt = Date.parse(String(data && data.challenge_ts || ""));
  const age = Date.now() - challengedAt;
  if (!data || data.success !== true || data.hostname !== RECAPTCHA_HOSTNAME ||
      !Number.isFinite(challengedAt) || age < -60_000 || age > 10 * 60_000)
    return fail(403, "Google human check pass nahi hua ya expire ho gaya — dobara check karein.");
  return { ok: true };
}


/* ---------- Admin secret open-code gate (2026-12-17) ----------
   POST /api/admin/open-code {code}: the code lives ONLY in the Render
   Environment variable NK_ADMIN_OPEN_CODE — never in code, files, audit
   summaries or logs (only success/failure is audited). Env unset/empty =
   gate INACTIVE: the endpoint answers {ok:true, inactive:true} and Admin
   login works exactly as before, so the owner can never be locked out by
   a missing setting. Correct code -> opaque gateToken (15 minutes, only
   its hash is stored, reusable for the OTP request + verify of one login).
   When the env is set, POST /api/otp/request and POST /api/otp/verify
   with kind="admin" REQUIRE header "x-nk-gate: <gateToken>" and reject
   without it BEFORE reCAPTCHA/OTP checks (a rejected verify does not
   consume the OTP). Existing valid Admin sessions are NOT gated per API
   call — the gate applies at login only. 5 wrong codes from one IP lock
   that IP out of the gate for 15 minutes. Comparison is constant-time
   (hash first, timingSafeEqual on equal-length buffers). */
const ADMIN_GATE_TTL_MS = 15 * 60 * 1000;
const ADMIN_GATE_MAX_WRONG = 5, ADMIN_GATE_LOCK_MS = 15 * 60 * 1000;
const adminGateTokens = new Map(); // gate token hash -> expiresAt
const adminGateState = new Map();  // ip -> {wrong, lockedUntil}; never the code
const openCodeHits = new Map();
function adminOpenCode() { return String(process.env.NK_ADMIN_OPEN_CODE || "").trim(); }
function adminGateCheck(req) {
  if (!adminOpenCode()) return null; // inactive: never lock the owner out
  const tok = String((req && req.headers && req.headers["x-nk-gate"]) || "");
  const exp = (tok && tok.length <= 200) ? adminGateTokens.get(sha256Hex(tok)) : 0;
  if (exp && exp > Date.now()) return null;
  if (exp) adminGateTokens.delete(sha256Hex(tok));
  return { status: 403, body: { ok: false, gateRequired: true,
    error: "Pehle secret open code daalein — uske bina Admin login nahi khulega." } };
}
function openCodeApi(req, body) {
  const expected = adminOpenCode();
  if (!expected) return { status: 200, body: { ok: true, inactive: true } };
  const ip = clientIp(req) || "unknown";
  if (hitsLimited(openCodeHits, ip, 30, 15 * 60_000))
    return { status: 429, body: { ok: false, retryInSec: hitsRetryInSec(openCodeHits, ip, 30, 15 * 60_000), error: "Bahut zyada koshishein — baad mein dobara try karein." } };
  const now = Date.now();
  let st = adminGateState.get(ip) || { wrong: 0, lockedUntil: 0 };
  if (st.lockedUntil > now)
    return { status: 429, body: { ok: false, locked: true,
      retryInSec: Math.ceil((st.lockedUntil - now) / 1000),
      error: "Secret code par lock laga hai — kuch der baad dobara try karein." } };
  if (st.lockedUntil) st = { wrong: 0, lockedUntil: 0 }; // lock expired: fresh tries
  const given = (body && typeof body.code === "string") ? body.code.trim() : "";
  const good = !!given && given.length <= 200 &&
    crypto.timingSafeEqual(sha(given), sha(expected));
  const actor = { client: "admin-gate", device: deviceFromUA(req.headers["user-agent"]), ip };
  if (!good) {
    st.wrong++;
    const locked = st.wrong >= ADMIN_GATE_MAX_WRONG;
    if (locked) st.lockedUntil = now + ADMIN_GATE_LOCK_MS;
    adminGateState.set(ip, st);
    auditEvent("admin-open-code", locked
      ? "Secret open code baar-baar galat — 15 minute lock"
      : "Secret open code galat daala gaya", actor); // never the supplied/expected code
    if (locked)
      return { status: 429, body: { ok: false, locked: true,
        retryInSec: Math.ceil(ADMIN_GATE_LOCK_MS / 1000),
        error: "Bahut galat try — 15 minute baad dobara try karein." } };
    return { status: 401, body: { ok: false, attemptsLeft: ADMIN_GATE_MAX_WRONG - st.wrong,
      error: "Secret code galat hai." } };
  }
  adminGateState.delete(ip);
  const gateToken = crypto.randomBytes(32).toString("hex");
  adminGateTokens.set(sha256Hex(gateToken), now + ADMIN_GATE_TTL_MS);
  auditEvent("admin-open-code", "Secret open code sahi — Admin login gate khula (15 minute)", actor);
  return { status: 200, body: { ok: true, gateToken,
    expiresInSec: Math.round(ADMIN_GATE_TTL_MS / 1000) } };
}
function wholesaleOffResponse() {
  return { status: 403, body: { ok: false, wholesaleOff: true,
    error: "Wholesale abhi band hai — wholesale join/login nahi ho sakta. Retail order kar sakte hain." } };
}

async function requestOtp(body, ip, req) {
  const kind = String(body.kind || "");
  if (!KINDS.has(kind)) return { status: 400, body: { ok: false, error: "Galat request." } };
  if (kind === "admin" && !adminConfigured()) return { status: 503, body: { ok: false, error: "Admin login abhi set nahi hai — server par ADMIN_EMAIL set karna hoga." } };
  if (kind === "admin") { const gate = adminGateCheck(req); if (gate) return gate; }
  if (kind === "wholesale" && !wholesaleEnabled()) return wholesaleOffResponse();
  const email = kind === "admin" ? ADMIN_EMAIL : String(body.email || "").trim().toLowerCase();
  if (!EMAIL_RE.test(email)) return { status: 400, body: { ok: false, error: "Sahi email likhiye." } };
  if (ipLimited(ip)) return { status: 429, body: { ok: false, retryInSec: hitsRetryInSec(ipHits, ip, 20, 15 * 60_000), error: "Bahut zyada OTP requests — baad me try karein." } };
  if (kind === "admin") {
    if (!recaptchaConfigured()) return recaptchaSetupResponse();
    const locked = adminLockResponse(); if (locked) return locked;
    const human = await verifyRecaptcha(body, ip);
    if (!human.ok) return human.response;
    const n = Date.now(); adminOtpSentAt = adminOtpSentAt.filter((t) => n - t < 60 * 60_000);
    if (adminOtpSentAt.length >= 10) return { status: 429, body: { ok: false, retryInSec: windowRetryInSec(adminOtpSentAt, 60 * 60_000, 10), error: "Admin OTP ki seema poori ho gayi — baad mein dobara try karein." } };
  }
  const key = kind + ":" + email, now = Date.now();
  const state = otpState.get(key);
  if (state && now - state.lastSent < RESEND_MS)
    return { status: 429, body: { ok: false, retryInSec: Math.ceil((RESEND_MS - (now - state.lastSent)) / 1000), error: "Naya OTP bhejne ke liye thoda ruk jaiye." } };
  const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
  const salt = crypto.randomBytes(16).toString("hex");
  otps.set(key, { hash: sha(code, salt), salt, expires: now + OTP_TTL, tries: 0 });
  const label = kind === "admin" ? "Admin Login" : kind === "wholesale" ? "Wholesale" : "Customer Login";
  const NL = String.fromCharCode(10);
  try {
    await sendMail(email, "Nai Kala — " + label + " OTP",
      ["Aapka Nai Kala OTP: " + code, "", "Ye 5 minute tak valid hai, sirf " + MAX_TRIES + " try milte hain.", "Agar aapne request nahi kiya to is mail ko ignore karein — OTP kisi ko na dein.", "", "— Nai Kala"].join(NL), kind === "admin");
  } catch (e) {
    otps.delete(key);
    console.error("OTP mail error:", e.message);
    return { status: 502, body: { ok: false, error: "Email nahi bheja ja saka — baad mein dobara koshish karein." } };
  }
  otpState.set(key, { lastSent: now });
  if (kind === "admin") {
    adminOtpSentAt.push(now);
    return { status: 200, body: { ok: true, expiresInSec: OTP_TTL / 1000 } };
  } // admin: no sentTo, address never echoed
  return { status: 200, body: { ok: true, sentTo: mask(email), expiresInSec: OTP_TTL / 1000 } };
}

async function noteAdminOtpFailure(ip, device, client) {
  const n = Date.now();
  adminOtpFailures = adminOtpFailures.filter((t) => n - t < 60 * 60_000); adminOtpFailures.push(n);
  if (adminOtpFailures.length < 5 || n - adminAlertAt < 60 * 60_000 || !adminConfigured()) return;
  adminAlertAt = n; // at most one alert per hour
  auditEvent("admin-otp-failures", "Admin login par 5 ya zyada galat OTP try (1 ghante me)", { client: client === "app" ? "app" : "web", device, ip });
  const NL = String.fromCharCode(10);
  try { await sendMail(ADMIN_EMAIL, "Nai Kala — Admin login par baar-baar galat OTP", ["Pichhle ek ghante mein Admin login par 5 ya zyada galat OTP try hue hain.", "", "Samay: " + istTime(n), "Device: " + device, "IP: " + (ip || "unknown"), "", "Agar ye aap nahi the to apne email ka password turant badlein. OTP kisi ko na dein.", "", "— Nai Kala"].join(NL), true); }
  catch (e) { console.error("admin alert mail failed:", e.message); }
}

/* ----- sessions (saved logins) ----- */
async function createAdminSession(ch) {
  await loadAdminSessionsFromRedis(2); // merge the other instance's logins first; a failure keeps this one in memory only
  const tok = crypto.randomBytes(32).toString("hex"), n = Date.now();
  const session = { id: crypto.randomBytes(16).toString("hex"), createdAt: n, lastActiveAt: n,
    expiresAt: n + adminSessionDuration(ch.client), device: ch.device, client: ch.client, ip: ch.ip };
  adminSessions.set(sha256Hex(tok), session);
  await persistAdminSessions();
  return { tok, session };
}
function sessionExpired(s, n) {
  return n >= s.expiresAt || (s.client !== "app" && n >= s.lastActiveAt + ADMIN_IDLE_MS);
} // app: absolute only; web: absolute OR idle
function removeAdminSession(hash, persist = true) {
  const s = adminSessions.get(hash);
  adminSessions.delete(hash);
  if (s) adminSessionTombstones.set(hash, Date.now() + 8 * 24 * 60 * 60 * 1000); // a reload must not resurrect it
  if (s) {
    purgeStepupForSession(s.id); // step-up codes/tokens die with their session
    if (persist) persistAdminSessions();
  }
  return s || null;
}
// touch=true ONLY for mutating Admin endpoints and /api/admin/activity.
// Every GET read passes touch=false (the default), so polling never
// refreshes the idle timer.
function adminSession(req, touch) {
  const tok = String(req.headers["x-admin-token"] || "");
  if (!tok || tok.length > 200) return null;
  const hash = sha256Hex(tok), s = adminSessions.get(hash), n = Date.now();
  if (!s) return null;
  if (sessionExpired(s, n)) { removeAdminSession(hash); return null; } // expired = deleted, 401
  if (touch) {
    s.lastActiveAt = n;
    if (n - adminSessionTouchPersistAt >= 60_000) { adminSessionTouchPersistAt = n; persistAdminSessions(); }
  }
  return { hash, session: s };
}
function requireAdmin(req) { return !!adminSession(req); }
const admin401 = () => ({ status: 401, body: { ok: false, error: "Admin login dobara karein" } });
function sessionTimes(s) { return { expiresAt: s.expiresAt,
  idleExpiresAt: s.client === "app" ? s.expiresAt : Math.min(s.expiresAt, s.lastActiveAt + ADMIN_IDLE_MS),
  lastActiveAt: s.lastActiveAt, client: s.client }; }
function adminMeApi(req) { const a = adminSession(req); return a ? { status: 200, body: { ok: true, ...sessionTimes(a.session) } } : admin401(); }
const activityHits = new Map();
async function adminActivityApi(req) {
  // Real user interaction only (the client throttles this); refreshes idle,
  // never the absolute expiry.
  const a = adminSession(req); if (!a) return admin401();
  if (hitsLimited(activityHits, a.session.id, 120, 60_000)) return { status: 429, body: { ok: false, retryInSec: hitsRetryInSec(activityHits, a.session.id, 120, 60_000), error: "Thoda ruk kar dobara try karein." } };
  a.session.lastActiveAt = Date.now();
  adminSessionTouchPersistAt = a.session.lastActiveAt;
  await persistAdminSessions();
  return { status: 200, body: { ok: true, ...sessionTimes(a.session) } };
}
async function adminLogoutApi(req) {
  await loadAdminSessionsFromRedis(1);
  const a = adminSession(req, true); if (!a) return admin401();
  const actor = sessionActor(a.session, req);
  removeAdminSession(a.hash, false);
  await persistAdminSessions();
  auditEvent("logout", "Admin logout", actor);
  return { status: 200, body: { ok: true } };
}
function listSessionsApi(req) {
  const a = adminSession(req); if (!a) return admin401();
  pruneAuth();
  if (!adminSessions.has(a.hash)) return admin401();
  const sessions = [...adminSessions.entries()].map(([hash, s]) => ({ id: s.id, current: hash === a.hash, client: s.client, device: s.device, ip: s.ip, loginAt: s.createdAt, lastActiveAt: s.lastActiveAt, expiresAt: s.expiresAt, idleExpiresAt: sessionTimes(s).idleExpiresAt }))
    .sort((x, y) => y.lastActiveAt - x.lastActiveAt);
  return { status: 200, body: { ok: true, count: sessions.length, sessions } };
}
async function revokeSessionApi(req, body) {
  await loadAdminSessionsFromRedis(1);
  const a = adminSession(req, true); if (!a) return admin401();
  const id = typeof body.id === "string" ? body.id : "";
  for (const [hash, s] of adminSessions) if (s.id === id) {
    removeAdminSession(hash, false);
    await persistAdminSessions();
    auditEvent("session-revoke", "Ek saved Admin login revoke kiya (" + (s.client === "app" ? "app" : "web") + ")", sessionActor(a.session, req));
    return { status: 200, body: { ok: true, count: adminSessions.size } };
  }
  return { status: 404, body: { ok: false, error: "Ye login nahi mila" } };
}
async function revokeOthersApi(req) {
  await loadAdminSessionsFromRedis(1);
  const a = adminSession(req, true); if (!a) return admin401();
  let removed = 0;
  for (const hash of [...adminSessions.keys()]) if (hash !== a.hash) { removeAdminSession(hash, false); removed++; }
  await persistAdminSessions();
  auditEvent("session-revoke-others", "Baaki saare saved Admin login revoke kiye (" + removed + ")", sessionActor(a.session, req));
  return { status: 200, body: { ok: true, count: adminSessions.size } };
}
async function revokeAllApi(req, body) {
  await loadAdminSessionsFromRedis(1);
  const a = adminSession(req, true); if (!a) return admin401();
  if (!consumeStepupToken(a.session, "revoke-all", body && body.stepupToken)) return stepup403("revoke-all");
  const actor = sessionActor(a.session, req), removed = adminSessions.size;
  adminSessionsRevokedBefore = Date.now();
  for (const hash of [...adminSessions.keys()]) removeAdminSession(hash, false);
  await persistAdminSessions();
  const summary = "Saare saved Admin login revoke kiye (" + removed + ")";
  auditEvent("session-revoke-all", summary, actor);
  sendSecurityAlert("revoke-all", summary, actor); // fire-and-forget, spam-limited; never blocks the action
  return { status: 200, body: { ok: true, count: 0 } };
}

/* ----- email approve/deny gate ----- */
async function createLoginChallenge(req, body) {
  const client = body.client === "app" ? "app" : "web";
  const device = deviceFromUA(req.headers["user-agent"]), ip = clientIp(req) || "unknown", n = Date.now();
  const pendingSecret = crypto.randomBytes(32).toString("hex");
  const reviewToken = crypto.randomBytes(32).toString("hex");
  const base = String(process.env.NK_PUBLIC_BASE_URL || "https://nai-kala-v-10-ap23.onrender.com").replace(/\/+$/, "");
  const link = base + "/api/admin/login/review?token=" + encodeURIComponent(reviewToken);
  const NL = String.fromCharCode(10);
  const text = ["Kya ye login aapne kiya hai?", "",
    "Nai Kala Admin mein login ke liye sahi OTP daala gaya hai. Login tabhi poora hoga jab aap is link par Approve dabayenge.", "",
    "Samay: " + istTime(n), "Kahan se: " + (client === "app" ? "Admin app" : "Web browser"), "Device: " + device, "IP: " + ip, "",
    "Approve ya Deny karein (link 10 minute valid hai):", link, "",
    "Agar ye aap nahi hain to Deny dabayein — saare saved Admin login band ho jayenge aur Admin login 30 minute ke liye ruk jayega.", "", "— Nai Kala"].join(NL);
  try { await sendMail(ADMIN_EMAIL, "Nai Kala — Kya ye Admin login aapne kiya hai?", text, true); }
  catch (e) { console.error("login review mail failed:", e.message); return null; } // mail failure = no challenge, fail closed
  const pendingHash = sha256Hex(pendingSecret), reviewHash = sha256Hex(reviewToken);
  loginChallenges.set(pendingHash, { status: "pending", reviewHash, createdAt: n, expiresAt: n + LOGIN_CHALLENGE_TTL, client, device, ip });
  loginReview.set(reviewHash, pendingHash);
  return pendingSecret;
}
async function loginStatusApi(body, ip) {
  if (hitsLimited(pollHits, ip, 120, 60_000)) return { status: 429, body: { ok: false, retryInSec: hitsRetryInSec(pollHits, ip, 120, 60_000), error: "Thoda ruk kar dobara try karein." } };
  const secret = typeof body.pendingSecret === "string" ? body.pendingSecret : "";
  const hash = secret ? sha256Hex(secret) : "", ch = hash ? loginChallenges.get(hash) : null;
  if (!ch) return { status: 200, body: { ok: true, status: "expired" } }; // forged / consumed / unknown: same generic answer
  if (ch.expiresAt < Date.now()) { loginChallenges.delete(hash); if (ch.reviewHash) loginReview.delete(ch.reviewHash); return { status: 200, body: { ok: true, status: "expired" } }; }
  if (ch.status === "denied") return { status: 200, body: { ok: true, status: "denied" } };
  if (ch.status === "approved") {
    loginChallenges.delete(hash);
    const made = await createAdminSession(ch);
    auditEvent("login-success", "Admin login poora hua", { client: ch.client, device: ch.device, ip: ch.ip });
    return { status: 200, body: { ok: true, status: "approved", adminToken: made.tok, ...sessionTimes(made.session) } };
  } // token delivered exactly once
  return { status: 200, body: { ok: true, status: "pending" } };
}
function reviewChallenge(token) {
  if (!token || typeof token !== "string" || token.length > 200) return null;
  const pendingHash = loginReview.get(sha256Hex(token));
  const ch = pendingHash ? loginChallenges.get(pendingHash) : null;
  if (!ch || ch.status !== "pending" || ch.expiresAt < Date.now()) return null;
  return { pendingHash, ch };
}
function loginReviewPage(url) {
  // GET does NO action (mail scanners/prefetch safe) — the buttons POST.
  const found = reviewChallenge(url.searchParams.get("token") || "");
  const head = '<!DOCTYPE html><html lang="hi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Nai Kala Admin login</title>'
    + '<style>body{font-family:system-ui,sans-serif;background:#fffaf0;color:#2b2118;margin:0;padding:24px}.card{max-width:440px;margin:40px auto;background:#fff;border:1px solid #d9bd78;border-radius:16px;padding:24px}h1{font-size:20px}button{font-size:16px;padding:12px 20px;border-radius:10px;border:0;margin:6px 6px 0 0;cursor:pointer}.ok{background:#1a7f4b;color:#fff}.no{background:#8b2b2b;color:#fff}li{margin:6px 0}</style></head><body><div class="card">';
  if (!found) return { status: 200, html: head + "<h1>Ye link ab valid nahi hai</h1><p>Link expire ho gaya hai ya pehle use ho chuka hai. Admin se dobara login karein.</p></div></body></html>" };
  const ch = found.ch;
  const script = '<script>function decide(d){var t=new URLSearchParams(location.search).get("token")||"";'
    + 'fetch("/api/admin/login/review",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({token:t,decision:d})})'
    + '.then(function(r){return r.json()}).then(function(j){document.getElementById("out").textContent=j&&j.ok?(d==="approve"?"Login approve ho gaya. Apne Admin par wapas jayein.":"Login deny ho gaya. Saare saved Admin login band kar diye gaye hain aur Admin login 30 minute ke liye ruka hai."):"Ye link ab valid nahi hai.";'
    + 'document.getElementById("btns").style.display="none";}).catch(function(){document.getElementById("out").textContent="Server se connect nahi ho paya — dobara try karein.";});}</script>';
  return { status: 200, html: head + "<h1>Kya ye login aapne kiya hai?</h1><ul>"
    + "<li>Samay: " + escapeHtml(istTime(ch.createdAt)) + "</li>"
    + "<li>Kahan se: " + escapeHtml(ch.client === "app" ? "Admin app" : "Web browser") + "</li>"
    + "<li>Device: " + escapeHtml(ch.device) + "</li>"
    + "<li>IP: " + escapeHtml(ch.ip) + "</li></ul>"
    + "<p>Agar ye aap nahi hain to Deny dabayein — saare saved Admin login band ho jayenge aur Admin login 30 minute ke liye ruk jayega.</p>"
    + '<div id="btns"><button class="ok" onclick="decide(\'approve\')">Approve — haan, main hoon</button>'
    + '<button class="no" onclick="decide(\'deny\')">Deny — ye main nahi</button></div><p id="out"></p></div>' + script + "</body></html>" };
}
async function loginReviewApi(body) {
  const decision = body.decision === "approve" ? "approve" : body.decision === "deny" ? "deny" : "";
  const found = decision ? reviewChallenge(body.token) : null;
  if (!found) return { status: 400, body: { ok: false, error: "Ye link ab valid nahi hai." } };
  if (decision === "approve") {
    loginReview.delete(found.ch.reviewHash); found.ch.reviewHash = ""; found.ch.status = "approved"; // review token one-time
    auditEvent("login-approved", "Email se Admin login approve kiya", { client: found.ch.client, device: found.ch.device, ip: found.ch.ip });
    return { status: 200, body: { ok: true, decision } };
  }
  // DENY: cancel every pending login + Admin OTP, revoke ALL saved sessions,
  // and lock new Admin OTP request/verify for 30 minutes.
  await loadAdminSessionsFromRedis(1);
  adminSessionsRevokedBefore = Date.now();
  for (const ch of loginChallenges.values()) { ch.status = "denied"; ch.reviewHash = ""; }
  loginReview.clear();
  for (const hash of [...adminSessions.keys()]) removeAdminSession(hash, false); // sessions + their step-up codes/tokens
  for (const k of [...otps.keys()]) if (k.startsWith("admin:")) otps.delete(k);
  adminLockUntil = Date.now() + ADMIN_LOCK_MS;
  await persistAdminSessions(); // revoked sessions + deny lock survive restart
  const denyActor = { client: found.ch.client, device: found.ch.device, ip: found.ch.ip };
  auditEvent("login-denied", "Email se Admin login deny kiya — saare saved login band, 30 minute lock", denyActor);
  sendSecurityAlert("login-denied", "Admin login deny hua — saare saved login band ho gaye aur Admin login 30 minute ke liye ruka hai", denyActor);
  return { status: 200, body: { ok: true, decision } };
}

async function verifyOtp(body, req) {
  const kind = String(body.kind || "");
  if (!KINDS.has(kind)) return { status: 400, body: { ok: false, error: "Galat request." } };
  if (kind === "admin" && !adminConfigured()) return { status: 503, body: { ok: false, error: "Admin login abhi set nahi hai — server par ADMIN_EMAIL set karna hoga." } };
  if (kind === "admin") { const gate = adminGateCheck(req); if (gate) return gate; }
  if (kind === "wholesale" && !wholesaleEnabled()) return wholesaleOffResponse();
  const ip = clientIp(req);
  if (hitsLimited(verifyHits, ip, 30, 15 * 60_000)) return { status: 429, body: { ok: false, retryInSec: hitsRetryInSec(verifyHits, ip, 30, 15 * 60_000), error: "Bahut zyada koshishein — baad mein dobara try karein." } };
  if (kind === "admin") { const locked = adminLockResponse(); if (locked) return locked; }
  const email = kind === "admin" ? ADMIN_EMAIL : String(body.email || "").trim().toLowerCase();
  const code = String(body.otp || "").trim();
  const key = kind + ":" + email, c = otps.get(key), now = Date.now();
  if (!c || c.expires < now) { otps.delete(key); return { status: 400, body: { ok: false, expired: true, error: "OTP expire ho gaya — naya OTP bhejein." } }; }
  if (!/^\d{6}$/.test(code)) return { status: 400, body: { ok: false, error: "6 digit ka OTP likhiye" } };
  const good = crypto.timingSafeEqual(sha(code, c.salt), c.hash);
  if (!good) {
    c.tries++;
    if (kind === "admin") await noteAdminOtpFailure(ip, deviceFromUA(req.headers["user-agent"]), body.client);
    if (c.tries >= MAX_TRIES) { otps.delete(key); const st = otpState.get(key); return { status: 429, body: { ok: false, attemptsLeft: 0, retryInSec: st ? Math.max(1, Math.ceil((RESEND_MS - (now - st.lastSent)) / 1000)) : 1, error: "Bahut galat try — naya OTP mangaiye" } }; }
    return { status: 401, body: { ok: false, attemptsLeft: MAX_TRIES - c.tries, error: "OTP galat hai (" + (MAX_TRIES - c.tries) + " try baaki)" } };
  }
  otps.delete(key); // one-time use; cooldown state in otpState survives
  if (kind === "admin") {
    const pendingSecret = await createLoginChallenge(req, body);
    if (!pendingSecret) return { status: 502, body: { ok: false, error: "Approval email nahi bheja ja saka — login poora nahi hua, baad mein dobara try karein." } };
    return { status: 200, body: { ok: true, pending: true, pendingSecret, expiresInSec: Math.round(LOGIN_CHALLENGE_TTL / 1000) } };
  }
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
const NK_REDIS = { settings: "nk:settings", orders: "nk:orders", credits: "nk:credits", audit: "nk:audit", mediaIndex: "nk:media-index", reviews: "nk:reviews", customers: "nk:customers", sales: "nk:sales", adminSessions: "nk:admin-sessions" };
async function redisCmdEx(cmd, args, timeoutMs) {
  if (!redisOn) return { ok: false, result: null };
  try {
    const r = await fetch(UPSTASH_URL, {
      method: "POST",
      headers: { Authorization: "Bearer " + UPSTASH_TOKEN, "Content-Type": "application/json" },
      body: JSON.stringify([cmd].concat(args)),
      signal: AbortSignal.timeout(timeoutMs || 3000),
    });
    if (!r.ok) { console.error("redis " + cmd + " failed: HTTP " + r.status); return { ok: false, result: null }; }
    const j = await r.json();
    if (j && j.error) { console.error("redis " + cmd + " error:", String(j.error).slice(0, 200)); return { ok: false, result: null }; }
    return { ok: true, result: (j && "result" in j) ? j.result : null };
  } catch (e) { console.error("redis " + cmd + " failed:", e.message); return { ok: false, result: null }; }
}
async function redisCmd(cmd, args, timeoutMs) { return (await redisCmdEx(cmd, args, timeoutMs)).result; }
async function redisGet(key) { return redisCmd("GET", [key], 3000); }
async function redisSet(key, value) {
  const ok = await redisCmd("SET", [key, value], 10000);
  return ok === "OK";
}
/* Read the stored Admin sessions and MERGE them into memory (tombstones and
   the revoked-before instant keep revocations dead; sessions this instance
   created while the store was down survive and are written through after).
   Returns true only when the store really answered — an absent key is a
   real empty store, an unreachable store is not. */
async function loadAdminSessionsFromRedis(attempts) {
  if (!redisOn) { adminSessionsLoaded = true; return true; } // local / no-Redis mode: memory is the store
  if (adminSessionLoadPromise) return adminSessionLoadPromise;
  const run = (async () => {
    for (let i = 0; i < (attempts || 1); i++) {
      if (i) await nkSleep(i === 1 ? 500 : 1500);
      const r = await redisCmdEx("GET", [NK_REDIS.adminSessions], 9000);
      adminSessionLastLoadAt = Date.now();
      if (!r.ok) continue;
      if (r.result != null) {
        if (typeof r.result !== "string") continue;
        try { if (!restoreAdminSessions(JSON.parse(r.result))) continue; } catch (_) { continue; }
      }
      adminSessionsLoaded = true;
      if (adminSessionsDirty) { adminSessionsDirty = false; persistAdminSessions(); }
      return true;
    }
    return false;
  })();
  adminSessionLoadPromise = run.finally(() => { adminSessionLoadPromise = null; });
  return adminSessionLoadPromise;
}
function scheduleAdminSessionReload() {
  if (adminSessionReloadT || adminSessionsLoaded || !redisOn) return;
  adminSessionReloadT = setTimeout(async () => {
    adminSessionReloadT = null;
    if (!(await loadAdminSessionsFromRedis(2))) scheduleAdminSessionReload();
  }, 15000);
  if (adminSessionReloadT.unref) adminSessionReloadT.unref();
}
const ADMIN_PROTECTED_EXTRA = ["/api/orders", "/api/invoice", "/api/credits/list", "/api/order/stage",
  "/api/order/cancel", "/api/order/refund-sent", "/api/order/delete", "/api/credits/gift-given"];
const isAdminProtected = (p) => (p.startsWith("/api/admin/") && p !== "/api/admin/recaptcha-config" && p !== "/api/admin/open-code" &&
  !p.startsWith("/api/admin/login/")) || ADMIN_PROTECTED_EXTRA.includes(p);
/* Before any Admin 401 decision: a token this instance does not know gets
   one fresh store read (coalesced, at most about twice a second), and an
   unreadable store answers 503 so the app keeps its saved login and retries
   instead of demanding a fresh OTP. No token, a known token and a revoked
   token fall through to the normal handlers unchanged. */
async function adminSessionGate(req, pathname) {
  if (!redisOn || !isAdminProtected(pathname)) return null;
  const tok = String(req.headers["x-admin-token"] || "");
  if (!tok || tok.length > 200) return null;
  const hash = sha256Hex(tok);
  if (adminSessions.has(hash) || adminSessionTombstones.has(hash)) return null;
  const wait = 500 - (Date.now() - adminSessionLastLoadAt);
  if (adminSessionLastLoadAt && wait > 0) await nkSleep(wait);
  if (!(await loadAdminSessionsFromRedis(2))) {
    scheduleAdminSessionReload();
    return { status: 503, body: { ok: false, error: "Server jaag raha hai — login saved hai, thodi der mein dobara try karein." } };
  }
  return null;
}
async function loadFromRedis() {
  if (!redisOn) { adminSessionsLoaded = true; return false; }
  const [s, o, c, au, mi, rv, cu, sa] = await Promise.all([redisGet(NK_REDIS.settings), redisGet(NK_REDIS.orders), redisGet(NK_REDIS.credits), redisGet(NK_REDIS.audit), redisGet(NK_REDIS.mediaIndex), redisGet(NK_REDIS.reviews), redisGet(NK_REDIS.customers), redisGet(NK_REDIS.sales)]);
  let loaded = false;
  if (typeof s === "string") { try { const obj = JSON.parse(s); if (obj && typeof obj === "object" && obj.data && typeof obj.data === "object") { serverSettings = obj; loaded = true; } } catch (_) {} }
  if (typeof o === "string") { try { const arr = JSON.parse(o); if (Array.isArray(arr)) { serverOrders = arr; loaded = true; } } catch (_) {} }
  if (typeof c === "string") { try { const obj = JSON.parse(c); if (obj && typeof obj === "object") { credits = obj; loaded = true; } } catch (_) {} }
  if (typeof au === "string") { try { const arr = JSON.parse(au); if (Array.isArray(arr)) { auditEvents = cleanAuditEvents(arr); loaded = true; } } catch (_) {} }
  if (typeof mi === "string") { try { const arr = JSON.parse(mi); if (Array.isArray(arr)) { mediaIndex = arr.map(cleanMediaEntry).filter(Boolean).slice(0, MEDIA_INDEX_CAP); loaded = true; } } catch (_) {} }
  if (typeof rv === "string") { try { const arr = JSON.parse(rv); if (Array.isArray(arr)) { serverReviews = arr.map(cleanReview).filter(Boolean).slice(0, REVIEWS_CAP); loaded = true; } } catch (_) {} }
  if (typeof cu === "string") { try { const arr = JSON.parse(cu); if (Array.isArray(arr)) { serverCustomers = cleanCustomers(arr); loaded = true; } } catch (_) {} }
  if (typeof sa === "string") { try { const arr = JSON.parse(sa); if (Array.isArray(arr)) { serverSales = cleanStoredSales(arr); loaded = true; } } catch (_) {} } // after settings, so section ids are known
  /* Sessions get their own longer, retried read: a slow/failed GET here
     used to start the server empty and 401 every valid saved login. */
  if (await loadAdminSessionsFromRedis(3)) { loaded = true; await persistAdminSessions(); } // drop expired/invalid stored sessions
  else { console.error("redis: admin sessions could not be read at boot — Admin auth answers 503 and retries, saved logins are NOT discarded"); scheduleAdminSessionReload(); }
  if (loaded) console.log("redis: settings/orders/credits loaded from Upstash (durable store)");
  else console.log("redis: Upstash empty or unreachable — using file/memory state (will seed on next save)");
  return loaded;
}

/* ---------- audit log + security alerts + step-up OTP (2026-12-15) ----------
   Audit: durable like orders/settings (Upstash nk:audit + data/audit.json
   fallback), latest 300, newest first. Summaries are built by this server
   from whitelisted facts only — NEVER tokens, OTPs, secrets, customer
   name/phone/address/email, screenshots, UTR, bank account numbers or
   full UPI/payment values (payment changes name the FIELD, never the
   value). An audit write failure is logged and never breaks the action.
   Alerts: at most 3 mails per type per hour; the audit log still records
   every event. Step-up: a fresh email OTP for dangerous actions, bound to
   one session + one action, one-time at every stage. No back door: mail
   failure fails the step-up request closed, but normal Admin keeps working
   (no permanent lockout). */
const AUDIT_FILE = path.join(__dirname, "data", "audit.json");
const AUDIT_CAP = 300;
function cleanAuditEvents(arr) {
  return (Array.isArray(arr) ? arr : []).filter(isPlainObject).slice(0, AUDIT_CAP).map((e) => ({
    at: Number.isFinite(Number(e.at)) ? Number(e.at) : 0,
    type: cleanStr(e.type, 60), summary: cleanStr(e.summary, 300),
    client: cleanStr(e.client, 20), device: cleanStr(e.device, 80), ip: cleanStr(e.ip, 60),
  })).filter((e) => e.type);
}
let auditEvents = [];
try { auditEvents = cleanAuditEvents(JSON.parse(fs.readFileSync(AUDIT_FILE, "utf8"))); } catch (_) {}
function persistAudit() {
  try { fs.mkdirSync(path.dirname(AUDIT_FILE), { recursive: true }); fs.writeFileSync(AUDIT_FILE, JSON.stringify(auditEvents)); }
  catch (e) { console.error("audit persist failed:", e.message); }
  redisSet(NK_REDIS.audit, JSON.stringify(auditEvents)); // fire-and-forget; redisSet logs its own failures
}
// Client from the session, but device/IP from the CURRENT request: a saved
// token used from another place must show that place in audit/alerts, not
// the original login.
function sessionActor(s, req) { return { client: (s && s.client) || "", device: req ? deviceFromUA(req.headers["user-agent"]) : ((s && s.device) || ""), ip: req ? clientIp(req) : ((s && s.ip) || "") }; }
function auditEvent(type, summary, actor) {
  try {
    const a = actor || {};
    auditEvents.unshift({ at: Date.now(), type: cleanStr(type, 60), summary: cleanStr(summary, 300), client: cleanStr(a.client, 20), device: cleanStr(a.device, 80), ip: cleanStr(a.ip, 60) });
    if (auditEvents.length > AUDIT_CAP) auditEvents = auditEvents.slice(0, AUDIT_CAP);
    persistAudit();
  } catch (e) { console.error("audit write failed:", e.message); }
}
const auditHits = new Map();
function auditListApi(req) {
  if (!adminSession(req)) return admin401(); // GET read: never refreshes idle
  if (hitsLimited(auditHits, clientIp(req), 120, 60_000)) return { status: 429, body: { ok: false, retryInSec: hitsRetryInSec(auditHits, clientIp(req), 120, 60_000), error: "Thoda ruk kar dobara try karein." } };
  return { status: 200, body: { ok: true, events: auditEvents.slice(0, AUDIT_CAP) } }; // newest first
}

/* ---------- asli visitor count (2026-12-21) ----------
   Sirf ginti, koi personal data nahi: naam/number/IP/cookie kuch store
   nahi hota. Website har session me ek baar visit/product/cart/checkout
   bhejti hai (Accept ho ya na ho — Meta ko kuch nahi jata, ye sirf apne
   server ki ginti hai); order server khud ginta hai jab order sach me
   store ho jaye. Source sirf ek shabd hai (facebook/google/whatsapp/
   instagram/direct/other) jo website referrer se pehchanti hai.
   Store: Upstash hash nk:counts:YYYY-MM-DD (IST din), 40 din expiry;
   Redis na ho to memory + data/counts.json. Purana data wapas nahi aata —
   ginti jis din ye lagega usi din se shuru hogi. */
const COUNT_EVENTS = new Set(["visit", "product", "cart", "checkout", "order"]);
const COUNT_SOURCES = new Set(["facebook", "google", "whatsapp", "instagram", "direct", "other"]);
const COUNTS_FILE = path.join(__dirname, "data", "counts.json");
let memCounts = {}; // "YYYY-MM-DD" -> {field: n} (Redis na ho tab)
try { const o = JSON.parse(fs.readFileSync(COUNTS_FILE, "utf8")); if (o && typeof o === "object") memCounts = o; } catch (_) {}
function istDateStr(ms) {
  const d = new Date((ms || Date.now()) + 19800000); // IST = UTC+5:30
  return d.toISOString().slice(0, 10);
}
function countField(e, src) { return e === "visit" ? "visit:" + src : e; }
async function bumpCount(e, src) {
  const day = istDateStr(), field = countField(e, src || "direct");
  if (redisOn) {
    const key = "nk:counts:" + day;
    const r = await redisCmdEx("HINCRBY", [key, field, 1], 3000);
    if (r.ok) { redisCmd("EXPIRE", [key, 40 * 24 * 3600], 3000); return true; }
    // Redis down: memory me gino taaki Admin me kuch to dikhe (restart par ja sakta hai)
  }
  const d = memCounts[day] || (memCounts[day] = {});
  d[field] = (Number(d[field]) || 0) + 1;
  // sirf pichhle 40 din rakho
  const cutoff = istDateStr(Date.now() - 40 * 86400000);
  for (const k of Object.keys(memCounts)) if (k < cutoff) delete memCounts[k];
  try { fs.mkdirSync(path.dirname(COUNTS_FILE), { recursive: true }); fs.writeFileSync(COUNTS_FILE, JSON.stringify(memCounts)); } catch (_) {}
  return true;
}
const countHits = new Map();
async function countApi(req, body) {
  const e = String((body && body.e) || ""), src = String((body && body.src) || "direct");
  if (!COUNT_EVENTS.has(e) || e === "order" || !COUNT_SOURCES.has(src))
    return { status: 400, body: { ok: false } };
  // Bot/crawler ki ginti nahi (Google/Facebook ke preview bot asli log nahi)
  if (/bot|crawl|spider|slurp|preview|headless|lighthouse|pingdom|uptime/i.test(String(req.headers["user-agent"] || "")))
    return { status: 200, body: { ok: true, counted: false } };
  if (hitsLimited(countHits, clientIp(req) || "unknown", 60, 60_000))
    return { status: 429, body: { ok: false } };
  await bumpCount(e, src);
  return { status: 200, body: { ok: true, counted: true } };
}
async function readDayCounts(day) {
  let raw = null;
  if (redisOn) {
    const r = await redisCmdEx("HGETALL", ["nk:counts:" + day], 4000);
    if (r.ok && Array.isArray(r.result)) {
      raw = {};
      for (let i = 0; i + 1 < r.result.length; i += 2) raw[String(r.result[i])] = Number(r.result[i + 1]) || 0;
    }
  }
  if (!raw) raw = memCounts[day] || {};
  const out = { date: day, visits: 0, product: 0, cart: 0, checkout: 0, order: 0,
    sources: { facebook: 0, google: 0, whatsapp: 0, instagram: 0, direct: 0, other: 0 } };
  for (const [k, v] of Object.entries(raw)) {
    const n = Math.max(0, Number(v) || 0);
    if (k.startsWith("visit:")) { out.visits += n; const s = k.slice(6); if (s in out.sources) out.sources[s] += n; else out.sources.other += n; }
    else if (k in out && k !== "date" && k !== "sources") out[k] += n;
  }
  return out;
}
async function adminCountsApi(req) {
  if (!adminSession(req)) return admin401(); // GET read: idle timer refresh nahi
  const days = [];
  for (let i = 6; i >= 0; i--) days.push(await readDayCounts(istDateStr(Date.now() - i * 86400000)));
  return { status: 200, body: { ok: true, today: days[6], days } };
}

const alertSentAt = new Map(); // type -> [timestamps]
const ALERT_MAX_PER_HOUR = 3;
async function sendSecurityAlert(type, summary, actor) {
  try {
    if (!adminConfigured()) return;
    const n = Date.now();
    const sent = (alertSentAt.get(type) || []).filter((t) => n - t < 60 * 60_000);
    if (sent.length >= ALERT_MAX_PER_HOUR) { alertSentAt.set(type, sent); return; } // spam limit; audit still has every event
    sent.push(n); alertSentAt.set(type, sent);
    const a = actor || {}, NL = String.fromCharCode(10);
    const text = ["Nai Kala Admin me ek suraksha-wala badlaav hua hai.", "",
      "Kya hua: " + cleanStr(summary, 300),
      "Samay: " + istTime(n),
      "Kahan se: " + (a.client === "app" ? "Admin app" : a.client === "customer" ? "Customer site" : "Web browser"),
      "Device: " + (cleanStr(a.device, 80) || "unknown"),
      "IP: " + (cleanStr(a.ip, 60) || "unknown"), "",
      "Agar ye aap nahi the to turant: apne email ka password badlein, Admin ke Login Security / Saved Logins me jaakar anjaan login revoke karein (ya saare login band karein), aur payment settings khud check karein. OTP kisi ko na dein.",
      "Isi tarah ki chetaavni ek ghante me zyada se zyada " + ALERT_MAX_PER_HOUR + " baar bheji jaati hai; poori list Admin ke audit log me hai.", "", "— Nai Kala"].join(NL);
    await sendMail(ADMIN_EMAIL, "Nai Kala — Suraksha chetaavni (" + cleanStr(type, 40) + ")", text, true);
  } catch (e) { console.error("security alert mail failed:", e.message); }
}

/* ----- step-up fresh email OTP for dangerous actions ----- */
const STEPUP_ACTIONS = { "payment-settings": "Payment settings badalna", "revoke-all": "Saare saved Admin login band karna" };
/* Order delete is deliberately NOT a step-up email OTP action (owner
   request 2026-12-16): it uses the owner's own secret delete code from
   Render Environment only (NK_ADMIN_DELETE_CODE). The value is never in
   code, files, responses, audit summaries or logs. There is no OTP
   fallback when the env var is missing. */
const DELETE_CODE_MAX_WRONG = 5;
const DELETE_CODE_LOCK_MS = testMs("NK_TEST_DELETE_CODE_LOCK_MS", 15 * 60 * 1000);
const deleteCodeState = new Map(); // session/IP bucket -> {wrong, lockedUntil}; never the code
function deleteCodeBuckets(session, req) { return ["session:" + session.id, "ip:" + (clientIp(req) || "unknown")]; }
function checkDeleteCode(req, session, supplied) {
  const expected = String(process.env.NK_ADMIN_DELETE_CODE || "").trim();
  if (!/^\d{4,12}$/.test(expected)) return { status: 503, body: { ok: false, deleteCodeNotSet: true, error: "Order delete ka secret code abhi set nahi hai — Render Environment me NK_ADMIN_DELETE_CODE set karein. Order delete nahi hua." } };
  const now = Date.now(), buckets = deleteCodeBuckets(session, req);
  for (const k of buckets) {
    const st = deleteCodeState.get(k);
    if (st && st.lockedUntil > now) return { status: 429, body: { ok: false, deleteCodeLocked: true, retryInSec: Math.ceil((st.lockedUntil - now) / 1000), error: "Bahut baar galat delete code dala gaya — order delete 15 minute ke liye band hai." } };
    if (st && st.lockedUntil && st.lockedUntil <= now) deleteCodeState.delete(k);
  }
  const given = typeof supplied === "string" ? supplied.trim() : "";
  // Hash first so timingSafeEqual always compares equal-length buffers.
  const good = /^\d{4,12}$/.test(given) && crypto.timingSafeEqual(sha(given), sha(expected));
  if (good) { buckets.forEach((k) => deleteCodeState.delete(k)); return null; }
  let locked = false, wrong = 0;
  for (const k of buckets) {
    const st = deleteCodeState.get(k) || { wrong: 0, lockedUntil: 0 };
    st.wrong += 1; wrong = Math.max(wrong, st.wrong);
    if (st.wrong >= DELETE_CODE_MAX_WRONG) { st.lockedUntil = now + DELETE_CODE_LOCK_MS; locked = true; }
    deleteCodeState.set(k, st);
  }
  auditEvent("order-delete-code-failed", locked ? "Order delete galat code par lock hua" : "Order delete galat code par roka gaya", sessionActor(session, req)); // never the supplied/expected code
  if (locked) return { status: 429, body: { ok: false, deleteCodeLocked: true, retryInSec: Math.ceil(DELETE_CODE_LOCK_MS / 1000), error: "Bahut baar galat delete code dala gaya — order delete 15 minute ke liye band hai." } };
  return { status: 400, body: { ok: false, deleteCodeWrong: true, attemptsLeft: DELETE_CODE_MAX_WRONG - wrong, error: "Delete code galat hai — order delete nahi hua." } };
}
const STEPUP_OTP_TTL = testMs("NK_TEST_STEPUP_OTP_TTL_MS", 5 * 60 * 1000);
const STEPUP_TOKEN_TTL = testMs("NK_TEST_STEPUP_TOKEN_TTL_MS", 5 * 60 * 1000);
const STEPUP_COOLDOWN_MS = testMs("NK_TEST_STEPUP_COOLDOWN_MS", 30 * 1000);
const stepupOtps = new Map();   // "sessionId:action" -> {hash, salt, expires, tries, sessionId, action}
const stepupState = new Map();  // "sessionId:action" -> {lastSent, sentAt[]} — survives OTP burn
const stepupTokens = new Map(); // token hash -> {sessionId, action, expires}; raw tokens never stored
const stepupRequestHits = new Map(), stepupVerifyHits = new Map();
function pruneStepup(n) {
  for (const [k, v] of stepupOtps) if (v.expires < n) stepupOtps.delete(k);
  for (const [k, v] of stepupTokens) if (v.expires < n) stepupTokens.delete(k);
}
function purgeStepupForSession(sessionId) {
  for (const [k, v] of [...stepupOtps]) if (v.sessionId === sessionId) stepupOtps.delete(k);
  for (const [k, v] of [...stepupTokens]) if (v.sessionId === sessionId) stepupTokens.delete(k);
  for (const k of [...stepupState.keys()]) if (k.startsWith(sessionId + ":")) stepupState.delete(k);
}
const stepup403 = (action) => ({ status: 403, body: { ok: false, stepupRequired: true, action, error: "Suraksha ke liye email par bheja gaya fresh OTP zaroori hai — koi badlaav nahi kiya gaya." } });
function stepupTokenRecord(session, action, token) {
  if (typeof token !== "string" || !token || token.length > 200) return null;
  const hash = sha256Hex(token), rec = stepupTokens.get(hash);
  if (!rec) return null;
  if (rec.expires < Date.now()) { stepupTokens.delete(hash); return null; }
  if (rec.sessionId !== session.id || rec.action !== action) return null; // wrong session/action: NOT consumed
  return hash;
}
// Consumed ONLY on a successful authorization check for that exact
// session+action, so replay always fails and a wrong-action attempt does
// not burn the owner's token.
function consumeStepupToken(session, action, token) {
  const hash = stepupTokenRecord(session, action, token);
  if (!hash) return false;
  stepupTokens.delete(hash);
  return true;
}
async function stepupRequestApi(req, body) {
  const a = adminSession(req, true); if (!a) return admin401();
  const action = typeof body.action === "string" ? body.action : "";
  const actor = sessionActor(a.session, req);
  if (!STEPUP_ACTIONS[action]) { auditEvent("stepup-request-failed", "Step-up OTP request galat action par roki gayi", actor); return { status: 400, body: { ok: false, error: "Galat request." } }; }
  if (!adminConfigured()) return { status: 503, body: { ok: false, error: "Admin login abhi set nahi hai — server par ADMIN_EMAIL set karna hoga." } };
  if (hitsLimited(stepupRequestHits, clientIp(req), 30, 15 * 60_000)) { auditEvent("stepup-request-failed", "Step-up OTP request rate limit par roki gayi (" + action + ")", actor); return { status: 429, body: { ok: false, retryInSec: hitsRetryInSec(stepupRequestHits, clientIp(req), 30, 15 * 60_000), error: "Bahut zyada koshishein — baad mein dobara try karein." } }; }
  const key = a.session.id + ":" + action, now = Date.now();
  const state = stepupState.get(key) || { lastSent: 0, sentAt: [] };
  state.sentAt = state.sentAt.filter((t) => now - t < 60 * 60_000);
  if (state.lastSent && now - state.lastSent < STEPUP_COOLDOWN_MS) {
    auditEvent("stepup-request-failed", "Step-up OTP request cooldown par roki gayi (" + action + ")", actor);
    return { status: 429, body: { ok: false, retryInSec: Math.ceil((STEPUP_COOLDOWN_MS - (now - state.lastSent)) / 1000), error: "Naya suraksha OTP bhejne ke liye thoda ruk jaiye." } };
  }
  if (state.sentAt.length >= 10) { auditEvent("stepup-request-failed", "Step-up OTP ki ghante ki seema poori (" + action + ")", actor); return { status: 429, body: { ok: false, retryInSec: windowRetryInSec(state.sentAt, 60 * 60_000, 10), error: "Suraksha OTP ki seema poori ho gayi — baad mein dobara try karein." } }; }
  const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
  const salt = crypto.randomBytes(16).toString("hex");
  stepupOtps.set(key, { hash: sha(code, salt), salt, expires: now + STEPUP_OTP_TTL, tries: 0, sessionId: a.session.id, action });
  const NL = String.fromCharCode(10);
  try {
    await sendMail(ADMIN_EMAIL, "Nai Kala — Suraksha OTP (" + STEPUP_ACTIONS[action] + ")",
      ["Aapka Nai Kala suraksha OTP: " + code, "",
       "Ye sirf is kaam ke liye hai: " + STEPUP_ACTIONS[action] + ".",
       "Samay: " + istTime(now), "Device: " + (actor.device || "unknown"), "IP: " + (actor.ip || "unknown"), "",
       "Ye 5 minute tak valid hai, ek hi baar chalega, sirf " + MAX_TRIES + " try milte hain.",
       "Agar ye aap nahi the to OTP kisi ko na dein, apne email ka password badlein aur Admin ke Saved Logins check karein.", "", "— Nai Kala"].join(NL), true);
  } catch (e) {
    stepupOtps.delete(key); // mail failure = fail closed, no code left behind
    console.error("step-up mail error:", e.message);
    auditEvent("stepup-request-failed", "Step-up OTP email nahi bheja ja saka (" + action + ")", actor);
    return { status: 502, body: { ok: false, error: "Suraksha OTP email nahi bheja ja saka — koi badlaav nahi hua, baad mein dobara koshish karein." } };
  }
  state.lastSent = now; state.sentAt.push(now); stepupState.set(key, state);
  auditEvent("stepup-request", "Step-up OTP email par bheja (" + action + ")", actor);
  return { status: 200, body: { ok: true, expiresInSec: Math.round(STEPUP_OTP_TTL / 1000) } };
}
function stepupVerifyApi(req, body) {
  const a = adminSession(req, true); if (!a) return admin401();
  const action = typeof body.action === "string" ? body.action : "";
  const actor = sessionActor(a.session, req);
  if (!STEPUP_ACTIONS[action]) { auditEvent("stepup-verify-failed", "Step-up verify galat action par roka gaya", actor); return { status: 400, body: { ok: false, error: "Galat request." } }; }
  if (hitsLimited(stepupVerifyHits, clientIp(req), 30, 15 * 60_000)) { auditEvent("stepup-verify-failed", "Step-up verify rate limit par roka gaya (" + action + ")", actor); return { status: 429, body: { ok: false, retryInSec: hitsRetryInSec(stepupVerifyHits, clientIp(req), 30, 15 * 60_000), error: "Bahut zyada koshishein — baad mein dobara try karein." } }; }
  const key = a.session.id + ":" + action, c = stepupOtps.get(key), now = Date.now();
  const code = String(body.otp == null ? "" : body.otp).trim();
  if (!c || c.expires < now) { stepupOtps.delete(key); auditEvent("stepup-verify-failed", "Step-up OTP expire / maujood nahi (" + action + ")", actor); return { status: 400, body: { ok: false, expired: true, error: "Suraksha OTP expire ho gaya — naya OTP bhejein." } }; }
  if (!/^\d{6}$/.test(code)) { auditEvent("stepup-verify-failed", "Step-up OTP ka format galat (" + action + ")", actor); return { status: 400, body: { ok: false, error: "6 digit ka OTP likhiye" } }; }
  if (!crypto.timingSafeEqual(sha(code, c.salt), c.hash)) {
    c.tries++;
    auditEvent("stepup-verify-failed", "Step-up OTP galat daala gaya (" + action + ")", actor);
    if (c.tries >= MAX_TRIES) { stepupOtps.delete(key); const st = stepupState.get(key); return { status: 429, body: { ok: false, attemptsLeft: 0, retryInSec: st && st.lastSent ? Math.max(1, Math.ceil((STEPUP_COOLDOWN_MS - (now - st.lastSent)) / 1000)) : 1, error: "Bahut galat try — naya suraksha OTP mangaiye" } }; }
    return { status: 401, body: { ok: false, attemptsLeft: MAX_TRIES - c.tries, error: "Suraksha OTP galat hai (" + (MAX_TRIES - c.tries) + " try baaki)" } };
  }
  stepupOtps.delete(key); // one-time code
  const tok = crypto.randomBytes(32).toString("hex");
  stepupTokens.set(sha256Hex(tok), { sessionId: a.session.id, action, expires: now + STEPUP_TOKEN_TTL });
  auditEvent("stepup-verify", "Step-up OTP sahi verify hua (" + action + ")", actor);
  return { status: 200, body: { ok: true, stepupToken: tok, expiresInSec: Math.round(STEPUP_TOKEN_TTL / 1000) } };
}

/* ---------- order store: server-side record (mail stays the permanent backup) ---------- */
const ORDERS_FILE = path.join(__dirname, "data", "orders.json");
let serverOrders = [];
try { const raw = fs.readFileSync(ORDERS_FILE, "utf8"); const arr = JSON.parse(raw); if (Array.isArray(arr)) serverOrders = arr; } catch (_) {}
/* Durable writes (2026-12-17): order placement and Admin settings saves now
   AWAIT the store instead of fire-and-forget. When Redis is configured it is
   the durable store and its result decides; the local JSON file is always
   written too (Render disk is ephemeral, but it is the only store locally).
   The old sync names stay as wrappers for lower-risk callers (stage moves,
   stock, deletes), which keep today's behaviour. */
function writeLocalJson(file, value, label) { try { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, JSON.stringify(value)); return true; } catch (e) { console.error(label + " persist failed:", e.message); return false; } }
async function persistOrdersDurable() { const local = writeLocalJson(ORDERS_FILE, serverOrders, "orders"); if (!redisOn) return local; return redisSet(NK_REDIS.orders, JSON.stringify(serverOrders)); }
function persistOrders() { persistOrdersDurable(); }

/* ---------- public settings store: Admin changes go live for all customers ---------- */
const SETTINGS_FILE = path.join(__dirname, "data", "settings.json");
const SETTINGS_KEYS = ["secImg", "prices", "dp", "extra", "madd", "newSecs", "pay", "secOn", "acct", "bank", "coupons", "qr", "music", "soc", "itemImg", "disc", "gift", "rv", "rvd", "wh", "catImg", "del", "sale", "ship", "share", "stock", "sectionState", "itemDesc", "itemHidden", "itemCat", "itemCatByName", "catDeleted", "catName", "bundles", "bundlesDeleted", "wholesaleOn", "featureStudio"];
let serverSettings = { updatedAt: 0, data: {} };
try { const raw = fs.readFileSync(SETTINGS_FILE, "utf8"); const obj = JSON.parse(raw); if (obj && typeof obj === "object" && obj.data && typeof obj.data === "object") serverSettings = obj; } catch (_) {}
async function persistSettingsDurable() { const local = writeLocalJson(SETTINGS_FILE, serverSettings, "settings"); if (!redisOn) return local; return redisSet(NK_REDIS.settings, JSON.stringify(serverSettings)); }
function persistSettings() { persistSettingsDurable(); }
/* Settings sanitizer: Admin-saved JSON is served to every customer, so it is
   cleaned on the way IN — prototype keys stripped recursively, account/pay
   fields whitelisted, links https-only, image data URLs strictly validated
   (invalid dropped), and easy numeric bounds applied. */
function cleanSettingsValue(v, depth) {
  if (depth > 12) return null;
  if (Array.isArray(v)) return v.slice(0, 2000).map((x) => cleanSettingsValue(x, depth + 1));
  if (isPlainObject(v)) {
    const out = {};
    for (const k of Object.keys(v)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
      out[k] = cleanSettingsValue(v[k], depth + 1);
    }
    return out;
  }
  if (typeof v === "number") return Number.isFinite(v) ? v : 0;
  if (typeof v === "string" || typeof v === "boolean" || v === null) return v;
  return null;
}
const clampNum = (v, lo, hi, dflt) => { const n = Number(v); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : dflt; };
function cleanImageValue(v) { return validImageDataUrl(v, 2000000) ? v : (httpsUrlOrBlank(v) || ""); }
function cleanImageMap(v) {
  if (!isPlainObject(v)) return {};
  const out = {};
  for (const k of Object.keys(v)) { const img = cleanImageValue(v[k]); if (img) out[k] = img; }
  return out;
}
function cleanNestedImages(v, depth) {
  if (!v || typeof v !== "object" || depth > 12) return v;
  if (Array.isArray(v)) { v.forEach((x) => cleanNestedImages(x, depth + 1)); return v; }
  for (const k of Object.keys(v)) {
    if ((k === "img" || k === "image" || k === "photo") && typeof v[k] === "string") v[k] = cleanImageValue(v[k]);
    else cleanNestedImages(v[k], depth + 1);
  }
  return v;
}
/* madd item/category desc: same 1000-char cap + control strip as itemDesc,
   so an Admin-added item description cannot bypass the itemDesc limit. */
function capMaddDesc(v, depth) {
  if (!v || typeof v !== "object" || depth > 12) return v;
  if (Array.isArray(v)) { v.forEach((x) => capMaddDesc(x, depth + 1)); return v; }
  for (const k of Object.keys(v)) {
    if (k === "desc" && typeof v[k] === "string") v[k] = stripControls(v[k], 1000);
    else capMaddDesc(v[k], depth + 1);
  }
  return v;
}
function cleanNumberMap(v, lo, hi) {
  if (!isPlainObject(v)) return {};
  const out = {};
  for (const k of Object.keys(v)) { const n = Number(v[k]); if (Number.isFinite(n)) out[k] = Math.min(hi, Math.max(lo, n)); }
  return out;
}

/* ---------- bundles (2026-12-17, shared model with website/Admin) ----------
   Settings key "bundles": [{id,nameEn,nameHi,price,on,img,
   items:[{k,name,qty}]}]. Key ABSENT = the three defaults below apply
   (Shiv Parivar Rs 869, Puja Set Rs 2,219, Gift Set Rs 689, items exactly
   as the owner-approved preview). Stored [] = no bundles.
   Settings key "bundlesDeleted": [bundleId, ...] tombstones. Deleting a
   bundle = remove it from "bundles" AND add its id to "bundlesDeleted";
   the tombstone is what makes the deletion survive a stale Admin save
   that still carries the old list (merge-by-id alone would resurrect it).
   Effective bundles (website, Admin and this server must agree) =
   (bundles absent ? defaults : bundles) minus bundlesDeleted.
   Order/cart bundle line: {k:"bundle|<id>", bundleId, name, price, qty,
   bundleItems:[{k,name,qty,price}]}. Bundles are RETAIL only. */
const BUNDLE_ID_RE = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const BUNDLE_ITEM_K_RE = /^[A-Za-z0-9_-]+([|][A-Za-z0-9_-]+){0,3}$/;
const BUNDLE_MAX = 50, BUNDLE_PRICE_MAX = 100000, BUNDLE_ITEMS_MAX = 20;
const DEFAULT_BUNDLES = [
  { id: "shiv-parivar", nameEn: "Shiv Parivar Set", nameHi: "शिव परिवार सेट", price: 869, on: true, img: "",
    items: [ { k: "", name: "Kedarnath mandir", qty: 1 }, { k: "", name: "shiv family", qty: 1 }, { k: "", name: "shiv ling", qty: 1 } ] },
  { id: "puja-set", nameEn: "Puja Set", nameHi: "पूजा सेट", price: 2219, on: true, img: "",
    items: [ { k: "", name: "Pooja Chowki", qty: 1 }, { k: "", name: "Lotus Diya", qty: 2 }, { k: "", name: "agarbatti stand", qty: 1 } ] },
  { id: "gift-set", nameEn: "Gift Set", nameHi: "उपहार सेट", price: 689, on: true, img: "",
    items: [ { k: "", name: "Normal taj mahal 3 inch", qty: 1 }, { k: "", name: "Lotus Diya", qty: 1 } ] },
];
function defaultBundlesCopy() { return JSON.parse(JSON.stringify(DEFAULT_BUNDLES)); }
function bundleTextBad(v) {
  if (typeof v !== "string") return true;
  for (const ch of v) { const c = ch.codePointAt(0); if (c < 32 || c === 127) return true; }
  return /[<>]/.test(v) || /javascript:/i.test(v) || /data:text/i.test(v) || /on[a-z]+[ ]*=/i.test(v);
}
function validateBundleItemsInput(items) {
  if (!Array.isArray(items) || items.length < 1 || items.length > BUNDLE_ITEMS_MAX)
    return { error: "Bundle me 1 se " + BUNDLE_ITEMS_MAX + " items hone chahiye" };
  const out = [];
  for (const it of items) {
    if (!isPlainObject(it)) return { error: "Bundle item galat hai" };
    const k = it.k === undefined ? "" : it.k;
    if (typeof k !== "string" || k.length > 80 || (k !== "" && !BUNDLE_ITEM_K_RE.test(k)))
      return { error: "Bundle item ka key galat hai" };
    if (typeof it.name !== "string" || bundleTextBad(it.name) || !it.name.trim() || it.name.trim().length > 160)
      return { error: "Bundle item ka naam galat hai" };
    if (!Number.isInteger(it.qty) || it.qty < 1 || it.qty > 99)
      return { error: "Bundle item ki quantity 1 se 99 ke beech poora number honi chahiye" };
    out.push({ k, name: it.name.trim(), qty: it.qty });
  }
  return { items: out };
}
function validateBundlesInput(v) {
  if (!Array.isArray(v)) return { error: "Bundles ki list galat hai" };
  if (v.length > BUNDLE_MAX) return { error: "Zyada se zyada " + BUNDLE_MAX + " bundles ho sakte hain" };
  const seen = new Set(), out = [];
  for (const b of v) {
    if (!isPlainObject(b)) return { error: "Bundle galat hai" };
    if (typeof b.id !== "string" || b.id.length > 64 || !BUNDLE_ID_RE.test(b.id))
      return { error: "Bundle id galat hai — sirf chhote akshar, number aur hyphen (jaise shiv-parivar)" };
    if (seen.has(b.id)) return { error: "Bundle id do baar hai: " + b.id };
    seen.add(b.id);
    const nameEn = b.nameEn === undefined ? "" : b.nameEn;
    const nameHi = b.nameHi === undefined ? "" : b.nameHi;
    if (typeof nameEn !== "string" || typeof nameHi !== "string" || bundleTextBad(nameEn) || bundleTextBad(nameHi) ||
        nameEn.trim().length > 120 || nameHi.trim().length > 120 || (!nameEn.trim() && !nameHi.trim()))
      return { error: "Bundle ka naam galat hai (" + b.id + ")" };
    if (!Number.isInteger(b.price) || b.price <= 0 || b.price > BUNDLE_PRICE_MAX)
      return { error: "Bundle price poora number hona chahiye, Rs 1 se Rs " + BUNDLE_PRICE_MAX + " ke beech (" + b.id + ")" };
    if (b.on !== undefined && typeof b.on !== "boolean")
      return { error: "Bundle on/off galat hai (" + b.id + ")" };
    const img = b.img === undefined ? "" : b.img;
    if (typeof img !== "string" || img.length > 2000000 || img !== img.trim() ||
        (img !== "" && !validImageDataUrl(img, 2000000) && httpsUrlOrBlank(img) !== img))
      return { error: "Bundle photo galat hai — sahi PNG/JPG/WebP photo ya https link chahiye (" + b.id + ")" };
    const items = validateBundleItemsInput(b.items);
    if (items.error) return { error: items.error + " (" + b.id + ")" };
    out.push({ id: b.id, nameEn: nameEn.trim(), nameHi: nameHi.trim(), price: b.price,
      on: b.on === undefined ? true : b.on, img, items: items.items });
  }
  return { bundles: out };
}
function validateBundlesDeletedInput(v) {
  if (!Array.isArray(v) || v.length > 200) return { error: "Deleted bundles ki list galat hai" };
  const out = [];
  for (const id of v) {
    if (typeof id !== "string" || id.length > 64 || !BUNDLE_ID_RE.test(id))
      return { error: "Deleted bundle id galat hai" };
    if (!out.includes(id)) out.push(id);
  }
  return { deleted: out };
}
function storedBundleList(v) {
  // Stored settings were validated on save; filter defensively so one bad
  // legacy/manual entry can never take every bundle down with it.
  if (!Array.isArray(v)) return [];
  const out = [], seen = new Set();
  for (const b of v.slice(0, BUNDLE_MAX)) {
    const one = validateBundlesInput([b]);
    if (one.bundles && one.bundles[0] && !seen.has(one.bundles[0].id)) { seen.add(one.bundles[0].id); out.push(one.bundles[0]); }
  }
  return out;
}
function effectiveBundles(data) {
  const d = isPlainObject(data) ? data : {};
  const del = validateBundlesDeletedInput(d.bundlesDeleted);
  const deleted = del.deleted || [];
  let list;
  if (Array.isArray(d.bundles)) list = storedBundleList(d.bundles);
  else if (d.bundles !== undefined) list = []; // corrupt stored value: fail closed, no bundles
  else list = defaultBundlesCopy();
  return list.filter((b) => !deleted.includes(b.id));
}
/* Bundle settings merge (stale-save protection). Rules, in order:
   1. Neither key in the payload: bundles untouched (existing behaviour).
   2. Tombstones only ever grow by union, so a stale save can never
      un-delete a bundle. The ONE exception is a deliberate re-add: a
      FRESH save (body.baseUpdatedAt >= the settings updatedAt the Admin
      loaded) that carries the bundle again AND sends bundlesDeleted
      without that id. Without a fresh baseUpdatedAt, re-adding a deleted
      id is ignored — use a new id, or send baseUpdatedAt (Admin should
      always send the updatedAt it loaded as baseUpdatedAt).
   3. Merge by id: bundles already stored (or the defaults, before the
      first bundle save) survive a payload that does not mention them,
      so a stale/partial list cannot wipe bundles or their prices.
      Deletion therefore NEEDS the tombstone; omitting a bundle from
      the list alone does not delete it. Clearing everything =
      bundles: [] plus bundlesDeleted with every current id.
   4. A stale save (baseUpdatedAt older than the stored updatedAt) may
      ADD new bundle ids but never overwrite an existing bundle's
      price/photo/items — the newer stored version wins.
   5. An empty img never overwrites a stored photo unless the save is
      fresh (baseUpdatedAt current), so an old client cannot wipe an
      uploaded bundle photo; a fresh save may still clear it on purpose.
   6. A full fresh list (every resulting id present) also sets display
      order; partial lists keep the stored order. */
function mergeBundlesForSave(prev, picked, baseUpdatedAt, prevUpdatedAt) {
  if (picked.bundles === undefined && picked.bundlesDeleted === undefined) return null;
  const prevDel = validateBundlesDeletedInput(isPlainObject(prev) ? prev.bundlesDeleted : undefined);
  const incomingDeleted = picked.bundlesDeleted || [];
  let deleted = [...(prevDel.deleted || [])];
  for (const id of incomingDeleted) if (!deleted.includes(id)) deleted.push(id);
  const base = (typeof baseUpdatedAt === "number" && Number.isFinite(baseUpdatedAt)) ? baseUpdatedAt : null;
  const fresh = base !== null && base >= (Number(prevUpdatedAt) || 0);
  const stale = base !== null && base < (Number(prevUpdatedAt) || 0);
  const baseList = (isPlainObject(prev) && Array.isArray(prev.bundles)) ? storedBundleList(prev.bundles) : defaultBundlesCopy();
  const map = new Map();
  for (const b of baseList) if (!deleted.includes(b.id)) map.set(b.id, b);
  if (picked.bundles !== undefined) {
    for (const b of picked.bundles) {
      if (deleted.includes(b.id)) {
        if (fresh && picked.bundlesDeleted !== undefined && !incomingDeleted.includes(b.id)) {
          deleted = deleted.filter((id) => id !== b.id); // deliberate re-add on a fresh save
          map.set(b.id, b);
        }
        continue; // tombstone wins over every stale/partial save
      }
      if (map.has(b.id)) {
        if (stale) continue; // newer stored bundle wins over a stale copy
        const merged = { ...b };
        if (!merged.img && map.get(b.id).img && !fresh) merged.img = map.get(b.id).img;
        map.set(b.id, merged);
      } else map.set(b.id, b);
    }
  }
  let result = [...map.values()].filter((b) => !deleted.includes(b.id));
  if (result.length > BUNDLE_MAX)
    return { error: "Zyada se zyada " + BUNDLE_MAX + " bundles ho sakte hain — pehle koi purana bundle delete karein" };
  if (!stale && Array.isArray(picked.bundles) && picked.bundles.length &&
      result.every((b) => picked.bundles.some((x) => x.id === b.id))) {
    const order = new Map(picked.bundles.map((b, i) => [b.id, i]));
    result = result.slice().sort((a, b) => order.get(a.id) - order.get(b.id));
  }
  return { bundles: result, bundlesDeleted: deleted.slice(0, 200) };
}
function sanitizeBundleItemsSnapshot(v) {
  if (!Array.isArray(v) || v.length < 1 || v.length > BUNDLE_ITEMS_MAX)
    return { error: "Bundle items galat hain — page refresh karke dobara try karein" };
  const out = [];
  for (const it of v) {
    if (!isPlainObject(it)) return { error: "Bundle items galat hain — page refresh karke dobara try karein" };
    const k = it.k === undefined ? "" : it.k;
    if (typeof k !== "string" || k.length > 80 || (k !== "" && !BUNDLE_ITEM_K_RE.test(k)))
      return { error: "Bundle items galat hain — page refresh karke dobara try karein" };
    if (typeof it.name !== "string" || bundleTextBad(it.name) || !it.name.trim() || it.name.trim().length > 160)
      return { error: "Bundle items galat hain — page refresh karke dobara try karein" };
    if (!Number.isInteger(it.qty) || it.qty < 1 || it.qty > 99)
      return { error: "Bundle items galat hain — page refresh karke dobara try karein" };
    const price = it.price === undefined ? 0 : it.price;
    if (typeof price !== "number" || !Number.isFinite(price) || price < 0 || price > BUNDLE_PRICE_MAX)
      return { error: "Bundle items galat hain — page refresh karke dobara try karein" };
    out.push({ k, name: it.name.trim(), qty: it.qty, price });
  }
  return { items: out };
}
/* Bundle order lines are server-priced: the configured bundle (stored
   settings, or defaults before the first bundle save) must exist, be ON,
   and the line price must equal its price exactly. A tampered/lower
   price, an off/deleted/unknown bundle, or a bundle in a wholesale order
   is rejected, never silently adjusted — the customer has already paid
   the shown total, so the message says do not pay again. The packing
   snapshot is sanitized here and stored on the order item; when the
   client sends none, it is filled from the configured bundle so packing
   lines can never be missing. */
function validateBundleOrderLines(o, wholesale) {
  const payNote = " Agar payment ho chuka hai to dobara payment na karein, Nai Kala se sampark karein.";
  const totals = new Map();
  for (const x of o.items) {
    const k = typeof x.k === "string" ? x.k : "";
    const isBundleKey = k.startsWith("bundle|");
    const hasId = x.bundleId !== undefined && x.bundleId !== "";
    if (!isBundleKey && !hasId) { if (x.bundleItems !== undefined) delete x.bundleItems; continue; }
    if (wholesale) return "Bundle sirf retail order me hai — wholesale order me bundle nahi chalega.";
    if (!isBundleKey || typeof x.bundleId !== "string" || x.bundleId.length > 64 ||
        !BUNDLE_ID_RE.test(x.bundleId) || k !== "bundle|" + x.bundleId)
      return "Bundle item galat hai — page refresh karke dobara try karein.";
    if (!Number.isInteger(x.qty) || x.qty < 1 || x.qty > 99) return "Bundle quantity galat hai — page refresh karke dobara try karein.";
    totals.set(x.bundleId, (totals.get(x.bundleId) || 0) + x.qty);
    if (totals.get(x.bundleId) > 99) return "Bundle quantity galat hai — page refresh karke dobara try karein.";
    const cfg = effectiveBundles(serverSettings.data || {}).find((b) => b.id === x.bundleId);
    if (!cfg) return "Ye bundle ab available nahi hai — page refresh karein." + payNote;
    if (cfg.on !== true) return "Ye bundle abhi band hai — page refresh karein." + payNote;
    if (x.price !== cfg.price) return "Bundle price match nahi karta — page refresh karke dobara try karein." + payNote;
    if (x.bundleItems === undefined || (Array.isArray(x.bundleItems) && x.bundleItems.length === 0)) {
      x.bundleItems = cfg.items.map((it) => ({ k: it.k, name: it.name, qty: it.qty, price: 0 }));
    } else {
      const snap = sanitizeBundleItemsSnapshot(x.bundleItems);
      if (snap.error) return snap.error;
      x.bundleItems = snap.items;
    }
  }
  return null;
}
function isBundleOrderItem(x) {
  return isPlainObject(x) && typeof x.k === "string" && x.k.startsWith("bundle|") &&
    typeof x.bundleId === "string" && BUNDLE_ID_RE.test(x.bundleId) && x.k === "bundle|" + x.bundleId;
}
function storedOrderItem(x, saleId) {
  const rec = { k: cleanStr(x.k, 80), skey: stockKeyForItem(x) || "", name: cleanStr(x.name, 120),
    variant: cleanStr(x.variant, 80), qty: Math.min(999, Math.max(1, Math.floor(Number(x.qty) || 1))),
    price: Number(x.price) || 0, saleId: saleId || "" };
  if (isBundleOrderItem(x)) {
    rec.bundleId = x.bundleId;
    const snap = sanitizeBundleItemsSnapshot(x.bundleItems);
    rec.bundleItems = snap.items || [];
  }
  return rec;
}
function bundleSavingForLine(x) {
  if (!isBundleOrderItem(x) || !Array.isArray(x.bundleItems) || !x.bundleItems.length) return 0;
  let separate = 0;
  for (const it of x.bundleItems) {
    const p = Number(it && it.price) || 0, q = Math.max(1, Math.floor(Number(it && it.qty) || 1));
    if (!(p > 0)) return 0; // saving is shown only when every snapshot price is known
    separate += p * q;
  }
  const per = separate - (Number(x.price) || 0);
  return per > 0 ? per * Math.max(1, Math.floor(Number(x.qty) || 1)) : 0;
}
function bundlePackingLines(x) {
  if (!isBundleOrderItem(x) || !Array.isArray(x.bundleItems)) return [];
  const bundleQty = Math.max(1, Math.floor(Number(x.qty) || 1));
  const lines = x.bundleItems.slice(0, BUNDLE_ITEMS_MAX)
    .filter((it) => isPlainObject(it) && typeof it.name === "string" && it.name.trim())
    .map((it) => "    Pack: " + cleanStr(it.name.trim(), 160) + " x" +
      (Math.max(1, Math.floor(Number(it.qty) || 1)) * bundleQty));
  const saving = bundleSavingForLine(x);
  if (saving > 0) lines.push("    Bundle saving: Rs. " + saving.toLocaleString("en-IN"));
  return lines;
}


/* ---------- wholesale visibility + Feature Studio (2026-12-17) ----------
   Settings key "wholesaleOn" (boolean): ABSENT = wholesale ON (today's
   behaviour, nothing changes until Admin saves it). false = wholesale
   orders (tier "wholesaler" or mid "wholesale") and wholesale join/login
   OTP (kind "wholesale") are rejected server-side; retail is unaffected
   and no wholesale data (wh settings, accounts, old orders) is touched.
   A stale save (old baseUpdatedAt) cannot flip a stored wholesaleOn.

   Settings key "featureStudio": owner-managed website features, DATA
   ONLY — this server never executes, evals or commits any of it.
   Shape (materialised in full on the first featureStudio save):
     { announcement: {on, text<=200, link},
       toggles: {bundles, gift, naiAi} (booleans; missing = ON),
       blocks: [{id, on, placement, title<=120, text<=1000, img,
                 btnText<=60, btnLink, from, to}] (max 20),
       blocksDeleted: [blockId, ...] tombstones,
       requests: [{id, text<=1000, date, done}] (max 100),
       requestsDeleted: [requestId, ...] tombstones,
       codeBlocks: [{id, name<=120, on, placement, code<=60000 chars,
                     schedule: {from, to}}] (max 30),
       codeBlocksDeleted: [codeBlockId, ...] tombstones,
       safeMode: boolean }
   placement (blocks): home-top | home-mid | marbles-top | footer.
   placement (codeBlocks): home-top | home-mid | marbles-top |
   category-top | cart-top | footer | custom.
   link/btnLink: "" , an https URL, or an internal "#/..." path.
   img: "" , an https URL, or a PNG/JPEG/WebP data URL <= 1,000,000 chars.
   from/to: "" or a real YYYY-MM-DD date, from <= to.
   Text fields reject <, >, control chars (newline allowed in long text),
   javascript:/vbscript:/data:text/data:application, on<handler>= and
   HTML entities — the website must still render them as text, never HTML.
   codeBlocks.code is stored AS-IS and is ONLY for the website to render
   inside a sandboxed iframe (sandbox WITHOUT allow-same-origin, plus a
   CSP); the server validates size/type/placement/schedule only and never
   runs it. codeBlocks on absent = false (draft). safeMode true = the
   website must render NO codeBlocks at all (emergency off switch);
   missing/false = normal. Publishing changes (codeBlock added/removed/
   on flipped, safeMode flipped) are audit-logged as ids + on/off only —
   code content never reaches the log.
   Merge semantics mirror bundles: lists merge by id, omission never
   deletes (delete = remove + tombstone id), tombstones only grow, a
   FRESH save (baseUpdatedAt current) may re-add a deleted id by carrying
   it again with the tombstone list not containing it, a STALE save may
   add new ids but never overwrites an existing entry (and a codeBlock
   added by a stale save is forced on=false — a stale client cannot
   publish code), announcement/toggles/safeMode are field-merged
   and a stale save cannot change them at all, and an empty img never
   wipes a stored photo unless the save is fresh. The save response
   returns the merged featureStudio (and wholesaleOn) for Admin to adopt.
   Public GET /api/settings strips requests, all tombstone lists and
   unpublished (on=false) codeBlocks — and, while safeMode is on, every
   codeBlock, so safeMode is enforced server-side too. A valid Admin
   token gets everything. */
const FS_PLACEMENTS = new Set(["home-top", "home-mid", "marbles-top", "footer"]);
const FS_CODE_PLACEMENTS = new Set(["home-top", "home-mid", "marbles-top",
  "category-top", "cart-top", "footer", "custom"]);
const FS_BLOCKS_MAX = 20, FS_REQUESTS_MAX = 100, FS_CODE_BLOCKS_MAX = 30;
const FS_IMG_MAX = 1000000, FS_CODE_MAX = 60000;
function wholesaleEnabled() {
  // Only an explicit stored false turns wholesale off.
  return !isPlainObject(serverSettings.data) || serverSettings.data.wholesaleOn !== false;
}
function fsCleanText(v, max, multiline) {
  if (typeof v !== "string") return null;
  const t = v.replace(/\r\n?/g, "\n").trim();
  if (t.length > max) return null;
  for (const ch of t) {
    const c = ch.codePointAt(0);
    if (c === 127 || (c < 32 && !(multiline && c === 10))) return null;
  }
  if (/[<>]/.test(t) || /javascript\s*:/i.test(t) || /vbscript\s*:/i.test(t) ||
      /data\s*:\s*(text|application)/i.test(t) ||
      /\bon(click|dblclick|load|error|mouseover|mouseout|mouseenter|mouseleave|focus|blur|submit|change|input|keydown|keyup|keypress|touchstart|touchend|pointerdown|pointerup|contextmenu|toggle|animationstart|scroll|resize|message|drag|drop|copy|paste|cut|select|wheel|play|pause|ended|invalid|reset|abort|online|offline|pagehide|pageshow|hashchange|popstate|storage|unload|beforeunload)\s*=/i.test(t) ||
      /&(#\d+|#x[0-9a-f]+|lt|gt|quot|apos);/i.test(t)) return null;
  return t;
}
function fsLink(v) {
  if (typeof v !== "string") return null;
  const t = v.trim();
  if (!t) return "";
  if (t.length > 500 || /[\s<>"'`\\]/.test(t)) return null;
  if (t.startsWith("#/"))
    return (/^#\/[A-Za-z0-9\-_\/?.=&%+~]*$/.test(t) && !t.includes("//")) ? t : null;
  return httpsUrlOrBlank(t) === t ? t : null; // https only; javascript:/data:/http: rejected
}
function fsImg(v) {
  if (typeof v !== "string") return null;
  const t = v.trim();
  if (!t) return "";
  if (t.length > FS_IMG_MAX) return null;
  if (validImageDataUrl(t, FS_IMG_MAX)) return t;
  return httpsUrlOrBlank(t) === t ? t : null;
}
function fsDate(v) {
  if (typeof v !== "string") return null;
  const t = v.trim();
  if (!t) return "";
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(t);
  if (!m) return null;
  const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]));
  return (d.getUTCFullYear() === +m[1] && d.getUTCMonth() === +m[2] - 1 &&
    d.getUTCDate() === +m[3]) ? t : null;
}
function fsIdList(v) {
  if (!Array.isArray(v) || v.length > 200) return null;
  const out = [];
  for (const id of v) {
    if (typeof id !== "string" || id.length > 64 || !BUNDLE_ID_RE.test(id)) return null;
    if (!out.includes(id)) out.push(id);
  }
  return out;
}
// Partial sub-object validation: only fields present are validated and
// returned, so the merge can field-merge over the stored copy.
function fsAnnouncementInput(v) {
  if (!isPlainObject(v)) return { error: "Announcement galat hai" };
  const out = {};
  if (v.on !== undefined) { if (typeof v.on !== "boolean") return { error: "Announcement on/off galat hai" }; out.on = v.on; }
  if (v.text !== undefined) { const t = fsCleanText(v.text, 200, false); if (t === null) return { error: "Announcement text galat hai (200 akshar tak, bina HTML/code)" }; out.text = t; }
  if (v.link !== undefined) { const l = fsLink(v.link); if (l === null) return { error: "Announcement link galat hai — https link ya #/ wala page link chahiye" }; out.link = l; }
  return { value: out };
}
function fsTogglesInput(v) {
  if (!isPlainObject(v)) return { error: "Feature toggles galat hain" };
  const out = {};
  for (const k of ["bundles", "gift", "naiAi"]) {
    if (v[k] === undefined) continue;
    if (typeof v[k] !== "boolean") return { error: "Feature toggle galat hai (" + k + ")" };
    out[k] = v[k];
  }
  return { value: out };
}
function fsBlocksInput(v) {
  if (!Array.isArray(v) || v.length > FS_BLOCKS_MAX)
    return { error: "Feature blocks zyada se zyada " + FS_BLOCKS_MAX + " ho sakte hain" };
  const seen = new Set(), out = [];
  for (const b of v) {
    if (!isPlainObject(b)) return { error: "Feature block galat hai" };
    if (typeof b.id !== "string" || b.id.length > 64 || !BUNDLE_ID_RE.test(b.id))
      return { error: "Feature block id galat hai — sirf chhote akshar, number aur hyphen" };
    if (seen.has(b.id)) return { error: "Feature block id do baar hai: " + b.id };
    seen.add(b.id);
    if (b.on !== undefined && typeof b.on !== "boolean") return { error: "Feature block on/off galat hai (" + b.id + ")" };
    const placement = b.placement === undefined ? "home-mid" : b.placement;
    if (!FS_PLACEMENTS.has(placement)) return { error: "Feature block placement galat hai (" + b.id + ")" };
    const title = fsCleanText(b.title === undefined ? "" : b.title, 120, false);
    const text = fsCleanText(b.text === undefined ? "" : b.text, 1000, true);
    const img = fsImg(b.img === undefined ? "" : b.img);
    const btnText = fsCleanText(b.btnText === undefined ? "" : b.btnText, 60, false);
    const btnLink = fsLink(b.btnLink === undefined ? "" : b.btnLink);
    const from = fsDate(b.from === undefined ? "" : b.from);
    const to = fsDate(b.to === undefined ? "" : b.to);
    if (title === null || text === null || btnText === null)
      return { error: "Feature block text galat hai — bina HTML/code (" + b.id + ")" };
    if (img === null) return { error: "Feature block photo galat hai — sahi PNG/JPG/WebP photo ya https link chahiye (" + b.id + ")" };
    if (btnLink === null) return { error: "Feature block button link galat hai — https link ya #/ wala page link chahiye (" + b.id + ")" };
    if (from === null || to === null || (from && to && from > to))
      return { error: "Feature block date galat hai (YYYY-MM-DD, from <= to) (" + b.id + ")" };
    out.push({ id: b.id, on: b.on === undefined ? true : b.on, placement,
      title, text, img, btnText, btnLink, from, to });
  }
  return { value: out };
}
function fsRequestsInput(v) {
  if (!Array.isArray(v) || v.length > FS_REQUESTS_MAX)
    return { error: "Feature requests zyada se zyada " + FS_REQUESTS_MAX + " ho sakti hain" };
  const seen = new Set(), out = [];
  for (const r of v) {
    if (!isPlainObject(r)) return { error: "Feature request galat hai" };
    if (typeof r.id !== "string" || r.id.length > 64 || !BUNDLE_ID_RE.test(r.id))
      return { error: "Feature request id galat hai — sirf chhote akshar, number aur hyphen" };
    if (seen.has(r.id)) return { error: "Feature request id do baar hai: " + r.id };
    seen.add(r.id);
    const text = fsCleanText(r.text, 1000, true);
    if (text === null || !text) return { error: "Feature request text galat hai (1-1000 akshar, bina HTML/code) (" + r.id + ")" };
    const date = r.date === undefined ? "" : r.date;
    if (typeof date !== "string" || date.length > 40 ||
        (date !== "" && (!/^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})?)?$/.test(date) ||
          !Number.isFinite(Date.parse(date)))))
      return { error: "Feature request date galat hai (" + r.id + ")" };
    if (r.done !== undefined && typeof r.done !== "boolean") return { error: "Feature request done galat hai (" + r.id + ")" };
    out.push({ id: r.id, text, date, done: r.done === undefined ? false : r.done });
  }
  return { value: out };
}
function fsCodeBlocksInput(v) {
  if (!Array.isArray(v) || v.length > FS_CODE_BLOCKS_MAX)
    return { error: "Code blocks zyada se zyada " + FS_CODE_BLOCKS_MAX + " ho sakte hain" };
  const seen = new Set(), out = [];
  for (const b of v) {
    if (!isPlainObject(b)) return { error: "Code block galat hai" };
    if (typeof b.id !== "string" || b.id.length > 64 || !BUNDLE_ID_RE.test(b.id))
      return { error: "Code block id galat hai — sirf chhote akshar, number aur hyphen" };
    if (seen.has(b.id)) return { error: "Code block id do baar hai: " + b.id };
    seen.add(b.id);
    const name = fsCleanText(b.name === undefined ? "" : b.name, 120, false);
    if (name === null) return { error: "Code block naam galat hai (" + b.id + ")" };
    if (b.on !== undefined && typeof b.on !== "boolean") return { error: "Code block on/off galat hai (" + b.id + ")" };
    const placement = b.placement === undefined ? "custom" : b.placement;
    if (!FS_CODE_PLACEMENTS.has(placement)) return { error: "Code block placement galat hai (" + b.id + ")" };
    // Code is stored AS-IS for the website's sandboxed iframe only. The
    // server never executes it; validation is size/type only (plus NUL,
    // which has no place in text code).
    const code = b.code === undefined ? "" : b.code;
    if (typeof code !== "string" || code.length > FS_CODE_MAX || code.includes(String.fromCharCode(0)))
      return { error: "Code block code galat hai — zyada se zyada " + FS_CODE_MAX + " akshar (" + b.id + ")" };
    const sched = b.schedule === undefined ? {} : b.schedule;
    if (!isPlainObject(sched)) return { error: "Code block schedule galat hai (" + b.id + ")" };
    const from = fsDate(sched.from === undefined ? "" : sched.from);
    const to = fsDate(sched.to === undefined ? "" : sched.to);
    if (from === null || to === null || (from && to && from > to))
      return { error: "Code block schedule date galat hai (YYYY-MM-DD, from <= to) (" + b.id + ")" };
    out.push({ id: b.id, name, on: b.on === undefined ? false : b.on,
      placement, code, schedule: { from, to } });
  }
  return { value: out };
}
function validateFeatureStudioInput(v) {
  if (!isPlainObject(v)) return { error: "Feature Studio settings galat hain" };
  const out = {};
  const parts = [["announcement", fsAnnouncementInput],
    ["toggles", fsTogglesInput], ["blocks", fsBlocksInput],
    ["requests", fsRequestsInput], ["codeBlocks", fsCodeBlocksInput]];
  for (const [key, fn] of parts) {
    if (v[key] === undefined) continue;
    const r = fn(v[key]);
    if (r.error) return r;
    out[key] = r.value;
  }
  for (const key of ["blocksDeleted", "requestsDeleted", "codeBlocksDeleted"]) {
    if (v[key] === undefined) continue;
    const ids = fsIdList(v[key]);
    if (ids === null) return { error: "Feature Studio deleted list galat hai (" + key + ")" };
    out[key] = ids;
  }
  if (v.safeMode !== undefined) {
    if (typeof v.safeMode !== "boolean") return { error: "Feature Studio safeMode galat hai" };
    out.safeMode = v.safeMode;
  }
  return { featureStudio: out };
}
function storedFeatureStudio(v) {
  // Stored settings were validated on save; re-validate defensively and
  // drop only the broken list entries, never the whole studio.
  if (!isPlainObject(v)) return {};
  const whole = validateFeatureStudioInput(v);
  if (whole.featureStudio) return whole.featureStudio;
  const out = {};
  for (const key of ["announcement", "toggles", "safeMode",
      "blocksDeleted", "requestsDeleted", "codeBlocksDeleted"]) {
    const one = validateFeatureStudioInput({ [key]: v[key] });
    if (one.featureStudio && one.featureStudio[key] !== undefined) out[key] = one.featureStudio[key];
  }
  for (const key of ["blocks", "requests", "codeBlocks"]) {
    if (!Array.isArray(v[key])) continue;
    const kept = [], seen = new Set();
    for (const item of v[key]) {
      const one = validateFeatureStudioInput({ [key]: [item] });
      const got = one.featureStudio && one.featureStudio[key] && one.featureStudio[key][0];
      if (got && !seen.has(got.id)) { seen.add(got.id); kept.push(got); }
    }
    out[key] = kept;
  }
  return out;
}
function mergeFeatureStudioForSave(prev, picked, baseUpdatedAt, prevUpdatedAt) {
  if (picked.featureStudio === undefined) return null;
  const inc = picked.featureStudio;
  const stored = storedFeatureStudio(isPlainObject(prev) ? prev.featureStudio : undefined);
  const base = (typeof baseUpdatedAt === "number" && Number.isFinite(baseUpdatedAt)) ? baseUpdatedAt : null;
  const fresh = base !== null && base >= (Number(prevUpdatedAt) || 0);
  const stale = base !== null && base < (Number(prevUpdatedAt) || 0);
  const mergeList = (storedList, incList, storedDel, incDel, max, label, staleAdd) => {
    let deleted = [...(storedDel || [])];
    for (const id of incDel || []) if (!deleted.includes(id)) deleted.push(id);
    const map = new Map();
    for (const item of storedList || []) if (!deleted.includes(item.id)) map.set(item.id, item);
    if (incList !== undefined) {
      for (const item of incList) {
        if (deleted.includes(item.id)) {
          if (fresh && incDel !== undefined && !incDel.includes(item.id)) {
            deleted = deleted.filter((id) => id !== item.id); // deliberate re-add on a fresh save
            map.set(item.id, item);
          }
          continue; // tombstone wins over every stale/partial save
        }
        if (map.has(item.id)) {
          if (stale) continue; // newer stored entry wins over a stale copy
          const merged = { ...item };
          if ("img" in merged && !merged.img && map.get(item.id).img && !fresh)
            merged.img = map.get(item.id).img; // empty photo never wipes unless fresh
          map.set(item.id, merged);
        } else map.set(item.id, stale && staleAdd ? staleAdd(item) : item);
      }
    }
    let result = [...map.values()].filter((item) => !deleted.includes(item.id));
    if (result.length > max)
      return { error: label + " zyada se zyada " + max + " ho sakte hain — pehle koi purana delete karein" };
    if (!stale && Array.isArray(incList) && incList.length &&
        result.every((item) => incList.some((x) => x.id === item.id))) {
      const order = new Map(incList.map((item, i) => [item.id, i]));
      result = result.slice().sort((a, b) => order.get(a.id) - order.get(b.id));
    }
    return { list: result, deleted: deleted.slice(0, 200) };
  };
  const blocks = mergeList(stored.blocks, inc.blocks, stored.blocksDeleted,
    inc.blocksDeleted, FS_BLOCKS_MAX, "Feature blocks");
  if (blocks.error) return blocks;
  const requests = mergeList(stored.requests, inc.requests, stored.requestsDeleted,
    inc.requestsDeleted, FS_REQUESTS_MAX, "Feature requests");
  if (requests.error) return requests;
  // A stale save may add a code block as a draft but can never publish it.
  const codeBlocks = mergeList(stored.codeBlocks, inc.codeBlocks,
    stored.codeBlocksDeleted, inc.codeBlocksDeleted, FS_CODE_BLOCKS_MAX,
    "Code blocks", (item) => ({ ...item, on: false }));
  if (codeBlocks.error) return codeBlocks;
  const announcement = { on: false, text: "", link: "", ...(stored.announcement || {}),
    ...(stale ? {} : (inc.announcement || {})) };
  const toggles = { bundles: true, gift: true, naiAi: true, ...(stored.toggles || {}),
    ...(stale ? {} : (inc.toggles || {})) };
  const safeMode = stale
    ? (typeof stored.safeMode === "boolean" ? stored.safeMode : false)
    : (typeof inc.safeMode === "boolean" ? inc.safeMode
      : (typeof stored.safeMode === "boolean" ? stored.safeMode : false));
  return { featureStudio: { announcement, toggles,
    blocks: blocks.list, blocksDeleted: blocks.deleted,
    requests: requests.list, requestsDeleted: requests.deleted,
    codeBlocks: codeBlocks.list, codeBlocksDeleted: codeBlocks.deleted,
    safeMode } };
}


/* ---------- stale settings save guard (2026-12-17) ----------
   POST /api/admin/settings with baseUpdatedAt OLDER than the stored
   settings updatedAt is a STALE save: that Admin loaded its copy before
   a newer save landed, so its whole-key values are old. Bundles,
   featureStudio and wholesaleOn already merge (above); this guard covers
   every other settings key, so an API-level stale save can never wipe
   newer prices, photos or uploads either (the real Admin clients also
   merge client-side, but the API must not rely on that).
   Rules when stale, per sent key:
   - Map keys (prices, dp, itemImg, catImg, secImg, stock, disc, del,
     itemDesc, itemHidden, rvd, secOn, sectionState): merge per entry —
     the stored value wins for every existing entry, the stale payload
     may only ADD entries that do not exist yet. It can therefore never
     lower a price, replace a photo, un-hide/un-delete a product or
     drop entries by sending a short/empty map.
   - Object keys (acct, bank, ship, sale, share, soc, gift, wh, madd):
     merge per field the same way — stored fields win, only fields the
     stored object does not have yet are added. wh.prices merges as a
     map (wholesale prices protected entry by entry); madd.cats keeps
     the category union in saveSettingsApi (stored category wins by
     name, stale may add a category).
   - Id-keyed arrays (pay by method id, coupons by code, newSecs by
     section id): union — stored entries win, stale may add new ids.
     A stale save still cannot change a payment destination: changing
     acct.upi / bank / qr / an existing pay method is overwritten by
     the stored copy before the step-up check, and ADDING a destination
     (new pay method, a bank field that was blank) still needs the
     step-up OTP, exactly like a fresh save.
   - Scalar keys (qr, music) and any other shape (extra, rv, future
     keys): the stored value wins whole when the key exists in stored
     settings (a plain-object value merges per field like the object
     keys). A key that is not stored yet is accepted as sent, so a
     first save still materialises it even from a stale client.
   A FRESH save (baseUpdatedAt >= stored updatedAt) replaces every sent
   key exactly, as before — that is how prices/photos are changed or
   cleared on purpose. NO baseUpdatedAt (or a non-numeric one) is the
   legacy behaviour, unchanged: exact replace, no guard. Admin should
   always send the updatedAt it loaded as baseUpdatedAt.
   The stale-save response carries {stale:true, settings:{...merged
   sent keys}} so the client adopts exactly what was stored. */
const STALE_MAP_KEYS = new Set(["prices", "dp", "itemImg", "catImg", "secImg",
  "stock", "disc", "del", "itemDesc", "itemHidden", "itemCat", "itemCatByName", "catDeleted", "catName", "rvd", "secOn", "sectionState"]);
const STALE_OBJECT_KEYS = new Set(["acct", "bank", "ship", "sale", "share",
  "soc", "gift", "wh", "madd"]);
const STALE_HANDLED_KEYS = new Set(["bundles", "bundlesDeleted",
  "featureStudio", "wholesaleOn"]); // own merge/guard above
function staleEntryId(key, entry) {
  if (key === "pay") return isPlainObject(entry) && typeof entry.id === "string" ? entry.id : "";
  if (key === "coupons") return isPlainObject(entry) && typeof entry.code === "string"
    ? entry.code.trim().toUpperCase() : "";
  if (key === "newSecs") {
    if (Array.isArray(entry)) return String(entry[0] || "");
    return isPlainObject(entry) ? String(entry.id || "") : "";
  }
  return "";
}
function mergeStaleSettingsForSave(prev, picked) {
  for (const k of Object.keys(picked)) {
    if (STALE_HANDLED_KEYS.has(k)) continue;
    if (!Object.prototype.hasOwnProperty.call(prev, k) || prev[k] === undefined)
      continue; // not stored yet: first save materialises it
    const stored = prev[k], incoming = picked[k];
    if (k === "pay" || k === "coupons" || k === "newSecs") {
      if (!Array.isArray(stored) || !Array.isArray(incoming)) { picked[k] = stored; continue; }
      const merged = stored.slice();
      const seen = new Set(merged.map((e) => staleEntryId(k, e)).filter(Boolean));
      for (const e of incoming) {
        const id = staleEntryId(k, e);
        if (id && !seen.has(id)) { seen.add(id); merged.push(e); }
      }
      picked[k] = merged;
      continue;
    }
    const fieldMerge = STALE_MAP_KEYS.has(k) || STALE_OBJECT_KEYS.has(k) ||
      (isPlainObject(stored) && isPlainObject(incoming));
    if (fieldMerge && isPlainObject(stored) && isPlainObject(incoming)) {
      const merged = { ...incoming, ...stored }; // stored wins per entry/field
      if (k === "wh" && (isPlainObject(stored.prices) || isPlainObject(incoming.prices)))
        merged.prices = { ...(isPlainObject(incoming.prices) ? incoming.prices : {}),
          ...(isPlainObject(stored.prices) ? stored.prices : {}) };
      // madd.cats was already union-merged in saveSettingsApi; keep that
      // result, not the plain field merge, which would drop a category
      // the stale save legitimately added.
      if (k === "madd" && Array.isArray(incoming.cats)) merged.cats = incoming.cats;
      picked[k] = merged;
      continue;
    }
    picked[k] = stored; // scalar/other shape: stored wins whole
  }
  return picked;
}

function pickSettings(input) {
  const out = {};
  if (!isPlainObject(input)) return out;
  for (const k of SETTINGS_KEYS) {
    if (input[k] === undefined) continue;
    let v = cleanSettingsValue(input[k], 0);
    if (k === "pay") {
      if (!Array.isArray(v) || !v.length) continue;
      v = v.filter(isPlainObject).slice(0, 30).map((m) => {
        const e = { id: cleanStr(m.id, 40), name: cleanStr(m.name, 120), on: m.on === true, off: cleanStr(m.off, 300) };
        if (typeof m.info === "string") e.info = m.info.slice(0, 600);
        if (m.link !== undefined) e.link = httpsUrlOrBlank(m.link);
        return e;
      }).filter((m) => /^[A-Za-z0-9_-]{1,40}$/.test(m.id));
      if (!v.length) continue;
    } else if (k === "gift") {
      if (!isPlainObject(v) || !Object.keys(v).length) continue;
      if (Array.isArray(v.sizes)) v.sizes = v.sizes.filter(isPlainObject).slice(0, 20).map((z) => ({ ...z, price: clampNum(z.price, 0, 100000, 0) }));
    } else if (k === "stock") {
      if (!isPlainObject(v)) continue;
      const clean = {};
      for (const sk of Object.keys(v)) { if (!STOCK_KEY_RE.test(sk)) continue; const n = Math.floor(Number(v[sk])); if (Number.isFinite(n) && n >= 0) clean[sk] = Math.min(n, 1000000); }
      v = clean;
    } else if (k === "acct") {
      if (!isPlainObject(v)) continue;
      const a = {};
      for (const f of ["phone", "wa", "email", "upi", "address", "ownerEmail"]) if (typeof v[f] === "string") a[f] = v[f].slice(0, 300);
      v = a;
    } else if (k === "bank") {
      if (!isPlainObject(v)) continue;
      const b = {};
      for (const f of ["holder", "bank", "acc", "ifsc"]) if (typeof v[f] === "string") b[f] = v[f].slice(0, 120);
      v = b;
    } else if (k === "soc") {
      if (!isPlainObject(v)) continue;
      v = { ig: httpsUrlOrBlank(v.ig), fb: httpsUrlOrBlank(v.fb), wa: httpsUrlOrBlank(v.wa), job: cleanStr(v.job, 300) };
    } else if (k === "share") {
      if (!isPlainObject(v)) continue;
      v = { base: httpsUrlOrBlank(v.base), msg: cleanStr(v.msg, 500) };
    } else if (k === "itemImg" || k === "catImg" || k === "secImg") v = cleanImageMap(v);
    else if (k === "qr") v = cleanImageValue(v);
    else if (k === "madd") v = capMaddDesc(cleanNestedImages(v, 0), 0);
    else if (k === "extra" || k === "newSecs") v = cleanNestedImages(v, 0);
    else if (k === "music") v = clampNum(v, 0, 100, 15);
    else if (k === "prices" || k === "dp") v = cleanNumberMap(v, 0, 10000000);
    else if (k === "sale" && isPlainObject(v)) v = { ...v, on: v.on === true, pct: clampNum(v.pct, 0, 100, 0), name: cleanStr(v.name, 120) };
    else if (k === "ship" && isPlainObject(v)) v = { fee: clampNum(v.fee, 0, 100000, 80), freeAbove: clampNum(v.freeAbove, 1, 1000000, 400) };
    else if (k === "bundles") { const bv = validateBundlesInput(v); if (bv.error) continue; v = bv.bundles; }
    else if (k === "bundlesDeleted") { const dv = validateBundlesDeletedInput(v); if (dv.error) continue; v = dv.deleted; }
    else if (k === "wholesaleOn") { if (typeof v !== "boolean") continue; }
    else if (k === "featureStudio") { const fv = validateFeatureStudioInput(v); if (fv.error) continue; v = fv.featureStudio; }
    else if (k === "coupons") v = (Array.isArray(v) ? v : []).filter(isPlainObject).slice(0, 100).map((c) => ({ code: cleanStr(c.code, 40), pct: clampNum(c.pct, 0, 100, 0) })).filter((c) => c.code);
    else if (k === "wh" && isPlainObject(v)) { v.moq = clampNum(v.moq, 1, 100000, 10); if (v.defPct !== undefined) v.defPct = clampNum(v.defPct, 0, 100, 30); if (isPlainObject(v.prices)) v.prices = cleanNumberMap(v.prices, 0, 10000000); }
    else if (k === "sectionState") {
      if (!isPlainObject(v)) continue;
      // Known sections/services plus Admin-created newSecs ids (stored or in
      // this same payload). Absent key = frontend derives today's secOn
      // defaults, so current visibility is preserved until Admin changes it.
      const allowed = new Set(KNOWN_SECTIONS);
      for (const list of [(serverSettings.data || {}).newSecs, input.newSecs])
        if (Array.isArray(list)) for (const x of list) if (Array.isArray(x) && /^[A-Za-z0-9_-]{1,40}$/.test(String(x[0] || ""))) allowed.add(String(x[0]));
      const clean = {};
      for (const id of Object.keys(v)) if (allowed.has(id) && ["hidden", "coming", "open"].includes(v[id])) clean[id] = v[id];
      v = clean;
    } else if (k === "itemDesc") {
      if (!isPlainObject(v)) continue;
      const clean = {};
      for (const key of Object.keys(v).slice(0, 2000)) { const ck = canonicalProductKey(key); if (ck && typeof v[key] === "string") { const t = stripControls(v[key], 1000); if (t) clean[ck] = t; } }
      v = clean;
    } else if (k === "del") {
      if (!isPlainObject(v)) continue;
      v = cleanDeletedMap(v, false);
    } else if (k === "itemCat") {
      if (!isPlainObject(v)) continue;
      const clean = {};
      for (const key of Object.keys(v).slice(0, 2000)) { const ck = canonicalProductKey(key); if (ck && typeof v[key] === "string") { const t = stripControls(v[key], 120).trim(); if (t) clean[ck] = t; } }
      v = clean;
    } else if (k === "itemCatByName") {
      if (!isPlainObject(v)) continue;
      const clean = {};
      for (const key of Object.keys(v).slice(0, 2000)) { const nk = stripControls(key, 120).trim(); if (nk && typeof v[key] === "string") { const t = stripControls(v[key], 120).trim(); if (t) clean[nk] = t; } }
      v = clean;
    } else if (k === "catName") {
      if (!isPlainObject(v)) continue;
      const clean = {};
      for (const key of Object.keys(v).slice(0, 500)) { const nk = stripControls(key, 120).trim(); if (nk && typeof v[key] === "string") { const t = stripControls(v[key], 60).replace(/\s+/g, " ").trim(); if (t) clean[nk] = t; } }
      v = clean;
    } else if (k === "catDeleted") {
      if (!isPlainObject(v)) continue;
      const clean = {};
      for (const key of Object.keys(v).slice(0, 500)) { const nk = stripControls(key, 120).trim(); if (nk) clean[nk] = { deletedAt: Math.max(0, Math.floor(Number(v[key] && v[key].deletedAt) || 0)) }; }
      v = clean;
    } else if (k === "itemHidden") {
      if (!isPlainObject(v)) continue;
      const clean = {};
      for (const key of Object.keys(v).slice(0, 2000)) { const ck = canonicalProductKey(key); if (ck && v[key] === true) clean[ck] = true; }
      v = clean;
    }
    out[k] = v;
  }
  return out;
}
/* Payment-destination detection (2026-12-15), precise to the real settings
   shape. Step-up is needed ONLY when one of these actually changes vs the
   stored settings:
     acct.upi; bank.holder / bank.bank / bank.acc / bank.ifsc; qr;
     pay[] method set + each method's on / info / link (where and how the
     customer pays — a custom method's info/link IS a destination).
   NOT destination: pay name/off wording, acct phone/wa/email/address,
   prices, dp, stock, coupons, ship, sale and every other key, so normal
   price/stock/coupon saves never need step-up. A top-level key in the
   payload replaces the stored key (existing save semantics), so a field
   missing from a sent acct/bank counts as blanked. Keys absent from the
   payload cannot change anything. Field NAMES only are reported — values
   never reach the audit log, alerts or errors. */
function stableJson(v) {
  if (Array.isArray(v)) return "[" + v.map(stableJson).join(",") + "]";
  if (isPlainObject(v)) return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + stableJson(v[k])).join(",") + "}";
  return JSON.stringify(v === undefined ? null : v);
}
function payDestination(v) {
  return (Array.isArray(v) ? v : []).filter(isPlainObject)
    .map((m) => ({ id: cleanStr(m.id, 40), on: m.on === true, info: typeof m.info === "string" ? m.info : "", link: typeof m.link === "string" ? m.link : "" }))
    .sort((x, y) => stableJson(x) < stableJson(y) ? -1 : 1); // order alone is not a destination change
}
function paymentDestinationChanges(prev, picked) {
  const out = [], str = (o, f) => (isPlainObject(o) && typeof o[f] === "string") ? o[f] : "";
  if (picked.acct !== undefined && str(picked.acct, "upi") !== str(prev.acct, "upi")) out.push("acct.upi");
  if (picked.bank !== undefined) for (const f of ["holder", "bank", "acc", "ifsc"]) if (str(picked.bank, f) !== str(prev.bank, f)) out.push("bank." + f);
  if (picked.qr !== undefined && String(picked.qr || "") !== String(prev.qr || "")) out.push("qr");
  if (picked.pay !== undefined && stableJson(payDestination(picked.pay)) !== stableJson(payDestination(prev.pay))) out.push("pay");
  return out;
}
function cataloguePriceChanges(prev, picked) {
  // Count + catalogue keys only ("ci-ii"), never a huge payload and never an
  // arbitrary client-supplied key string.
  const keys = [];
  let count = 0;
  const diffMap = (before, after) => {
    const b = isPlainObject(before) ? before : {}, a = isPlainObject(after) ? after : {};
    for (const k of new Set([...Object.keys(b), ...Object.keys(a)])) {
      if (Number(b[k]) === Number(a[k]) && (k in b) === (k in a)) continue;
      count++;
      if (/^\d{1,3}-\d{1,3}$/.test(k) && !keys.includes(k) && keys.length < 20) keys.push(k);
    }
  };
  if (picked.prices !== undefined) diffMap(prev.prices, picked.prices);
  if (picked.dp !== undefined) diffMap(prev.dp, picked.dp);
  if (picked.wh !== undefined) diffMap(isPlainObject(prev.wh) ? prev.wh.prices : {}, isPlainObject(picked.wh) ? picked.wh.prices : {});
  return { count, keys };
}
async function saveSettingsApi(req, body) {
  const a = adminSession(req, true); // mutating endpoint: refreshes idle
  if (!a) return { status: 401, body: { ok: false, error: "Admin login dobara karein" } };
  const rawSettings = body && body.settings;
  if (isPlainObject(rawSettings) && rawSettings.wholesaleOn !== undefined && typeof rawSettings.wholesaleOn !== "boolean")
    return { status: 400, body: { ok: false, field: "wholesaleOn", key: "wholesaleOn", error: "Wholesale on/off galat hai" } };
  if (isPlainObject(rawSettings) && rawSettings.featureStudio !== undefined) {
    const fv = validateFeatureStudioInput(rawSettings.featureStudio);
    if (fv.error) return { status: 400, body: { ok: false, field: "featureStudio", key: "featureStudio", error: fv.error } };
  }
  if (isPlainObject(rawSettings) && (rawSettings.bundles !== undefined || rawSettings.bundlesDeleted !== undefined)) {
    if (rawSettings.bundles !== undefined) { const bv = validateBundlesInput(rawSettings.bundles); if (bv.error) return { status: 400, body: { ok: false, field: "bundles", key: "bundles", error: bv.error } }; }
    if (rawSettings.bundlesDeleted !== undefined) { const dv = validateBundlesDeletedInput(rawSettings.bundlesDeleted); if (dv.error) return { status: 400, body: { ok: false, field: "bundlesDeleted", key: "bundlesDeleted", error: dv.error } }; }
  }
  const picked = pickSettings(rawSettings);
  if (!Object.keys(picked).length) return { status: 400, body: { ok: false, error: "Koi setting nahi mili" } };
  // One coupon box, one meaning per code: a settings coupon may not reuse
  // a sale campaign's code (sale creation refuses the reverse too).
  if (Array.isArray(picked.coupons) && picked.coupons.some((c) => serverSales.some((s) => s.discount.couponCode && s.discount.couponCode === String(c.code || "").trim().toUpperCase())))
    return { status: 409, body: { ok: false, error: "Ye coupon code pehle se ek sale me hai — doosra code chuniye" } };
  // A client that only saw the public (blanked) ownerEmail must not wipe the
  // stored one by saving acct back; blank incoming = keep existing.
  const prevAcct = (serverSettings.data || {}).acct;
  if (picked.acct && typeof picked.acct === "object" && !picked.acct.ownerEmail && prevAcct && prevAcct.ownerEmail) picked.acct = { ...picked.acct, ownerEmail: prevAcct.ownerEmail };
  // Same for acct.address: an incoming acct that omits it or sends it blank
  // (e.g. a client that never loaded it) must not wipe the stored address.
  if (picked.acct && typeof picked.acct === "object" &&
      !(typeof picked.acct.address === "string" && picked.acct.address.trim()) &&
      prevAcct && typeof prevAcct.address === "string" && prevAcct.address.trim())
    picked.acct = { ...picked.acct, address: prevAcct.address };
  const prev = serverSettings.data || {};
  // Bundles: merge by id with tombstones (see mergeBundlesForSave), so a
  // stale Admin save cannot wipe bundles/prices/photos and a deleted
  // bundle stays deleted. baseUpdatedAt = the settings updatedAt the
  // Admin loaded; it marks fresh vs stale saves.
  const bundleMerge = mergeBundlesForSave(prev, picked, body && body.baseUpdatedAt, serverSettings.updatedAt);
  if (bundleMerge && bundleMerge.error) return { status: 400, body: { ok: false, field: "bundles", key: "bundles", error: bundleMerge.error } };
  if (bundleMerge) { picked.bundles = bundleMerge.bundles; picked.bundlesDeleted = bundleMerge.bundlesDeleted; }
  // Wholesale visibility: absent = untouched (absent stored = ON). A
  // stale save cannot flip a stored wholesaleOn back.
  if (picked.wholesaleOn !== undefined && typeof prev.wholesaleOn === "boolean" &&
      typeof (body && body.baseUpdatedAt) === "number" && body.baseUpdatedAt < serverSettings.updatedAt)
    picked.wholesaleOn = prev.wholesaleOn;
  // Feature Studio: merge by id with tombstones (see
  // mergeFeatureStudioForSave), so a stale save cannot wipe blocks,
  // requests or code blocks, and cannot publish code.
  const fsMerge = mergeFeatureStudioForSave(prev, picked, body && body.baseUpdatedAt, serverSettings.updatedAt);
  if (fsMerge && fsMerge.error) return { status: 400, body: { ok: false, field: "featureStudio", key: "featureStudio", error: fsMerge.error } };
  if (fsMerge) picked.featureStudio = fsMerge.featureStudio;
  // Categories (madd.cats, app shape {name,desc,img,items:[]}): a save
  // that does not mention cats keeps the stored categories, and a stale
  // save (old baseUpdatedAt) unions categories by name with the stored
  // copy winning, so a new category is never wiped by an old client.
  // A fresh save still replaces cats exactly (category delete by omission).
  if (isPlainObject(picked.madd) && isPlainObject(prev.madd) && Array.isArray(prev.madd.cats)) {
    if (picked.madd.cats === undefined) picked.madd = { ...picked.madd, cats: prev.madd.cats };
    else if (Array.isArray(picked.madd.cats) && typeof (body && body.baseUpdatedAt) === "number" && body.baseUpdatedAt < serverSettings.updatedAt) {
      const catName = (c) => String((c && c.name) || "").trim().toLowerCase();
      const mergedCats = prev.madd.cats.slice(0, 200);
      for (const c of picked.madd.cats) if (isPlainObject(c) && catName(c) && !mergedCats.some((x) => catName(x) === catName(c)) && mergedCats.length < 200) mergedCats.push(c);
      picked.madd = { ...picked.madd, cats: mergedCats };
    }
  }
  // Stale-save guard for every other key (see mergeStaleSettingsForSave):
  // a save based on an old updatedAt merges into the stored settings
  // instead of replacing whole keys, so newer prices/photos/uploads
  // survive. Runs before the payment-destination check, so a stale
  // acct/bank/qr/pay can never change where money goes (and adding a
  // destination still needs step-up). Fresh saves (baseUpdatedAt current)
  // and legacy saves (no/non-numeric baseUpdatedAt) replace exactly.
  const staleSave = typeof (body && body.baseUpdatedAt) === "number" &&
    Number.isFinite(body.baseUpdatedAt) && body.baseUpdatedAt < serverSettings.updatedAt;
  if (staleSave) mergeStaleSettingsForSave(prev, picked);
  const destination = paymentDestinationChanges(prev, picked);
  if (destination.length && !consumeStepupToken(a.session, "payment-settings", body && body.stepupToken))
    return stepup403("payment-settings"); // NO part of this save is applied
  // Product tombstones: endpoints are the normal path, but a legacy Admin
  // may still save settings.del. Permanent records always survive a settings
  // save, and any delete/restore arriving this way is audited/alerted too.
  const prevDel = cleanDeletedMap(prev.del, true);
  let delAdded = [], delRemoved = [];
  if (picked.del !== undefined) {
    for (const k of Object.keys(prevDel)) if (prevDel[k].permanent) picked.del[k] = prevDel[k];
    delAdded = Object.keys(picked.del).filter((k) => !prevDel[k]);
    delRemoved = Object.keys(prevDel).filter((k) => !picked.del[k]);
  }
  const changedKeys = Object.keys(picked).filter((k) => stableJson(picked[k]) !== stableJson(prev[k]));
  const priceChanges = cataloguePriceChanges(prev, picked);
  const beforeSave = serverSettings;
  serverSettings = { updatedAt: Date.now(), data: { ...prev, ...picked } };
  if (!(await persistSettingsDurable())) {
    /* The durable store refused the write: put the previous settings back
       (memory and local file) and say so, instead of reporting a save that
       a restart would silently lose. Nothing was audited as changed. */
    serverSettings = beforeSave;
    writeLocalJson(SETTINGS_FILE, serverSettings, "settings");
    return { status: 503, body: { ok: false, error: "Settings save nahi ho payi — server store jawab nahi de raha. Thodi der baad dobara save karein." } };
  }
  const actor = sessionActor(a.session, req);
  if (changedKeys.length) auditEvent("settings-save", "Settings save — badle keys: " + changedKeys.join(", "), actor); // keys only, no values
  if (fsMerge) {
    const prevCode = new Map((storedFeatureStudio(prev.featureStudio).codeBlocks || []).map((b) => [b.id, b.on === true]));
    const nextCode = new Map((picked.featureStudio.codeBlocks || []).map((b) => [b.id, b.on === true]));
    const publishChanges = [];
    for (const [id, on] of nextCode) if (prevCode.get(id) !== on) publishChanges.push(id + "=" + (on ? "on" : "off"));
    for (const id of prevCode.keys()) if (!nextCode.has(id)) publishChanges.push(id + "=deleted");
    const prevSafe = isPlainObject(prev.featureStudio) && prev.featureStudio.safeMode === true;
    if (prevSafe !== (picked.featureStudio.safeMode === true))
      publishChanges.push("safeMode=" + (picked.featureStudio.safeMode ? "on" : "off"));
    if (publishChanges.length)
      auditEvent("feature-codeblocks", "Feature Studio code blocks publish state badla: " + publishChanges.slice(0, 20).join(", "), actor); // ids + on/off only, never code
  }
  if (priceChanges.count) auditEvent("catalogue-price-change", "Catalogue price badli (" + priceChanges.count + ")" + (priceChanges.keys.length ? ": " + priceChanges.keys.join(", ") : ""), actor);
  if (delAdded.length) {
    const summary = "Product delete kiya (settings): " + delAdded.slice(0, 20).join(", ") + (delAdded.length > 20 ? " (+" + (delAdded.length - 20) + ")" : "");
    auditEvent("product-delete", summary, actor);
    sendSecurityAlert("product-delete", summary, actor);
  }
  if (delRemoved.length) auditEvent("product-restore", "Product restore kiya (settings): " + delRemoved.slice(0, 20).join(", ") + (delRemoved.length > 20 ? " (+" + (delRemoved.length - 20) + ")" : ""), actor);
  if (destination.length) {
    const summary = "Payment destination badla — fields: " + destination.join(", ");
    auditEvent("payment-settings-change", summary, actor);
    sendSecurityAlert("payment-settings", summary, actor);
  }
  return { status: 200, body: { ok: true, updatedAt: serverSettings.updatedAt, ...(staleSave ? { stale: true, settings: picked } : {}), ...(bundleMerge ? { bundles: picked.bundles, bundlesDeleted: picked.bundlesDeleted } : {}), ...(fsMerge ? { featureStudio: picked.featureStudio } : {}), ...(picked.wholesaleOn !== undefined ? { wholesaleOn: picked.wholesaleOn } : {}) } };
}
/* Non-blocking price warning (2026-12-15). NOT a server catalogue/quote and
   never a rejection: the customer has already paid manually, and Admin may
   edit a price mid-checkout. A line is flagged only when it is safely
   identifiable — retail order, marbles key "ci-ii", and Admin has stored
   BOTH overrides for that key (prices + dp, which the Admin price editor
   always writes together; with only one, the HTML baseline for the other is
   unknown here). Expected = dp when 0 < dp < prices, else prices; the
   sale price is also accepted: the legacy site-wide percent only while no
   campaign exists, or the exact campaign unit price when the line carries
   a saleId for a sale that is active-ish (small pay-then-submit grace),
   covers this key, and whose coupon code (if any) the order sent.
   minOrder is NOT checked here — the pre-sale cart is unknown to this
   server — so this stays a warning, never a server-authoritative price.
   Wholesale, other sections, added
   items and gift lines have no stored override pair, so they are not
   guessed at. The owner still matches amount + UTR in the bank app. */
function priceWarningForOrder(o) {
  try {
    if (!o || o.tier === "wholesaler" || o.mid === "wholesale") return null;
    const d = serverSettings.data || {};
    const prices = isPlainObject(d.prices) ? d.prices : {}, dp = isPlainObject(d.dp) ? d.dp : {};
    const lines = [];
    for (const x of (Array.isArray(o.items) ? o.items : []).slice(0, 50)) {
      if (!isPlainObject(x)) continue;
      let key = "";
      if (typeof x.skey === "string" && /^\d+-\d+$/.test(x.skey)) key = x.skey;
      else { const m = /^marbles\|(\d+)\|(\d+)$/.exec(String(x.k || "")); if (m) key = m[1] + "-" + m[2]; }
      if (!key || !(key in prices) || !(key in dp)) continue;
      const p = Number(prices[key]), dv = Number(dp[key]), got = Number(x.price);
      if (!Number.isFinite(p) || p <= 0 || !Number.isFinite(dv) || !Number.isFinite(got)) continue;
      const expected = (dv > 0 && dv < p) ? dv : p;
      const accepted = [expected];
      if (!serverSales.length && isPlainObject(d.sale) && d.sale.on === true && Number(d.sale.pct) > 0)
        accepted.push(Math.max(1, Math.round(expected * (100 - Math.min(90, Number(d.sale.pct))) / 100))); // legacy, only until a campaign exists
      const camp = typeof x.saleId === "string" ? serverSales.find((s) => s.id === x.saleId) : null;
      if (camp && saleActiveIsh(camp, Date.now()) && saleAppliesToKey(camp, key) &&
          (!camp.discount.couponCode || orderCouponCode(o) === camp.discount.couponCode)) {
        const sp = saleUnitPrice(expected, camp);
        if (sp) accepted.push(sp);
      }
      if (!accepted.some((v) => Math.abs(got - v) <= 1)) lines.push({ key, expected, got });
    }
    return lines.length ? { at: Date.now(), lines } : null;
  } catch (e) { console.error("price warning check failed:", e.message); return null; }
}
async function storeOrder(o, linkedCustomer) {
  if (!o || !ORDER_ID_RE.test(String(o.id || ""))) return false;
  if (serverOrders.find((x) => x.id === o.id)) return false;
  const c = isPlainObject(o.customer) ? o.customer : {};
  const saleSnap = orderSaleSnapshot(o); // checked, never blocking (see sale campaigns)
  const rec = { id: o.id, date: cleanStr(o.date, 40) || new Date().toISOString(), total: Number(o.total) || 0, method: cleanStr(o.method, 80), mid: cleanStr(o.mid, 40), stage: "placed", tier: cleanStr(o.tier, 20), subtotal: Number(o.subtotal) || 0, discount: Number(o.discount) || 0, delivery: Number(o.delivery) || 0, shot: (o.mid === "cod" ? "" : cleanStr(o.shot, 250000)), utr: cleanStr(o.utr, 40), items: (Array.isArray(o.items) ? o.items : []).slice(0, 50).map((x, i) => storedOrderItem(x, saleSnap.lineSaleIds[i] || "")), customer: { name: cleanStr(c.name, 80), phone: cleanStr(c.phone, 20), email: cleanStr(c.email, 200), address: cleanStr(c.address, 300), city: cleanStr(c.city, 80), state: cleanStr(c.state, 80), pin: cleanStr(c.pin, 10), loginId: cleanStr((c.loginId || o.loginId || ""), 24) }, receivedAt: new Date().toISOString() };
  // Cancel/refund state is server-owned; client values are never copied.
  Object.assign(rec, { cancelledBy: "", cancelReasonCode: "", cancelReason: "", cancelNote: "", cancelledAt: "", stageBeforeCancel: "", refundStatus: "", refundAmount: 0, refundReference: "", refundSentAt: "" });
  // Account link is server-set from a valid customer session only. A
  // client-sent customerId is never copied, and an unproven NKC loginId is
  // dropped so credits/cancel cannot be claimed for someone else. Legacy
  // wholesale (NKW) loginIds keep today's local-account behaviour.
  if (linkedCustomer) { rec.customerId = linkedCustomer.id; rec.customer.loginId = linkedCustomer.id; }
  else if (/^NKC-/i.test(rec.customer.loginId || "")) rec.customer.loginId = "";
  const pw = priceWarningForOrder(o); if (pw) rec.priceWarning = pw; // server-set only; a client-sent flag is never copied
  rec.sales = saleSnap.sales; rec.saleDiscount = saleSnap.saleDiscount;
  if (saleSnap.couponCode) rec.couponCode = saleSnap.couponCode;
  if (saleSnap.settingsUpdatedAt) rec.settingsUpdatedAt = saleSnap.settingsUpdatedAt;
  if (saleSnap.saleWarning) rec.saleWarning = saleSnap.saleWarning; // server-set only
  serverOrders.push(rec);
  // Soft cap 5000: only the OLDEST CANCELLED orders may be dropped. A live
  // order is never silently evicted — past the cap we accept anyway.
  // Caveat: orders persist as one Redis value, so very large histories
  // (screenshots included) will eventually need a real database/archive.
  while (serverOrders.length > 5000) { const i = serverOrders.findIndex((x) => x.stage === "cancelled"); if (i < 0) break; serverOrders.splice(i, 1); }
  /* Awaited (2026-12-17): a success reply now normally means the order is in
     the durable store. If the store is down the order still stands in memory
     + local file and the order mail (the permanent backup) is still sent --
     rejecting an already-paid order here would only make the customer pay or
     submit twice. The failure is logged loudly for the owner/host logs. */
  if (!(await persistOrdersDurable())) console.error("[order " + cleanStr(o.id, 40) + "] DURABLE STORE WRITE FAILED -- order kept in memory/local file and mailed; check Redis");
  return true;
}
function listOrders(req) {
  if (!requireAdmin(req)) return admin401();
  return { status: 200, body: { ok: true, orders: serverOrders.slice().reverse() } };
}
function publicSettings(req) {
  // /api/settings is public by design (catalogue/prices/pay options/coupons/
  // bank details the checkout displays). The one private field that can ride
  // along inside Admin-saved "acct" is ownerEmail: never send it to a caller
  // without a valid Admin token. The shop frontend already blanks it, so this
  // changes nothing for customers; stored settings are not modified.
  const data = serverSettings.data || {};
  if (requireAdmin(req)) return data;
  let out = data;
  if (data.acct && typeof data.acct === "object") out = { ...out, acct: { ...data.acct, ownerEmail: "" } };
  if (isPlainObject(data.featureStudio)) {
    const fs = { ...data.featureStudio };
    delete fs.requests; delete fs.requestsDeleted;
    delete fs.blocksDeleted; delete fs.codeBlocksDeleted;
    // safeMode is enforced here too: no code reaches the public site.
    if (Array.isArray(fs.codeBlocks)) fs.codeBlocks = fs.safeMode === true ? []
      : fs.codeBlocks.filter((b) => isPlainObject(b) && b.on === true);
    out = { ...out, featureStudio: fs };
  }
  return out;
}
function trackOrderApi(req, url) {
  const id = String(url.searchParams.get("id") || "").trim();
  if (!ORDER_ID_RE.test(id)) return { status: 400, body: { ok: false } };
  const rec = serverOrders.find((x) => x.id === id);
  if (!rec) return { status: 200, body: { ok: false } };
  // Privacy (2026-12-15): Order ID alone must never reveal customer data.
  // Existing frontend (done/orders refresh + bot) consumes ONLY ok/stage/
  // cancelledBy, so return exactly that plus the id the caller already sent.
  // Whitelist both values so a legacy/tampered stored record cannot echo
  // anything else. No name/address/phone/email/items/total/UTR/screenshot,
  // and no timestamps/verified flag (nothing consumes them).
  const stage = ["placed", "confirmed", "dispatched", "delivered", "cancelled"].includes(rec.stage) ? rec.stage : "placed";
  const cancelledBy = stage === "cancelled" && (rec.cancelledBy === "customer" || rec.cancelledBy === "admin") ? rec.cancelledBy : "";
  return { status: 200, body: { ok: true, id: rec.id, stage, cancelledBy } };
}
/* ---------- admin order actions: stage + cancel (real mails to customer) ---------- */
// requireAdmin/adminSession live with the session registry above.
// Stage table (contract): placed -> confirmed/cancelled,
// confirmed -> dispatched/cancelled, dispatched -> delivered.
// delivered and cancelled are terminal; jumps and reversals are rejected.
const STAGE_NEXT = { placed: ["confirmed"], confirmed: ["dispatched"], dispatched: ["delivered"], delivered: [], cancelled: [] };
const CANCELLABLE = new Set(["placed", "confirmed"]);
/* ---------- cancellation + manual refund contract (2026-12-16) ----------
   Customer may cancel a placed or confirmed order at any age, but never
   after dispatch. Labels are always derived here from a whitelisted code;
   a client-sent label is ignored. cancelNote is Admin-only and is never
   put in a customer payload or customer mail. Refunds are sent manually
   by the owner (UPI) -- nothing here is automatic or instant. */
const CUSTOMER_CANCEL_REASONS = { mistake: "Ordered by mistake", wrong_item_address: "Wrong item or address", no_longer_needed: "No longer needed", delivery_time: "Delivery time does not suit me", price_payment: "Price or payment issue", other: "Other" };
const ADMIN_CANCEL_REASONS = { customer_requested: "Customer requested cancellation", payment_not_received: "Payment not received / UTR mismatch", out_of_stock_damaged: "Item out of stock or damaged", address_contact: "Address or contact issue", duplicate_test: "Duplicate or test order", other: "Other" };
function cleanCancelText(v, n) {
  if (typeof v !== "string") return "";
  let out = "";
  for (const ch of v) { const c = ch.codePointAt(0); out += (c < 32 || c === 127) ? " " : ch; }
  return out.trim().slice(0, n).trim();
}
function validateCancelReason(body, reasons) {
  const code = (body && typeof body.reasonCode === "string") ? body.reasonCode.trim() : "";
  if (!Object.prototype.hasOwnProperty.call(reasons, code)) return { error: "Cancellation reason chuniye" };
  if (body.note !== undefined && typeof body.note !== "string") return { error: "Cancellation note galat hai" };
  const note = cleanCancelText(body.note, 500);
  if (code === "other" && note.length < 3) return { error: "Other ke liye note likhiye (kam se kam 3 akshar)" };
  return { code, label: reasons[code], note };
}
function refundForCancel(rec, stageBeforeCancel, by, code) {
  const total = Math.max(0, Number(rec.total) || 0);
  if (billIsCod(rec)) return { refundStatus: "not_due", refundAmount: 0 }; // no money was taken
  // Owner-confirmed money is always a full manual refund, even if the owner
  // then picks payment_not_received / duplicate_test (contradictory code).
  if (rec.verified === true || stageBeforeCancel === "confirmed") return { refundStatus: "pending", refundAmount: total };
  if (by === "admin" && (code === "payment_not_received" || code === "duplicate_test")) return { refundStatus: "not_due", refundAmount: 0 };
  if (rec.shot || rec.screenshot || rec.utr) return { refundStatus: "check", refundAmount: total }; // proof sent, not yet verified
  return { refundStatus: "not_due", refundAmount: 0 };
}
function applyCancellation(rec, by, v) {
  const stageBeforeCancel = rec.stage;
  const refund = refundForCancel(rec, stageBeforeCancel, by, v.code);
  rec.stage = "cancelled"; rec.cancelledBy = by; rec.creditBlocked = true;
  rec.cancelReasonCode = v.code; rec.cancelReason = v.label; rec.cancelNote = v.note;
  rec.cancelledAt = new Date().toISOString(); rec.stageBeforeCancel = stageBeforeCancel;
  rec.refundStatus = refund.refundStatus; rec.refundAmount = refund.refundAmount;
  rec.refundReference = ""; rec.refundSentAt = "";
}
function customerCancelFields(rec) {
  // Safe customer view (legacy orders get blanks): codes whitelisted and the
  // label re-derived server-side. cancelNote is deliberately absent.
  const code = typeof rec.cancelReasonCode === "string" ? rec.cancelReasonCode : "";
  const known = Object.prototype.hasOwnProperty.call(CUSTOMER_CANCEL_REASONS, code) || Object.prototype.hasOwnProperty.call(ADMIN_CANCEL_REASONS, code);
  const label = known ? (rec.cancelledBy === "admin" ? (ADMIN_CANCEL_REASONS[code] || CUSTOMER_CANCEL_REASONS[code]) : (CUSTOMER_CANCEL_REASONS[code] || ADMIN_CANCEL_REASONS[code])) : "";
  return {
    cancelReasonCode: known ? code : "", cancelReason: label || "",
    cancelledAt: cleanStr(rec.cancelledAt, 40),
    stageBeforeCancel: ["placed", "confirmed"].includes(rec.stageBeforeCancel) ? rec.stageBeforeCancel : "",
    refundStatus: ["pending", "check", "not_due", "sent"].includes(rec.refundStatus) ? rec.refundStatus : "",
    refundAmount: Math.max(0, Number(rec.refundAmount) || 0),
    refundReference: cleanCancelText(rec.refundReference, 80),
    refundSentAt: cleanStr(rec.refundSentAt, 40)
  };
}
function cancelResponseFields(rec) {
  return { stage: rec.stage, cancelledBy: (rec.cancelledBy === "customer" || rec.cancelledBy === "admin") ? rec.cancelledBy : "", ...customerCancelFields(rec) };
}
function refundMailLine(rec) {
  const f = customerCancelFields(rec), amt = "Rs. " + f.refundAmount.toLocaleString("en-IN");
  if (f.refundStatus === "pending") return "Refund: " + amt + " (full order amount) owner manually UPI se bhejenge. Ye automatic ya instant refund nahi hai; refund bhejne par status update hoga.";
  if (f.refundStatus === "check") return "Refund: payment abhi verify nahi hua tha. Owner payment check karenge; agar payment mila hua hai to poora " + amt + " manually UPI se refund hoga. Ye automatic ya instant refund nahi hai.";
  if (f.refundStatus === "sent") return "Refund: " + amt + " owner ne manually UPI se bhej diya hai." + (f.refundReference ? " Reference: " + f.refundReference : "");
  if (f.refundStatus === "not_due") return "Refund: is order par koi refund due nahi hai.";
  return "Refund ke baare mein sawaal ho to Nai Kala se sampark karein.";
}
function refundShortLabel(rec) {
  const f = customerCancelFields(rec), amt = "Rs. " + f.refundAmount.toLocaleString("en-IN");
  if (f.refundStatus === "pending") return "Refund pending (manual UPI): " + amt;
  if (f.refundStatus === "check") return "Refund to be checked: " + amt;
  if (f.refundStatus === "sent") return "Refund sent (manual UPI): " + amt;
  if (f.refundStatus === "not_due") return "Refund: not due";
  return "";
}
function invoiceBilledToLines(c) {
  const address = cleanCancelText(c.address, 300), city = cleanCancelText(c.city, 80);
  const state = cleanCancelText(c.state, 80), pin = cleanCancelText(c.pin, 10);
  const seen = (v) => !!v && address.toLowerCase().includes(v.toLowerCase());
  const parts = [city, state].filter((v) => v && !seen(v));
  let locality = parts.join(", ");
  if (pin && !seen(pin)) locality += (locality ? " " : "") + pin;
  const hasAddressData = !!(address || city || state || pin);
  if (hasAddressData && !address.toLowerCase().includes("india") && !locality.toLowerCase().includes("india")) locality += (locality ? ", " : "") + "India";
  return [cleanCancelText(c.name, 80), address, locality, cleanCancelText(c.phone, 20), cleanCancelText(c.email, 200)].filter(Boolean);
}
/* ---------- bill wording (same truthful bill: customer / owner email / Admin PDF) ----------
   Pending (stage "placed") is NEVER "Paid"/"Payment Received": proof aaya hai to
   "Proof Received · Verification Pending", seal "PENDING". "Paid" sirf owner
   confirmation ke baad (confirmed/dispatched/delivered). COD = Due on delivery. */
const BILL_CONTACT = "naikala.new.tg · adminnaikala8@gmail.com";
function billIsCod(o) { return String((o && o.mid) || "") === "cod" || /cash on delivery|^cod$/i.test(String((o && o.method) || "")); }
function billMethodLabel(o) {
  const mid = String((o && o.mid) || ""), method = String((o && o.method) || "");
  if (mid === "upi") return "UPI";
  if (mid === "bank") return "Bank Transfer";
  if (mid === "cod") return "Cash on Delivery";
  if (mid === "razorpay") return "Razorpay";
  if (mid === "wholesale") return "Wholesale Payment";
  if (/upi/i.test(method)) return "UPI";
  if (billIsCod(o)) return "Cash on Delivery";
  return method || "UPI";
}
function billStatusLabel(o) {
  const st = String((o && o.stage) || (o && o.status) || "placed");
  const verified = !!(o && o.verified) || st === "confirmed" || st === "dispatched" || st === "delivered";
  if (st === "cancelled") return "Cancelled";
  if (st === "rejected") return "Rejected";
  if (billIsCod(o)) return st === "delivered" ? "Delivered" : "Due on delivery";
  if (verified) return "Paid";
  return (o && (o.shot || o.screenshot || o.utr)) ? "Proof Received · Verification Pending" : "Verification Pending";
}
function stageMail(rec, st) {
  const NL = String.fromCharCode(10);
  const c = rec.customer || {};
  const name = cleanStr(c.name, 80) || "customer";
  const id = cleanStr(rec.id, 40);
  const rs = (n) => "Rs. " + (Number(n) || 0).toLocaleString("en-IN");
  const itemLines = (Array.isArray(rec.items) ? rec.items : []).flatMap((x) => { const q = Math.max(1, Number(x.qty) || 1); const p = Number(x.price) || 0; return ["- " + cleanStr(x.name, 120) + " x" + q + " @ " + rs(p) + " = " + rs(p * q), ...bundlePackingLines(x)]; });
  const items = itemLines.join(NL);
  const sub = (rec.subtotal != null ? Number(rec.subtotal) : Number(rec.total)) || 0;
  const money = ["Subtotal: " + rs(sub), Number(rec.discount) > 0 ? "Discount: -" + rs(rec.discount) : "", "Delivery: " + (Number(rec.delivery) > 0 ? rs(rec.delivery) : "FREE"), "Total: " + rs(rec.total)].filter(Boolean);
  if (st === "cancelled") {
    const f = customerCancelFields(rec);
    const cancelLines = ["Status: Cancelled", f.cancelReason ? "Reason: " + f.cancelReason : "", "", refundMailLine(rec)].filter((x, i, a) => x !== "" || a[i - 1] !== "");
    return { subject: `Nai Kala — Order Cancellation Notice (Order ID: ${id})`, text: ["Dear " + name + ",", "", "This is to formally inform you that your order with Nai Kala has been cancelled.", "", "Order ID: " + id, "Items:", items, ""].concat(money, cancelLines, ["", "If you have any questions, please reply to this email or contact us at " + CONTACT_EMAIL + " (WhatsApp: +91 83687 00294).", "", BILL_CONTACT, "", "Warm regards,", "Nai Kala Support Team"]).join(NL) };
  }
  const subj = { confirmed: "Payment Confirmed", dispatched: "Order Dispatched", delivered: "Order Delivered" }[st] || "Order Update";
  const line = { confirmed: "Aapka Nai Kala order " + id + " ka PAYMENT CONFIRM ho gaya hai! Hamare karigars aapke order ko pack kar rahe hain.", dispatched: "Khushkhabri! Aapka Nai Kala order " + id + " DISPATCH ho chuka hai aur delivery ke liye nikal gaya hai!", delivered: "Aapka Nai Kala order " + id + " DELIVER ho gaya hai. Nai Kala se shopping ke liye dhanyawad!" }[st] || ("Aapke order " + id + " ka status: " + st);
  return { subject: `Nai Kala — Order ${id}: ${subj}`, text: ["Namaste " + name + ",", "", line, "", "Order ID: " + id, "Stage: " + subj, "Items:", items, ""].concat(money, ["", "Payment: " + billMethodLabel(rec), "Status: " + billStatusLabel({ ...rec, stage: st }), "", BILL_CONTACT, "— Nai Kala"]).join(NL) };
}
async function setOrderStageApi(req, body) {
  const a = adminSession(req, true);
  if (!a) return { status: 401, body: { ok: false, error: "Admin login dobara karein" } };
  const id = cleanStr(body.id, 40);
  const st = cleanStr(body.stage, 20);
  const rec = serverOrders.find((x) => x.id === id);
  if (!rec) return { status: 404, body: { ok: false, error: "Order nahi mila" } };
  // Missing/unrecognized saved stage is never guessed (not treated as placed):
  // no transition is allowed from an unknown state. Order-ID lookup above is
  // unchanged, so existing saved IDs and the new NK format both still resolve.
  if (!STAGE_NEXT[rec.stage]) return { status: 409, body: { ok: false, error: "Order ka stage pehchana nahi gaya — stage badla nahi gaya" } };
  if (!STAGE_NEXT[rec.stage].includes(st)) return { status: 409, body: { ok: false, error: "Order " + rec.stage + " se " + (st || "?") + " nahi ja sakta" } };
  rec.stage = st; rec.cancelledBy = ""; rec.verified = (st === "confirmed" || st === "dispatched" || st === "delivered"); persistOrders();
  auditEvent(st === "confirmed" ? "order-confirm" : "order-stage", "Order " + cleanStr(rec.id, 40) + " — stage " + st, sessionActor(a.session, req)); // order ID + stage only
  if (st === "confirmed") { try { await awardCredit(rec); } catch (e) { console.error("credit award failed:", e.message); } }
  let viaCustomer = null;
  const c = rec.customer || {};
  if (c.email && EMAIL_RE.test(c.email) && st !== "placed") {
    const m = stageMail(rec, st);
    try { viaCustomer = await sendMail(c.email, m.subject, m.text, false); console.log(`[order ${id}] stage ${st} mail via ${viaCustomer}`); } catch (e) { console.error(`[order ${id}] stage mail failed:`, e.message); }
  }
  let viaAdmin = null;
  // Client-sent invoiceHtml is ignored entirely: server text + server PDF only.
  let pdfAtt = [];
  try { const pb = await makeInvoicePDF(rec); if (pb && pb.length > 500) pdfAtt = [{ filename: safeInvoiceFilename(id), content: pb.toString("base64") }]; } catch (_) {}
  viaAdmin = await notifyAdminStage(rec, st, pdfAtt);
  return { status: 200, body: { ok: true, id, stage: st, mail: { customer: viaCustomer, admin: viaAdmin } } };
}
async function cancelOrderApi(req, body) {
  const a = adminSession(req, true);
  if (!a) return { status: 401, body: { ok: false, error: "Admin login dobara karein" } };
  const id = cleanStr(body.id, 40);
  const rec = serverOrders.find((x) => x.id === id);
  if (!rec) return { status: 404, body: { ok: false, error: "Order nahi mila" } };
  if (!CANCELLABLE.has(rec.stage)) return { status: 409, body: { ok: false, errorCode: rec.stage === "cancelled" ? "already_cancelled" : (["dispatched", "delivered"].includes(rec.stage) ? "already_dispatched" : "not_cancellable"), error: "Ye order ab cancel nahi ho sakta (" + rec.stage + ")", ...cancelResponseFields(rec) } };
  const v = validateCancelReason(body, ADMIN_CANCEL_REASONS);
  if (v.error) return { status: 400, body: { ok: false, error: v.error } };
  applyCancellation(rec, "admin", v);
  try { revokeCredit(rec); } catch (e) { console.error("[order " + id + "] credit revoke failed:", e.message); }
  try { stockRestoreForOrder(rec); } catch (e) { console.error("[order " + id + "] stock restore failed:", e.message); } persistOrders();
  auditEvent("order-cancel", "Order " + cleanStr(rec.id, 40) + " — stage cancelled (Admin)", sessionActor(a.session, req));
  let viaCustomer = null;
  const c = rec.customer || {};
  if (c.email && EMAIL_RE.test(c.email)) {
    const m = stageMail(rec, "cancelled");
    try { viaCustomer = await sendMail(c.email, m.subject, m.text, false); console.log(`[order ${id}] cancel mail via ${viaCustomer}`); } catch (e) { console.error(`[order ${id}] cancel mail failed:`, e.message); }
  }
  let viaAdmin = null;
  // Client-sent invoiceHtml is ignored entirely: server text + server PDF only.
  let pdfAtt = [];
  try { const pb = await makeInvoicePDF(rec); if (pb && pb.length > 500) pdfAtt = [{ filename: safeInvoiceFilename(id), content: pb.toString("base64") }]; } catch (_) {}
  viaAdmin = await notifyAdminStage(rec, "cancelled", pdfAtt);
  return { status: 200, body: { ok: true, id, ...cancelResponseFields(rec), mail: { customer: viaCustomer, admin: viaAdmin } } };
}
async function refundSentApi(req, body) {
  const a = adminSession(req, true);
  if (!a) return { status: 401, body: { ok: false, error: "Admin login dobara karein" } };
  const id = cleanStr(body && body.id, 40);
  const rec = serverOrders.find((x) => x.id === id);
  if (!rec) return { status: 404, body: { ok: false, error: "Order nahi mila" } };
  if (body.reference !== undefined && typeof body.reference !== "string") return { status: 400, body: { ok: false, error: "Refund reference galat hai" } };
  if (rec.stage !== "cancelled") return { status: 409, body: { ok: false, errorCode: "not_cancelled", error: "Refund sirf cancelled order par bhej sakte hain" } };
  if (rec.refundStatus === "sent") return { status: 200, body: { ok: true, id, alreadySent: true, ...cancelResponseFields(rec) } }; // idempotent: reference/date never overwritten
  if (rec.refundStatus !== "pending" && rec.refundStatus !== "check") return { status: 409, body: { ok: false, errorCode: "refund_not_due", error: "Is order par refund due nahi hai", ...cancelResponseFields(rec) } };
  rec.refundStatus = "sent"; rec.refundSentAt = new Date().toISOString();
  rec.refundReference = cleanCancelText(body.reference, 80);
  persistOrders();
  auditEvent("order-refund-sent", "Order " + cleanStr(rec.id, 40) + " — manual refund sent (Admin)", sessionActor(a.session, req)); // no amount/reference/customer data
  let viaCustomer = null;
  const c = rec.customer || {};
  if (c.email && EMAIL_RE.test(c.email)) {
    const NL = String.fromCharCode(10);
    const text = ["Namaste " + (cleanStr(c.name, 80) || "customer") + ",", "", "Aapke cancelled Nai Kala order ka refund owner ne manually UPI se bhej diya hai.", "", "Order ID: " + cleanStr(rec.id, 40), refundMailLine(rec), "", "Apna UPI / bank account check kar lein. Sawaal ho to Nai Kala se sampark karein.", "", BILL_CONTACT, "— Nai Kala"].join(NL);
    try { viaCustomer = await sendMail(c.email, "Nai Kala — Refund Sent (Order ID: " + cleanStr(rec.id, 40) + ")", text, false); } catch (e) { console.error("[order " + id + "] refund mail failed:", e.message); }
  }
  return { status: 200, body: { ok: true, id, ...cancelResponseFields(rec), mail: { customer: viaCustomer } } };
}
async function notifyAdminStage(rec, st, pdfAtt) {
  if (!adminConfigured()) return null;
  const NL = String.fromCharCode(10);
  const c = rec.customer || {};
  const id = cleanStr(rec.id, 40);
  const rs = (n) => "Rs. " + (Number(n) || 0).toLocaleString("en-IN");
  const itemLines = (Array.isArray(rec.items) ? rec.items : []).flatMap((x) => { const q = Math.max(1, Number(x.qty) || 1); const p = Number(x.price) || 0; return ["- " + cleanStr(x.name, 120) + " x" + q + " @ " + rs(p) + " = " + rs(p * q), ...bundlePackingLines(x)]; });
  const items = itemLines.join(NL);
  const sub = (rec.subtotal != null ? Number(rec.subtotal) : Number(rec.total)) || 0;
  const money = ["Subtotal: " + rs(sub), Number(rec.discount) > 0 ? "Discount: -" + rs(rec.discount) : "", "Delivery: " + (Number(rec.delivery) > 0 ? rs(rec.delivery) : "FREE"), "Total: " + rs(rec.total)].filter(Boolean);
  const subj = { confirmed: "Payment Confirmed", dispatched: "Order Dispatched", delivered: "Order Delivered", cancelled: "Order Cancelled" }[st] || st;
  const cancelLines = st === "cancelled" ? ["Cancelled by: " + cleanStr(rec.cancelledBy, 20), rec.cancelReason ? "Reason: " + customerCancelFields(rec).cancelReason : "", refundMailLine(rec), rec.cancelNote ? "Note (Admin only): " + cleanCancelText(rec.cancelNote, 500) : ""].filter(Boolean) : [];
  const text = ["Order " + id + " — " + subj, "", "Customer: " + cleanStr(c.name, 80), "Phone: " + cleanStr(c.phone, 20), "Email: " + cleanStr(c.email, 120), "Address: " + cleanStr(c.address, 300) + ", " + cleanStr(c.city, 80) + " " + cleanStr(c.pin, 10), "Items:", items, ""].concat(money, cancelLines, ["Payment: " + billMethodLabel(rec), "Status: " + billStatusLabel({ ...rec, stage: st }), "", BILL_CONTACT, "", "Poora bill (screenshot ke saath) is mail ke saath attached PDF me hai."]).join(NL);
  try { const via = await sendMail(ADMIN_EMAIL, `Nai Kala — Order ${id}: ${subj} (Admin Copy)`, text, true, "", pdfAtt || []); console.log(`[order ${id}] admin stage ${st} mail via ${via}`); return via; } catch (e) { console.error(`[order ${id}] admin stage mail failed:`, e.message); return null; }
}
async function deleteOrderApi(req, body) {
  const a = adminSession(req, true);
  if (!a) return { status: 401, body: { ok: false, error: "Admin login dobara karein" } };
  // Owner secret delete code, checked server-side before anything about
  // the order is revealed. No email OTP is requested or sent for delete.
  const codeError = checkDeleteCode(req, a.session, body && body.deleteCode);
  if (codeError) return codeError;
  const id = cleanStr(body.id, 40);
  const idx = serverOrders.findIndex((x) => x.id === id);
  if (idx < 0) return { status: 404, body: { ok: false, error: "Order nahi mila" } };
  if (serverOrders[idx].stage !== "cancelled") return { status: 409, body: { ok: false, error: "Sirf cancelled order delete ho sakta hai" } };
  serverOrders.splice(idx, 1); persistOrders();
  const summary = "Order " + id + " delete kiya (cancelled tha)";
  auditEvent("order-delete", summary, sessionActor(a.session, req)); // order ID only, no customer data
  sendSecurityAlert("order-delete", summary, sessionActor(a.session, req));
  return { status: 200, body: { ok: true, id } };
}
/* ---------- invoice PDF (admin Gmail copy) : order + payment screenshot ---------- */
const NK_LOGO_B64 = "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";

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
    setTimeout(() => resolve(null), 5000).unref(); // a corrupt-but-magic-valid screenshot must never hang the order response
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
      const isX = (o.stage || o.status || "") === "cancelled" || (o.stage || o.status || "") === "rejected";
      const isCod = billIsCod(o);
      const sCol = isX ? RED : (isCod ? GREEN : (verified ? GREEN : BROWN));
      const sT = isX ? ((o.stage || o.status) === "rejected" ? "REJECTED" : "CANCELLED") : (isCod ? (verified ? "ORDER CONFIRMED" : "ORDER PLACED") : (verified ? "PAYMENT VERIFIED" : "VERIFICATION PENDING"));
      const sB = isX ? "VOID" : (isCod ? (verified ? "COD" : "DUE") : (verified ? "PAID" : "PENDING"));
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
          doc.fontSize(String(o.id || "").length > 24 ? 8 : 10);
          doc.text(o.id || "", 380, 70, { width: 155, align: "right", lineBreak: false });
          doc.fontSize(10);
          doc.text(dstr, 380, 86, { width: 155, align: "right" });
          doc.text(c.name || "", 380, 102, { width: 155, align: "right" });
        } else {
          doc.rect(CX0, CY0, CW, 44).fill(TEAL);
          doc.fillColor(GOLDL).font("Times-Bold").fontSize(13);
          doc.text("NAI KALA  —  INVOICE  (continued)", LX, CY0 + 14, { width: 320 });
          doc.fillColor("#ffffff").font("Helvetica").fontSize(10);
          doc.fontSize(String(o.id || "").length > 24 ? 8 : 10);
          doc.text(o.id || "", 380, CY0 + 15, { width: 155, align: "right", lineBreak: false });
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
      function bundleSubLines(it) { return bundlePackingLines(it).map((s) => s.trim()); }
      function tableRowHeight(it) {
        doc.font("Helvetica").fontSize(10.5);
        let h = Math.ceil(doc.heightOfString(String(it.name || "Item"), { width: 226 })) + 10;
        const subs = bundleSubLines(it);
        if (subs.length) {
          doc.font("Helvetica").fontSize(9);
          for (const s of subs) h += Math.ceil(doc.heightOfString(s, { width: 226 })) + 2;
          doc.font("Helvetica").fontSize(10.5);
        }
        return Math.max(20, h);
      }
      function tableRow(y, i, it, alt) {
        const rh = tableRowHeight(it); // full item name wraps: size/design at the end is never cut
        if (alt) doc.rect(LX, y, 507, rh).fill(CREAM2);
        doc.fillColor(TEAL).font("Helvetica").fontSize(10.5);
        const nm = String(it.name || "Item");
        doc.text(String(i + 1), COLS[0].x + 6, y + 5, { width: 22 });
        doc.text(nm, COLS[1].x + 6, y + 5, { width: 226 });
        const subs = bundleSubLines(it);
        if (subs.length) {
          let sy = y + 5 + Math.ceil(doc.heightOfString(nm, { width: 226 })) + 2;
          doc.fillColor(BROWN).font("Helvetica").fontSize(9);
          for (const s of subs) { doc.text(s, COLS[1].x + 12, sy, { width: 220 }); sy += Math.ceil(doc.heightOfString(s, { width: 226 })) + 2; }
          doc.fillColor(TEAL).font("Helvetica").fontSize(10.5);
        }
        doc.text(String(it.qty || 1), COLS[2].x, y + 5, { width: 54, align: "right" });
        doc.text(rs(it.price), COLS[3].x, y + 5, { width: 81, align: "right" });
        doc.text(rs((Number(it.price) || 0) * (Number(it.qty) || 1)), COLS[4].x, y + 5, { width: 94, align: "right" });
        doc.strokeColor("#e6d9b5").lineWidth(0.5).moveTo(LX, y + rh).lineTo(RX, y + rh).stroke();
        return y + rh;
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
        doc.font("Helvetica-Bold").fontSize(sT.length > 16 ? 8.5 : 10);
        doc.text(sT, -r + 6, -8, { width: 2 * r - 12, align: "center" });
        doc.font("Helvetica").fontSize(9);
        doc.text(sB, -r + 6, 10, { width: 2 * r - 12, align: "center", characterSpacing: 2 });
        doc.restore();
      }
      function footerBand() {
        doc.rect(CX0, CY0 + CH - 28, CW, 28).fill(TEAL);
        doc.fillColor(GOLDL).font("Helvetica").fontSize(8.5);
        doc.text("THANK YOU FOR SHOPPING WITH NAI KALA  ·  HANDCRAFTED WITH LOVE IN INDIA", CX0, CY0 + CH - 24, { width: CW, align: "center", characterSpacing: 1 });
        doc.fontSize(8);
        doc.text(BILL_CONTACT, CX0, CY0 + CH - 12, { width: CW, align: "center" });
      }

      // ---------- page 1 ----------
      frame(true);
      const billLines = invoiceBilledToLines(c);
      infoBox(LX, 150, 246, 112, "BILLED TO", billLines);
      const payLines = [billMethodLabel(o), "Status: " + billStatusLabel(o)];
      if ((o.stage || o.status || "") === "cancelled") {
        const cf = customerCancelFields(o); // safe fields only; Admin-only note never on an invoice
        if (cf.cancelReason) payLines.push("Reason: " + cf.cancelReason);
        const rl = refundShortLabel(o); if (rl) payLines.push(rl);
      }
      if (isCod && !isX) payLines.push("Pay on delivery");
      else if (o.utr) payLines.push("UTR: " + o.utr);
      infoBox(305, 150, 246, 112, "PAYMENT", payLines);

      let y = tableHead(270);
      items.forEach((it, i) => {
        if (y + tableRowHeight(it) > 640) { doc.addPage(); frame(false); y = tableHead(96); }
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
      const isShot = validImageDataUrl(shotSrc, 250000);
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
/* ===== v10.8 security: order validation + customer cancel (before dispatch, server-side) ===== */
const ORDER_RATE = new Map(); // ip -> [timestamps] — order placement + customer cancel spam guard
function orderRateLimited(ip) {
  const now = Date.now(); const arr = (ORDER_RATE.get(ip) || []).filter((t) => now - t < 5 * 60 * 1000);
  if (arr.length >= 10) return true;
  arr.push(now); ORDER_RATE.set(ip, arr); return false;
}
function orderRetryInSec(ip) { return windowRetryInSec(ORDER_RATE.get(ip), 5 * 60 * 1000, 10); }
function paymentSettings() {
  // Admin-saved pay list is the truth. Before Admin ever saves, the shop's
  // own defaults apply: UPI + bank ON, COD + Razorpay OFF (same as frontend).
  // "wholesale" is the separate wholesale checkout, not a pay-list entry;
  // custom options are the c_* entries Admin adds to this list.
  const pay = serverSettings.data && serverSettings.data.pay;
  const map = new Map();
  if (Array.isArray(pay) && pay.length) {
    for (const m of pay) if (isPlainObject(m) && typeof m.id === "string") map.set(m.id, m.on === true);
    if (map.size) return map;
  }
  return new Map([["upi", true], ["bank", true], ["cod", false], ["razorpay", false]]);
}
function validateOrder(o) {
  const bad = (error, status) => ({ error, status: status || 400 });
  if (!ORDER_ID_RE.test(String(o.id || ""))) return bad("Order ID galat hai — page refresh karke dobara try karein");
  if (!Array.isArray(o.items) || o.items.length === 0) return bad("Cart khaali hai — order place nahi ho sakta");
  if (o.items.length > 50) return bad("Order bahut bada hai — 50 se zyada items ek order mein nahi ho sakte");
  if (o.tier !== undefined && !["", "customer", "wholesaler"].includes(o.tier)) return bad("Order galat hai");
  const c = isPlainObject(o.customer) ? o.customer : null;
  if (!c) return bad("Customer details chahiye");
  if (typeof c.name !== "string" || !c.name.trim() || c.name.trim().length > 120) return bad("Sahi naam likhiye");
  if (!/^\+?\d{10,15}$/.test(String(c.phone || "").replace(/[\s-]/g, ""))) return bad("Sahi mobile number likhiye");
  if (typeof c.email !== "string" || c.email.length > 200 || !EMAIL_RE.test(c.email.trim())) return bad("Sahi email likhiye");
  c.email = c.email.trim(); c.name = c.name.trim();
  if (!/^\d{6}$/.test(String(c.pin == null ? "" : c.pin).trim())) return bad("PIN code 6 digit ka hona chahiye");
  const loginId = c.loginId || o.loginId || "";
  if (typeof loginId !== "string" || (loginId && !LOGIN_ID_RE.test(loginId))) return bad("Login ID galat hai");
  const total = Number(o.total);
  if (!Number.isFinite(total) || total <= 0 || total > 100000000) return bad("Order total galat hai");
  // Money consistency — deliberately NOT a price recalculation. The server
  // has no catalogue (base items live in the HTML, Admin syncs overlays) and
  // the customer has already paid by UPI before submitting, so re-pricing
  // here would reject genuine paid orders when Admin edits a price
  // mid-checkout. What IS safe for every current flow is the arithmetic the
  // frontend itself always produces: subtotal = sum(price*qty);
  // total = subtotal - discount + delivery (Rs 1 rounding tolerance).
  // Residual risk, stated plainly: a consistently lowered line price still
  // passes, so the owner MUST verify amount + UTR by hand before confirming.
  const num = (v) => (typeof v === "number" && Number.isFinite(v)) ? v : NaN;
  const subtotal = num(o.subtotal), discount = num(o.discount), delivery = num(o.delivery);
  if (![subtotal, discount, delivery].every(Number.isFinite)) return bad("Order amount galat hai — page refresh karke dobara try karein");
  let lineSum = 0;
  for (const x of o.items) {
    if (!isPlainObject(x)) return bad("Order items galat hain");
    if (typeof x.name !== "string" || !x.name.trim() || x.name.length > 200) return bad("Order items galat hain");
    if (x.k !== undefined && (typeof x.k !== "string" || x.k.length > 80)) return bad("Order items galat hain");
    if (x.variant !== undefined && (typeof x.variant !== "string" || x.variant.length > 80)) return bad("Order items galat hain");
    const q = num(x.qty), pr = num(x.price);
    if (!Number.isInteger(q) || q < 1 || q > 999 || !Number.isFinite(pr) || pr < 0 || pr > 10000000) return bad("Order items galat hain");
    lineSum += pr * q;
  }
  if (subtotal <= 0 || discount < 0 || discount > subtotal || delivery < 0) return bad("Order amount galat hai");
  if (typeof c.address !== "string" || !c.address.trim() || c.address.length > 500) return bad("Sahi address likhiye");
  if (typeof c.city !== "string" || !c.city.trim() || c.city.length > 120) return bad("Sahi city likhiye");
  for (const f of ["state", "district"]) if (c[f] !== undefined && (typeof c[f] !== "string" || c[f].length > 120)) return bad("Address galat hai");
  if (Math.abs(lineSum - subtotal) > 1) return bad("Order amount items se match nahi karta — page refresh karke dobara try karein");
  if (Math.abs((subtotal - discount + delivery) - total) > 1) return bad("Order total match nahi karta — page refresh karke dobara try karein");
  const mid = typeof o.mid === "string" ? o.mid : "";
  if (!mid) return bad("Payment option chuniye");
  // No gateway is integrated, so a Razorpay claim can never be verified here.
  if (mid === "razorpay") return bad("Razorpay abhi live nahi hai — kripya UPI se pay karein");
  if (mid !== "wholesale") {
    const pay = paymentSettings();
    if (!pay.has(mid)) return bad("Ye payment option available nahi hai");
    if (!pay.get(mid)) return bad("Ye payment option abhi band hai — kripya doosra option chuniye");
  }
  if (o.tier === "wholesaler" && mid === "cod") return bad("Wholesale order par Cash on Delivery nahi hai — UPI proof zaroori hai");
  /* ---- Server-recomputed commerce rules (2026-12-17) ----
     The server still has no catalogue, so line prices stay client-reported
     (owner verifies amount + UTR by hand). What the server DOES know --
     Admin ship settings, wholesale minimum, coupons and bank details -- is
     now enforced here, with exactly the frontend formulas, so a crafted
     payload cannot zero the delivery, invent a coupon discount, order
     wholesale below the minimum, or pay into blank bank details.
     Delivery: wholesale free; otherwise the after-discount amount below
     ship.freeAbove pays ship.fee, and freeAbove itself (Rs 400 today) is
     FREE (>=, not >). A mismatch is rejected, never silently adjusted:
     the customer has already paid the shown total, so quietly changing
     the total would make the bill disagree with the payment. */
  const nkData = serverSettings.data || {};
  const nkWholesale = o.tier === "wholesaler" || mid === "wholesale";
  if (nkWholesale && !wholesaleEnabled())
    return bad("Wholesale abhi band hai — wholesale order nahi liya ja raha. Retail order kar sakte hain. Agar payment ho chuka hai to dobara payment na karein, Nai Kala se sampark karein.");
  const bundleBad = validateBundleOrderLines(o, nkWholesale);
  if (bundleBad) return bad(bundleBad);
  const nkShip = isPlainObject(nkData.ship) ? nkData.ship : {};
  const nkFee = nkShip.fee == null ? 80 : Math.max(0, Number(nkShip.fee) || 0);
  const nkFreeAbove = nkShip.freeAbove == null ? 400 : Math.max(1, Number(nkShip.freeAbove) || 400);
  const nkPayable = subtotal - discount;
  if (nkPayable <= 0) return bad("Order amount galat hai");
  const nkExpectedDelivery = nkWholesale ? 0 : (nkPayable < nkFreeAbove ? nkFee : 0);
  if (delivery !== nkExpectedDelivery)
    return bad("Delivery charge match nahi karta — page refresh karke dobara try karein. Agar payment ho chuka hai to dobara payment na karein, Nai Kala se sampark karein.");
  if (nkWholesale) {
    const nkWh = isPlainObject(nkData.wh) ? nkData.wh : {};
    const nkMoq = Math.max(1, Math.floor(Number(nkWh.moq)) || 10); // Admin setting; 10 when unset (today)
    if (o.items.some((x) => Number(x.qty) < nkMoq))
      return bad("Wholesale me har item par minimum " + nkMoq + " pcs chahiye");
  }
  if (discount > 0) {
    /* The discount field is only ever a legacy settings coupon (sale prices
       ride in the line prices). It must name a real Admin coupon and equal
       that coupon's amount on this subtotal. */
    const nkCode = String(o.couponCode || "").trim().toUpperCase();
    const nkCoupon = (Array.isArray(nkData.coupons) ? nkData.coupons : [])
      .find((x) => isPlainObject(x) && String(x.code || "").trim().toUpperCase() === nkCode && nkCode);
    if (!nkCoupon) return bad("Coupon sahi nahi hai — page refresh karke dobara try karein");
    const nkExpectedDiscount = subtotal - Math.round(subtotal * (100 - (Number(nkCoupon.pct) || 0)) / 100);
    if (Math.abs(discount - nkExpectedDiscount) > 1) return bad("Coupon discount match nahi karta — page refresh karke dobara try karein");
  }
  if (mid === "bank") {
    const nkBank = isPlainObject(nkData.bank) ? nkData.bank : {};
    if (!String(nkBank.holder || "").trim() || !String(nkBank.acc || "").trim() || !String(nkBank.ifsc || "").trim())
      return bad("Bank transfer abhi available nahi hai — kripya UPI se pay karein");
  }
  const utr = String(o.utr || "").trim();
  if (mid === "cod") {
    o.shot = ""; o.utr = ""; // COD carries no proof; never store stray data
  } else {
    // Every non-COD method needs a real png/jpeg/webp screenshot.
    // UPI/bank/wholesale: mandatory 12-digit UTR. Admin custom c_* methods:
    // a reference of 6-30 letters/digits (not necessarily 12 digits).
    if (mid.startsWith("c_")) { if (!/^[A-Za-z0-9]{6,30}$/.test(utr)) return bad("Sahi UTR / Reference likhiye"); }
    else if (!/^\d{12}$/.test(utr)) return bad("12 digit ka UTR likhiye");
    if (!validImageDataUrl(o.shot, 250000)) return bad("Payment screenshot sahi image (PNG/JPG/WebP) hona chahiye");
    o.utr = utr;
  }
  if (o.utr) {
    const dup = serverOrders.find((x) => x.utr && x.utr === o.utr && x.id !== o.id);
    if (dup) return { error: "Ye UTR pehle se use ho chuka hai — dobara check karein", status: 409, duplicateUtr: true };
  }
  return null;
}
async function cancelCustomerOrderApi(req, body) {
  if (orderRateLimited(clientIp(req))) return { status: 429, body: { ok: false, retryInSec: orderRetryInSec(clientIp(req)), error: "Bahut saari koshishein — thoda ruk kar dobara try karein" } };
  const id = cleanStr(body && body.id, 40);
  const loginId = cleanStr(body && body.loginId, 24);
  const rec = serverOrders.find((x) => x.id === id);
  if (!rec) return { status: 404, body: { ok: false, error: "Order nahi mila" } };
  if (rec.customerId) {
    const a = customerAuth(req); // a login ID alone can never cancel a linked order
    if (!a || a.customer.id !== rec.customerId) return { status: 403, body: { ok: false, error: "Ye order aapka nahi hai" } };
  } else if (!rec.customer || !rec.customer.loginId || rec.customer.loginId !== loginId) return { status: 403, body: { ok: false, error: "Ye order aapka nahi hai" } };
  if (rec.stage === "cancelled") return { status: 409, body: { ok: false, errorCode: "already_cancelled", error: "Order pehle se cancelled hai", ...cancelResponseFields(rec) } };
  if (["dispatched", "delivered"].includes(rec.stage)) return { status: 409, body: { ok: false, errorCode: "already_dispatched", error: rec.stage === "delivered" ? "Order deliver ho chuka hai — ab cancel nahi ho sakta" : "Order dispatch ho chuka hai — ab cancel nahi ho sakta" } };
  if (!CANCELLABLE.has(rec.stage)) return { status: 409, body: { ok: false, errorCode: "not_cancellable", error: "Ye order ab cancel nahi ho sakta" } };
  const v = validateCancelReason(body, CUSTOMER_CANCEL_REASONS);
  if (v.error) return { status: 400, body: { ok: false, error: v.error } };
  applyCancellation(rec, "customer", v);
  try { revokeCredit(rec); } catch (e) { console.error("[order " + rec.id + "] credit revoke failed:", e.message); }
  try { stockRestoreForOrder(rec); } catch (e) { console.error("[order " + rec.id + "] stock restore failed:", e.message); }
  persistOrders();
  auditEvent("order-cancel", "Order " + cleanStr(rec.id, 40) + " — stage cancelled (customer)", { client: "customer", device: deviceFromUA(req.headers["user-agent"]), ip: clientIp(req) });
  try { const c = rec.customer || {}; if (c.email && EMAIL_RE.test(c.email)) { const NL = String.fromCharCode(10); await sendMail(c.email, `Nai Kala — Order Cancellation Notice (Order ID: ${rec.id})`, ["Namaste " + (cleanStr(c.name, 80) || "customer") + ",", "", "Aapke kehne par aapka Nai Kala order cancel kar diya gaya hai.", "", "Order ID: " + rec.id, "Status: Cancelled", "Reason: " + rec.cancelReason, "", refundMailLine(rec), "", BILL_CONTACT, "— Nai Kala"].join(NL), false); } } catch (e) { console.error("[order " + rec.id + "] customer cancel mail failed:", e.message); }
  try { let pa = []; try { const pb = await makeInvoicePDF(rec); if (pb && pb.length > 500) pa = [{ filename: safeInvoiceFilename(rec.id), content: pb.toString("base64") }]; } catch (_) {} await notifyAdminStage(rec, "cancelled", pa); } catch (_) {}
  return { status: 200, body: { ok: true, id: rec.id, ...cancelResponseFields(rec) } };
}
/* ---------- stock: Admin-set quantities, auto-decrement on order, restore on cancel ---------- */
function stockKeyFromCartKey(k) {
  if (!k || typeof k !== "string") return null;
  const p = k.split("|");
  if (p.length !== 3) return null; // gift add-on keys (s|gift|...) and others are skipped
  if (!/^\d+$/.test(p[1]) || !/^\d+$/.test(p[2])) return null;
  return p[1] + "-" + p[2];
}
function stockKeyForItem(x) {
  // Contract: customer sends item.skey ("ci-j" marbles, "sec|ci-j" others).
  // A valid skey wins; otherwise derive the old way from the cart key.
  if (x && x.skey === "") return null; // gift-box lines send skey:"" — no stock movement
  if (x && typeof x.skey === "string" && STOCK_KEY_RE.test(x.skey)) return x.skey;
  return stockKeyFromCartKey(x && x.k);
}
function aggregateStockLines(items) {
  // Duplicate lines for one product are summed BEFORE any check, so splitting
  // a quantity across lines can never slip past the available stock.
  const map = new Map();
  for (const x of (Array.isArray(items) ? items : [])) {
    const sk = stockKeyForItem(x);
    if (!sk) continue;
    const cur = map.get(sk) || { qty: 0, name: cleanStr(x.name, 60) };
    cur.qty += Math.max(1, Math.floor(Number(x.qty) || 1));
    map.set(sk, cur);
  }
  return map;
}
function stockCheckForOrder(o) {
  const st = (serverSettings.data && serverSettings.data.stock) || {};
  for (const [sk, line] of aggregateStockLines(o.items)) {
    const avail = st[sk];
    if (avail == null) continue; // no entry = unlimited
    if (line.qty > Math.floor(Number(avail) || 0)) return "Out of Stock — " + line.name + " abhi available nahi hai";
  }
  return null;
}
function stockDecrementForOrder(o) {
  const st = (serverSettings.data || {}).stock;
  if (!st || typeof st !== "object") return;
  let changed = false;
  for (const [sk, line] of aggregateStockLines(o.items)) {
    if (st[sk] == null) continue;
    st[sk] = Math.max(0, Math.floor(Number(st[sk]) || 0) - line.qty);
    changed = true;
  }
  if (changed) { serverSettings.updatedAt = Date.now(); persistSettings(); }
}
function stockRestoreForOrder(rec) {
  if (!rec || rec.stockRestored) return;
  const st = (serverSettings.data || {}).stock;
  if (!st || typeof st !== "object") return;
  let changed = false;
  for (const [sk, line] of aggregateStockLines(rec.items)) {
    if (st[sk] == null) continue; // entry deleted by Admin = back to unlimited, nothing to restore
    st[sk] = Math.max(0, Math.floor(Number(st[sk]) || 0)) + line.qty;
    changed = true;
  }
  if (changed) { serverSettings.updatedAt = Date.now(); persistSettings(); }
  rec.stockRestored = true;
}
async function handleOrder(body, req) {
  const o = (body && body.order && typeof body.order === "object") ? body.order : {};
  if (!o || !o.id) return { status: 400, body: { ok: false, error: "Order ID missing" } };
  if (req && orderRateLimited(clientIp(req))) return { status: 429, body: { ok: false, retryInSec: orderRetryInSec(clientIp(req)), error: "Bahut saare orders — thoda ruk kar dobara try karein" } };
  const bad = validateOrder(o);
  if (bad) return { status: bad.status || 400, body: { ok: false, error: bad.error, duplicateUtr: !!bad.duplicateUtr } };
  // Stage is server-owned: a new order is always "placed", whatever the
  // client sent. Only Admin confirm/cancel (or customer cancel before dispatch)
  // may move it, so no client can submit itself as confirmed/Paid.
  o.stage = "placed"; delete o.verified; delete o.status; delete o.cancelledBy;
  for (const k of ["cancelReasonCode", "cancelReason", "cancelNote", "cancelledAt", "stageBeforeCancel", "refundStatus", "refundAmount", "refundReference", "refundSentAt"]) delete o[k];
  const stockBad = stockCheckForOrder(o);
  if (stockBad) return { status: 400, body: { ok: false, error: stockBad } };
  // An expired/invalid customer token never loses an already-paid order:
  // it is accepted unlinked and the response says accountLinked:false.
  const linked = req && o.tier !== "wholesaler" && o.mid !== "wholesale" ? customerAuth(req) : null; // wholesale stays its own local flow
  if (!(await storeOrder(o, linked ? linked.customer : null))) return { status: 409, body: { ok: false, error: "Ye order pehle se place ho chuka hai", duplicate: true } };
  bumpCount("order", "direct").catch(() => {}); // asli order ginti (fire-and-forget)
  try { stockDecrementForOrder(o); } catch (e) { console.error("[order " + cleanStr(o.id, 40) + "] stock decrement failed:", e.message); }
  // Client invoiceHtml/customerInvoiceHtml ignored entirely: server text + server PDF only.
  const lines = [];
  lines.push("Nai Kala — New Order " + cleanStr(o.id, 40));
  lines.push("Total: " + String(Number(o.total) || 0));
  lines.push("Payment: " + billMethodLabel(o));
  lines.push("Status: " + billStatusLabel(o));
  if (o.utr) lines.push("UTR: " + cleanStr(o.utr, 40));
  lines.push("");
  (Array.isArray(o.items) ? o.items : []).slice(0, 50).forEach((x) => {
    const q = Math.max(1, Number(x.qty) || 1), p = Number(x.price) || 0;
    lines.push(`- ${cleanStr(x.name, 120)} x${q} @ ${p} = ${p * q}`);
    for (const pl of bundlePackingLines(x)) lines.push(pl);
  });
  lines.push("Subtotal: " + String(Number(o.subtotal != null ? o.subtotal : o.total) || 0));
  if (Number(o.discount) > 0) lines.push("Discount: -" + String(Number(o.discount) || 0));
  lines.push("Delivery: " + (Number(o.delivery) > 0 ? String(Number(o.delivery) || 0) : "FREE"));
  lines.push("");
  const c = (o.customer && typeof o.customer === "object") ? o.customer : {};
  lines.push(`Customer: ${cleanStr(c.name, 80)} · ${cleanStr(c.phone, 20)} · ${cleanStr(c.email, 200)}`);
  lines.push(`Address: ${cleanStr(c.address, 300)}, ${cleanStr(c.city, 80)} ${cleanStr(c.pin, 10)}`);
  lines.push(`Date: ${cleanStr(o.date, 40) || new Date().toISOString()}`);
  lines.push(BILL_CONTACT);
  let viaAdmin = null, viaCustomer = null;
  const NL = String.fromCharCode(10);
  let pdfAtt = [];
  try {
    const pdfBuf = await makeInvoicePDF(o);
    if (pdfBuf && pdfBuf.length > 500) pdfAtt = [{ filename: safeInvoiceFilename(o.id), content: pdfBuf.toString("base64") }];
  } catch (e) { console.error(`[order ${cleanStr(o.id, 40)}] invoice pdf failed:`, e.message); }
  try {
    viaAdmin = adminConfigured() ? await sendMail(ADMIN_EMAIL, `New order ${cleanStr(o.id, 40)}`, lines.join(NL), true, "", pdfAtt) : null;
    console.log(`[order ${cleanStr(o.id, 40)}] mail via ${viaAdmin}`);
  } catch (e) {
    console.error(`[order ${cleanStr(o.id, 40)}] mail failed:`, e.message);
  }
  if (c.email && EMAIL_RE.test(c.email)) {
    const clines = [];
    clines.push("Namaste " + (cleanStr(c.name, 80) || "customer") + ",");
    clines.push("");
    clines.push(billIsCod(o) ? "Aapka order " + cleanStr(o.id, 40) + " humein mil gaya hai — payment delivery par dena hai (Due on delivery)." : "Aapka order " + cleanStr(o.id, 40) + " humein mil gaya hai — payment verify hone ke baad order confirm hoga aur aapko mail aayegi.");
    clines.push("Total: " + String(Number(o.total) || 0));
    clines.push("Payment: " + billMethodLabel(o));
    clines.push("Status: " + billStatusLabel(o));
    if (o.utr) clines.push("UTR: " + cleanStr(o.utr, 40));
    clines.push("");
    (Array.isArray(o.items) ? o.items : []).slice(0, 50).forEach((x) => { const q = Math.max(1, Number(x.qty) || 1), p = Number(x.price) || 0; clines.push("- " + cleanStr(x.name, 120) + " x" + q + " = Rs. " + (p * q)); for (const pl of bundlePackingLines(x)) clines.push(pl); });
    clines.push("Subtotal: Rs. " + (Number(o.subtotal != null ? o.subtotal : o.total) || 0));
    if (Number(o.discount) > 0) clines.push("Discount: -Rs. " + (Number(o.discount) || 0));
    clines.push("Delivery: " + (Number(o.delivery) > 0 ? "Rs. " + (Number(o.delivery) || 0) : "FREE"));
    clines.push("");
    clines.push("Deliver to: " + cleanStr(c.address, 300) + ", " + cleanStr(c.city, 80) + " " + cleanStr(c.pin, 10));
    clines.push("Aapka invoice is mail ke saath hai. Track Order ke liye site par apna Order ID use karein.");
    clines.push("");
    clines.push(BILL_CONTACT);
    clines.push("");
    clines.push("Dhanyavaad,");
    clines.push("Nai Kala");
    try {
      viaCustomer = await sendMail(c.email, `Nai Kala — Order ${cleanStr(o.id, 40)} Received`, clines.join(NL), false, "", pdfAtt);
      console.log(`[order ${cleanStr(o.id, 40)}] customer mail via ${viaCustomer}`);
    } catch (e) {
      console.error(`[order ${cleanStr(o.id, 40)}] customer mail failed:`, e.message);
    }
  }
  return { status: 200, body: { ok: true, id: cleanStr(o.id, 40), accountLinked: !!linked, mail: { admin: viaAdmin, customer: viaCustomer } } };
}

/* ---------- credits / loyalty: per owner-confirmed order, credits = max(0, floor(total/100) - 3) — Rs 400-499 = 1, 500-599 = 2, 600-699 = 3, ... ; target 30 = FREE Taj Mahal (3 inch) ---------- */
const CREDITS_FILE = path.join(__dirname, "data", "credits.json");
const CREDIT_MIN_TOTAL = 400, CREDIT_TARGET = 30;
let credits = {};
try { const raw = fs.readFileSync(CREDITS_FILE, "utf8"); const obj = JSON.parse(raw); if (obj && typeof obj === "object") credits = obj; } catch (_) {}
function persistCredits() { try { fs.mkdirSync(path.dirname(CREDITS_FILE), { recursive: true }); fs.writeFileSync(CREDITS_FILE, JSON.stringify(credits)); } catch (e) { console.error("credits persist failed:", e.message); } redisSet(NK_REDIS.credits, JSON.stringify(credits)); }
function creditKey(id) { const t = String(id || "").trim(); return LOGIN_ID_RE.test(t) ? t : ""; }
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
  rec.creditEarned = earned; persistOrders();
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
  if (!adminConfigured()) return;
  const NL = String.fromCharCode(10);
  const text = ["Nai Kala — Credit pura ho gaya! (FREE Taj Mahal 3 inch gift pending)", "", "Customer: " + (r.name || "") + " (" + loginId + ")" + (r.username ? " @" + r.username : ""), "Phone: " + (r.phone || ""), "Email: " + (r.email || ""), "Credits: " + String(Number(r.credits) || 0) + "/30", "", "Is customer ke 30 credits pure ho gaye hain — inhe FREE Taj Mahal (3 inch) gift dena hai.", "Admin panel (Credits tab) me jaakar 'Gift diya' dabayein jab gift de dein.", "", "Order: " + (orderId || "")].join(NL);
  try { const via = await sendMail(ADMIN_EMAIL, "Nai Kala — Credit pura! " + (r.name || loginId) + " — FREE Taj Mahal (3 inch) gift pending", text, true); console.log("[credits " + loginId + "] 30/30 gift mail via " + via); } catch (e) { console.error("[credits " + loginId + "] gift mail failed:", e.message); }
}
function revokeCredit(rec) {
  // Admin cancel after confirm takes the order's credits back — but never
  // below zero, and never silently un-gifts: if a gift is already pending or
  // the credits were already consumed by a given gift, flag it for the owner
  // (creditFlag, visible in the Admin credits list) instead of guessing.
  if (!rec || !rec.credited || rec.creditRevoked) return;
  const loginId = creditKey((rec.customer || {}).loginId);
  const r = loginId && credits[loginId];
  rec.creditRevoked = true;
  if (!r) return;
  const earned = Number.isFinite(Number(rec.creditEarned)) && rec.creditEarned != null ? Number(rec.creditEarned) : Math.max(0, Math.floor(Number(rec.total) / 100) - 3);
  const ids = Array.isArray(r.creditedOrderIds) ? r.creditedOrderIds : [];
  if (r.giftPending || !ids.includes(rec.id)) {
    r.creditFlag = "Cancelled order " + rec.id + " ke " + earned + " credits gift mein ja chuke the — khud check karein";
  } else {
    const before = Math.max(0, Number(r.credits) || 0);
    r.credits = Math.max(0, before - earned);
    r.creditedOrderIds = ids.filter((x) => x !== rec.id);
    if (before < earned) r.creditFlag = "Cancelled order " + rec.id + " ke poore credits wapas nahi hue — khud check karein";
  }
  r.updatedAt = Date.now();
  persistCredits();
}
function getCreditsApi(req, url) {
  const loginId = creditKey(url.searchParams.get("loginId"));
  const email = String(url.searchParams.get("email") || "").trim().toLowerCase().slice(0, 200);
  // GET never mutates: no username (or anything else) is written here.
  if (!loginId) return { status: 400, body: { ok: false, error: "Login ID chahiye" } };
  const rec = credits[loginId];
  if (rec) {
    if (rec.email && rec.email !== email) return { status: 403, body: { ok: false, error: "Ye credits aapke nahi hain" } };
    // Privacy: frontend uses only loginId/credits/giftPending — no name/username.
    return { status: 200, body: { ok: true, loginId, credits: Number(rec.credits) || 0, giftPending: !!rec.giftPending, giftsGiven: Number(rec.giftsGiven) || 0, target: CREDIT_TARGET, minTotal: CREDIT_MIN_TOTAL } };
  }
  const ord = serverOrders.find((x) => x.customer && x.customer.loginId === loginId);
  if (ord && ord.customer.email && String(ord.customer.email).toLowerCase() !== email) return { status: 403, body: { ok: false, error: "Ye credits aapke nahi hain" } };
  return { status: 200, body: { ok: true, loginId, credits: 0, giftPending: false, giftsGiven: 0, target: CREDIT_TARGET, minTotal: CREDIT_MIN_TOTAL } };
}
function listCreditsApi(req) {
  if (!requireAdmin(req)) return { status: 401, body: { ok: false, error: "Admin login dobara karein" } };
  const list = Object.values(credits).map((r) => ({ loginId: r.loginId, name: r.name || "", username: r.username || "", email: r.email || "", phone: r.phone || "", credits: Number(r.credits) || 0, giftPending: !!r.giftPending, giftsGiven: Number(r.giftsGiven) || 0, creditFlag: r.creditFlag || "", updatedAt: r.updatedAt || 0 }));
  list.sort((a, b) => (b.giftPending - a.giftPending) || (b.credits - a.credits));
  return { status: 200, body: { ok: true, credits: list, target: CREDIT_TARGET, minTotal: CREDIT_MIN_TOTAL } };
}
async function giftGivenApi(req, body) {
  const a = adminSession(req, true);
  if (!a) return { status: 401, body: { ok: false, error: "Admin login dobara karein" } };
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
  auditEvent("credits-gift-given", "Credits gift diya gaya (login " + loginId + ")", sessionActor(a.session, req)); // internal login ID only, no name/phone/email
  return { status: 200, body: { ok: true, loginId, credits: rec.credits, giftsGiven: rec.giftsGiven, giftPending: rec.giftPending } };
}

/* ---------- Admin full control: media + reviews + sections + Razorpay prep
   (2026-12-15, LOCAL package; nothing here enables a live account by itself)

   STORAGE HONESTY. Render's local disk is ephemeral and settings/orders are
   single Upstash values, so gallery photos are NEVER stuffed into settings:
   each compressed photo is its own record (Upstash "nk:media:<id>", or
   data/media/<id> locally) with a metadata-only index ("nk:media-index").
   Caps: 450 KB per photo after client compression, 10 photos per product,
   10 posters, 3 videos per product, 1000 index entries. Base64 inflates a
   photo by about a third in Redis, so the real photo ceiling is whatever
   the owner's Upstash plan allows (free-tier limits change; this code does
   not promise a count) — a failed Redis write fails the upload closed
   instead of pretending the photo is durable. Video bytes are never stored
   in Redis or on Render disk: either an HTTPS video URL, or a signed
   server-side Cloudinary upload when CLOUDINARY_* env is configured.
   Reviews are one capped durable value ("nk:reviews", 2000). */
const MEDIA_INDEX_FILE = path.join(__dirname, "data", "media-index.json");
const MEDIA_DIR = path.join(__dirname, "data", "media");
const REVIEWS_FILE = path.join(__dirname, "data", "reviews.json");
const MEDIA_ID_RE = /^[a-f0-9]{32}$/;
const PHOTO_MAX_BYTES = 450 * 1024, PHOTOS_PER_PRODUCT = 10, POSTER_CAP = 10;
const VIDEOS_PER_PRODUCT = 3, MEDIA_INDEX_CAP = 1000, REVIEWS_CAP = 2000;
const VIDEO_MAX_BYTES = 15 * 1024 * 1024;
const KNOWN_SECTIONS = ["marbles", "footwear", "merchandise", "chitra", "bandhu-ai", "wholesale", "nai-ai", "gift"];
// Canonical product key = the site's stock key: marbles "ci-j" (e.g. "0-3"),
// every other section "sec|ci-j" (e.g. "footwear|0-1"). Added Admin items
// (madd/extra/newSecs) render as ordinary category items, so they have the
// same keys. The cart key form "sec|ci|j" is accepted and normalised.
function canonicalProductKey(v) {
  const t = typeof v === "string" ? v.trim() : "";
  let m = /^(\d{1,3})-(\d{1,3})$/.exec(t);
  if (m) return m[1] + "-" + m[2];
  m = /^([A-Za-z0-9_-]{1,40})\|(\d{1,3})-(\d{1,3})$/.exec(t);
  if (m) return m[1] === "marbles" ? m[2] + "-" + m[3] : m[1] + "|" + m[2] + "-" + m[3];
  m = /^([A-Za-z0-9_-]{1,40})\|(\d{1,3})\|(\d{1,3})$/.exec(t);
  if (m) return m[1] === "marbles" ? m[2] + "-" + m[3] : m[1] + "|" + m[2] + "-" + m[3];
  return "";
}
function stripControls(v, max) {
  return String(typeof v === "string" ? v : "").split("").filter((c) => {
    const n = c.charCodeAt(0); return n === 10 || (n >= 32 && n !== 127);
  }).join("").trim().slice(0, max);
}
function safePosterLink(v) {
  const t = typeof v === "string" ? v.trim().slice(0, 500) : "";
  if (/^#\/[A-Za-z0-9/_-]*$/.test(t)) return t; // internal hash route only
  return httpsUrlOrBlank(t);
}
function safeVideoUrl(v) {
  const t = typeof v === "string" ? v.trim() : "";
  if (!t || t.length > 500 || /[\s"'<>]/.test(t)) return "";
  try { const u = new URL(t); return (u.protocol === "https:" && !u.username && !u.password) ? t : ""; } catch (_) { return ""; }
}
function epochMsOrNull(v) {
  if (v === null || v === undefined || v === "") return null;
  const n = typeof v === "number" ? v : (typeof v === "string" ? Date.parse(v) : NaN);
  return Number.isFinite(n) && n > 0 && n < 4102444800000 ? Math.floor(n) : undefined; // undefined = invalid
}
function cleanMediaEntry(m) {
  if (!isPlainObject(m) || !MEDIA_ID_RE.test(String(m.id || ""))) return null;
  if (!["photo", "poster", "video-url", "video"].includes(m.kind)) return null;
  const productKey = m.kind === "poster" ? "" : canonicalProductKey(m.productKey);
  if (m.kind !== "poster" && !productKey) return null;
  const e = { id: m.id, kind: m.kind, productKey, visible: m.visible === true,
    order: Math.min(999, Math.max(0, Math.floor(Number(m.order) || 0))),
    main: m.main === true && m.kind === "photo", title: stripControls(m.title, 160),
    mime: ["image/png", "image/jpeg", "image/webp"].includes(m.mime) ? m.mime : "",
    bytes: Math.min(VIDEO_MAX_BYTES, Math.max(0, Math.floor(Number(m.bytes) || 0))),
    url: (m.kind === "video-url" || m.kind === "video") ? safeVideoUrl(m.url) : "",
    link: m.kind === "poster" ? safePosterLink(m.link) : "",
    startsAt: m.kind === "poster" ? (epochMsOrNull(m.startsAt) || null) : null,
    endsAt: m.kind === "poster" ? (epochMsOrNull(m.endsAt) || null) : null,
    publicId: m.kind === "video" ? cleanStr(m.publicId, 200) : "",
    createdAt: Number.isFinite(Number(m.createdAt)) ? Number(m.createdAt) : 0 };
  if ((m.kind === "photo" || m.kind === "poster") && !e.mime) return null;
  if ((m.kind === "video-url" || m.kind === "video") && !e.url) return null;
  return e;
}
let mediaIndex = [];
try { const a = JSON.parse(fs.readFileSync(MEDIA_INDEX_FILE, "utf8")); if (Array.isArray(a)) mediaIndex = a.map(cleanMediaEntry).filter(Boolean).slice(0, MEDIA_INDEX_CAP); } catch (_) {}
async function persistMediaIndex() {
  try { fs.mkdirSync(path.dirname(MEDIA_INDEX_FILE), { recursive: true }); fs.writeFileSync(MEDIA_INDEX_FILE, JSON.stringify(mediaIndex)); }
  catch (e) { console.error("media index persist failed:", e.message); }
  if (redisOn) return redisSet(NK_REDIS.mediaIndex, JSON.stringify(mediaIndex));
  return true;
}
function mediaPublicView(m) {
  const v = { id: m.id, kind: m.kind, productKey: m.productKey, visible: m.visible, order: m.order,
    main: m.main, title: m.title, mime: m.mime, bytes: m.bytes, createdAt: m.createdAt };
  if (m.kind === "photo" || m.kind === "poster") v.src = "/api/media/" + m.id;
  if (m.kind === "video-url" || m.kind === "video") v.url = m.url;
  if (m.kind === "poster") { v.link = m.link; v.startsAt = m.startsAt; v.endsAt = m.endsAt; }
  return v; // never base64, never Cloudinary publicId
}
function posterInWindow(m, n) { return m.kind !== "poster" || ((!m.startsAt || n >= m.startsAt) && (!m.endsAt || n <= m.endsAt)); }
const mediaHits = new Map(), mediaListHits = new Map();
function mediaWriteLimited(a) { return hitsLimited(mediaHits, a.session.id, 120, 60 * 60_000); }
const tooMany = (retryInSec) => ({ status: 429, body: { ok: false, retryInSec: Math.max(1, Math.ceil(Number(retryInSec) || 60)), error: "Thoda ruk kar dobara try karein." } });
function decodePhotoDataUrl(v) {
  // Reuses the strict magic-byte validator (PNG/JPEG/WebP only; SVG/HTML and
  // mislabelled data fail), then enforces the real byte cap.
  if (!validImageDataUrl(v, 700000)) return null;
  const m = /^data:image\/(png|jpeg|webp);base64,([A-Za-z0-9+/]+={0,2})$/.exec(v);
  const buf = Buffer.from(m[2], "base64");
  if (!buf.length || buf.length > PHOTO_MAX_BYTES) return { oversize: buf.length > PHOTO_MAX_BYTES };
  return { mime: "image/" + m[1], buf, b64: m[2] };
}
async function storePhotoBytes(id, photo) {
  try { fs.mkdirSync(MEDIA_DIR, { recursive: true }); fs.writeFileSync(path.join(MEDIA_DIR, id), photo.buf); } catch (_) {}
  if (redisOn) return redisSet("nk:media:" + id, JSON.stringify({ mime: photo.mime, data: photo.b64 }));
  return fs.existsSync(path.join(MEDIA_DIR, id));
}
async function loadPhotoBytes(m) {
  try { const b = fs.readFileSync(path.join(MEDIA_DIR, m.id)); if (b.length) return b; } catch (_) {}
  if (!redisOn) return null;
  const raw = await redisGet("nk:media:" + m.id);
  if (typeof raw !== "string") return null;
  try { const o = JSON.parse(raw); const b = Buffer.from(String(o.data || ""), "base64"); return b.length && b.length <= PHOTO_MAX_BYTES ? b : null; } catch (_) { return null; }
}
function unsetOtherMains(productKey, keepId) { for (const m of mediaIndex) if (m.kind === "photo" && m.productKey === productKey && m.id !== keepId) m.main = false; }
async function addMediaEntry(req, a, entry, auditType, summary) {
  if (mediaIndex.length >= MEDIA_INDEX_CAP) return { status: 409, body: { ok: false, error: "Media ki seema poori ho gayi hai — kuch purana delete karein." } };
  mediaIndex.push(entry);
  if (entry.main) unsetOtherMains(entry.productKey, entry.id);
  if (!(await persistMediaIndex())) { mediaIndex = mediaIndex.filter((m) => m.id !== entry.id); return { status: 503, body: { ok: false, error: "Durable storage abhi available nahi hai — baad mein dobara try karein." } }; }
  auditEvent(auditType, summary, sessionActor(a.session, req));
  return { status: 200, body: { ok: true, media: mediaPublicView(entry) } };
}
async function mediaPhotoApi(req, body, kind) {
  const a = adminSession(req, true); if (!a) return admin401();
  if (mediaWriteLimited(a)) return tooMany(hitsRetryInSec(mediaHits, a.session.id, 120, 60 * 60_000));
  const productKey = kind === "poster" ? "" : canonicalProductKey(body && body.productKey);
  if (kind !== "poster" && !productKey) return { status: 400, body: { ok: false, error: "Product key galat hai" } };
  if (kind === "photo" && mediaIndex.filter((m) => m.kind === "photo" && m.productKey === productKey).length >= PHOTOS_PER_PRODUCT)
    return { status: 409, body: { ok: false, error: "Is product ki " + PHOTOS_PER_PRODUCT + " photos poori ho gayi hain" } };
  if (kind === "poster" && mediaIndex.filter((m) => m.kind === "poster").length >= POSTER_CAP)
    return { status: 409, body: { ok: false, error: "Poster ki seema poori ho gayi hai" } };
  const photo = decodePhotoDataUrl(body && body.dataUrl);
  if (!photo) return { status: 400, body: { ok: false, error: "Photo sahi PNG/JPG/WebP image honi chahiye" } };
  if (photo.oversize) return { status: 413, body: { ok: false, error: "Photo bahut badi hai — compress karke 450 KB ke andar bhejein" } };
  const startsAt = epochMsOrNull(body && body.startsAt), endsAt = epochMsOrNull(body && body.endsAt);
  if (kind === "poster" && (startsAt === undefined || endsAt === undefined || (startsAt && endsAt && endsAt < startsAt)))
    return { status: 400, body: { ok: false, error: "Poster ki tareekh galat hai" } };
  if (kind === "poster" && body && body.link && !safePosterLink(body.link))
    return { status: 400, body: { ok: false, error: "Poster link https ya site ke andar ka #/ route hona chahiye" } };
  const id = crypto.randomBytes(16).toString("hex");
  if (!(await storePhotoBytes(id, photo))) return { status: 503, body: { ok: false, error: "Durable storage abhi available nahi hai — baad mein dobara try karein." } };
  const entry = cleanMediaEntry({ id, kind, productKey, visible: !(body && body.visible === false),
    order: body && body.order, main: !!(body && body.main), title: body && body.title,
    mime: photo.mime, bytes: photo.buf.length, link: body && body.link, startsAt, endsAt, createdAt: Date.now() });
  return addMediaEntry(req, a, entry, kind === "poster" ? "media-poster-add" : "media-photo-add",
    kind === "poster" ? "Sale poster add hua" : "Product photo add hui (" + productKey + ")");
}
async function mediaVideoUrlApi(req, body) {
  const a = adminSession(req, true); if (!a) return admin401();
  if (mediaWriteLimited(a)) return tooMany(hitsRetryInSec(mediaHits, a.session.id, 120, 60 * 60_000));
  const productKey = canonicalProductKey(body && body.productKey);
  const url = safeVideoUrl(body && body.url);
  if (!productKey) return { status: 400, body: { ok: false, error: "Product key galat hai" } };
  if (!url) return { status: 400, body: { ok: false, error: "Video link https:// se shuru hona chahiye" } };
  if (mediaIndex.filter((m) => (m.kind === "video-url" || m.kind === "video") && m.productKey === productKey).length >= VIDEOS_PER_PRODUCT)
    return { status: 409, body: { ok: false, error: "Is product ke video poore ho gaye hain" } };
  const entry = cleanMediaEntry({ id: crypto.randomBytes(16).toString("hex"), kind: "video-url", productKey,
    visible: !(body && body.visible === false), order: body && body.order, title: body && body.title, url, createdAt: Date.now() });
  return addMediaEntry(req, a, entry, "media-video-add", "Product video link add hua (" + productKey + ")");
}
/* Real video upload: only with durable Cloudinary storage configured in
   Render Environment (CLOUDINARY_CLOUD_NAME / CLOUDINARY_API_KEY /
   CLOUDINARY_API_SECRET). Signed server-side; the secret never reaches the
   client, logs or audit. Unconfigured = clear setup-required, no fake save. */
const CLOUDINARY_CLOUD = String(process.env.CLOUDINARY_CLOUD_NAME || "").trim();
const CLOUDINARY_KEY = String(process.env.CLOUDINARY_API_KEY || "").trim();
const CLOUDINARY_SECRET = String(process.env.CLOUDINARY_API_SECRET || "").trim();
function cloudinaryConfigured() { return /^[A-Za-z0-9_-]{1,60}$/.test(CLOUDINARY_CLOUD) && !!CLOUDINARY_KEY && !!CLOUDINARY_SECRET; }
function cloudinaryBase() {
  if (NK_DEV_MAIL) { // isolated tests: loopback mock only, same rule as reCAPTCHA
    try { const u = new URL(String(process.env.NK_TEST_CLOUDINARY_URL || ""));
      if (u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "::1")) return u.toString().replace(/\/$/, ""); } catch (_) {}
  }
  return "https://api.cloudinary.com/v1_1/" + CLOUDINARY_CLOUD;
}
function cloudinarySign(params) {
  const s = Object.keys(params).sort().map((k) => k + "=" + params[k]).join("&");
  return crypto.createHash("sha1").update(s + CLOUDINARY_SECRET).digest("hex");
}
async function mediaVideoUploadApi(req, body) {
  const a = adminSession(req, true); if (!a) return admin401();
  if (!cloudinaryConfigured()) return { status: 503, body: { ok: false, configured: false, setupRequired: "cloudinary",
    error: "Video upload ke liye Cloudinary setup baki hai (Render Environment: CLOUDINARY_CLOUD_NAME, CLOUDINARY_API_KEY, CLOUDINARY_API_SECRET). Tab tak HTTPS video link use karein." } };
  if (mediaWriteLimited(a)) return tooMany(hitsRetryInSec(mediaHits, a.session.id, 120, 60 * 60_000));
  const productKey = canonicalProductKey(body && body.productKey);
  if (!productKey) return { status: 400, body: { ok: false, error: "Product key galat hai" } };
  if (mediaIndex.filter((m) => (m.kind === "video-url" || m.kind === "video") && m.productKey === productKey).length >= VIDEOS_PER_PRODUCT)
    return { status: 409, body: { ok: false, error: "Is product ke video poore ho gaye hain" } };
  const m = typeof (body && body.dataUrl) === "string" ? /^data:video\/(mp4|webm);base64,([A-Za-z0-9+/]+={0,2})$/.exec(body.dataUrl) : null;
  if (!m || m[2].length % 4 !== 0) return { status: 400, body: { ok: false, error: "Video MP4 ya WebM hona chahiye" } };
  const buf = Buffer.from(m[2], "base64");
  const magicOk = m[1] === "mp4" ? (buf.length >= 12 && buf.toString("ascii", 4, 8) === "ftyp")
    : (buf.length >= 4 && buf[0] === 0x1a && buf[1] === 0x45 && buf[2] === 0xdf && buf[3] === 0xa3);
  if (!magicOk || buf.toString("base64") !== m[2]) return { status: 400, body: { ok: false, error: "Video file sahi nahi hai" } };
  if (buf.length > VIDEO_MAX_BYTES) return { status: 413, body: { ok: false, error: "Video 15 MB ke andar hona chahiye" } };
  const timestamp = Math.floor(Date.now() / 1000), folder = "nai-kala";
  const form = new FormData();
  form.set("file", body.dataUrl); form.set("folder", folder); form.set("timestamp", String(timestamp));
  form.set("api_key", CLOUDINARY_KEY); form.set("signature", cloudinarySign({ folder, timestamp }));
  let out = null;
  try {
    const r = await fetch(cloudinaryBase() + "/video/upload", { method: "POST", body: form, signal: AbortSignal.timeout(60000) });
    if (r.ok) out = await r.json(); else console.error("cloudinary upload failed: HTTP " + r.status);
  } catch (e) { console.error("cloudinary upload failed:", e.message); }
  const url = out && safeVideoUrl(out.secure_url);
  if (!url) return { status: 502, body: { ok: false, error: "Video storage par upload nahi hua — baad mein dobara try karein." } };
  const entry = cleanMediaEntry({ id: crypto.randomBytes(16).toString("hex"), kind: "video", productKey,
    visible: !(body && body.visible === false), order: body && body.order, title: body && body.title,
    url, bytes: buf.length, publicId: cleanStr(out.public_id, 200), createdAt: Date.now() });
  return addMediaEntry(req, a, entry, "media-video-upload", "Product video upload hua (" + productKey + ")");
}
function mediaListApi(req, admin) {
  if (admin) { if (!adminSession(req)) return admin401(); }
  else if (hitsLimited(mediaListHits, clientIp(req), 300, 60_000)) return tooMany(hitsRetryInSec(mediaListHits, clientIp(req), 300, 60_000));
  const n = Date.now();
  const items = mediaIndex.filter((m) => admin || (m.visible && posterInWindow(m, n) && !isProductDeleted(m.productKey)))
    .slice().sort((x, y) => (x.order - y.order) || (x.createdAt - y.createdAt)).map(mediaPublicView);
  return { status: 200, body: { ok: true, media: items,
    limits: { photoMaxBytes: PHOTO_MAX_BYTES, photosPerProduct: PHOTOS_PER_PRODUCT, posters: POSTER_CAP, videosPerProduct: VIDEOS_PER_PRODUCT, videoMaxBytes: VIDEO_MAX_BYTES, videoUploadConfigured: cloudinaryConfigured() } } };
}
async function mediaUpdateApi(req, body) {
  const a = adminSession(req, true); if (!a) return admin401();
  if (mediaWriteLimited(a)) return tooMany(hitsRetryInSec(mediaHits, a.session.id, 120, 60 * 60_000));
  const m = mediaIndex.find((x) => x.id === String((body && body.id) || ""));
  if (!m) return { status: 404, body: { ok: false, error: "Media nahi mila" } };
  const next = { ...m };
  if (body.visible !== undefined) next.visible = body.visible === true;
  if (body.order !== undefined) next.order = Math.min(999, Math.max(0, Math.floor(Number(body.order) || 0)));
  if (body.title !== undefined) next.title = stripControls(body.title, 160);
  if (body.main !== undefined && m.kind === "photo") next.main = body.main === true;
  if (m.kind === "poster") {
    if (body.link !== undefined) { if (body.link && !safePosterLink(body.link)) return { status: 400, body: { ok: false, error: "Poster link galat hai" } }; next.link = safePosterLink(body.link); }
    for (const f of ["startsAt", "endsAt"]) if (body[f] !== undefined) { const v = epochMsOrNull(body[f]); if (v === undefined) return { status: 400, body: { ok: false, error: "Poster ki tareekh galat hai" } }; next[f] = v; }
    if (next.startsAt && next.endsAt && next.endsAt < next.startsAt) return { status: 400, body: { ok: false, error: "Poster ki tareekh galat hai" } };
  }
  if (m.kind === "video-url" && body.url !== undefined) { const u = safeVideoUrl(body.url); if (!u) return { status: 400, body: { ok: false, error: "Video link https:// se shuru hona chahiye" } }; next.url = u; }
  const beforeMedia = mediaIndex.map((x) => ({ ...x })); // snapshot incl. other mains
  Object.assign(m, cleanMediaEntry(next) || m);
  if (m.main) unsetOtherMains(m.productKey, m.id);
  if (!(await persistMediaIndex())) {
    mediaIndex = beforeMedia; // restore entry + every other main flag
    writeLocalJson(MEDIA_INDEX_FILE, mediaIndex, "media index");
    return { status: 503, body: { ok: false, error: "Durable storage abhi available nahi hai." } };
  }
  auditEvent("media-update", "Media update (" + m.kind + (m.productKey ? ", " + m.productKey : "") + ", visible=" + m.visible + ")", sessionActor(a.session, req));
  return { status: 200, body: { ok: true, media: mediaPublicView(m) } };
}
async function mediaDeleteApi(req, body) {
  const a = adminSession(req, true); if (!a) return admin401();
  if (mediaWriteLimited(a)) return tooMany(hitsRetryInSec(mediaHits, a.session.id, 120, 60 * 60_000));
  const m = mediaIndex.find((x) => x.id === String((body && body.id) || ""));
  if (!m) return { status: 404, body: { ok: false, error: "Media nahi mila" } };
  mediaIndex = mediaIndex.filter((x) => x.id !== m.id);
  if (!(await persistMediaIndex())) { mediaIndex.push(m); return { status: 503, body: { ok: false, error: "Durable storage abhi available nahi hai." } }; }
  try { fs.unlinkSync(path.join(MEDIA_DIR, m.id)); } catch (_) {}
  if (redisOn) await redisCmd("DEL", ["nk:media:" + m.id], 5000);
  if (m.kind === "video" && m.publicId && cloudinaryConfigured()) {
    try { const timestamp = Math.floor(Date.now() / 1000);
      const form = new FormData(); form.set("public_id", m.publicId); form.set("timestamp", String(timestamp));
      form.set("api_key", CLOUDINARY_KEY); form.set("signature", cloudinarySign({ public_id: m.publicId, timestamp }));
      await fetch(cloudinaryBase() + "/video/destroy", { method: "POST", body: form, signal: AbortSignal.timeout(15000) });
    } catch (e) { console.error("cloudinary destroy failed:", e.message); } // index already removed; storage cleanup is best effort
  }
  auditEvent("media-delete", "Media delete (" + m.kind + (m.productKey ? ", " + m.productKey : "") + ")", sessionActor(a.session, req));
  return { status: 200, body: { ok: true } };
}
async function serveMediaBytes(req, res, id, admin) {
  if (admin && !adminSession(req)) return sendJson(res, admin401());
  const m = MEDIA_ID_RE.test(id) ? mediaIndex.find((x) => x.id === id) : null;
  if (!m || (m.kind !== "photo" && m.kind !== "poster") || (!admin && !(m.visible && posterInWindow(m, Date.now()) && !isProductDeleted(m.productKey))))
    return sendJson(res, { status: 404, body: { ok: false } });
  const buf = await loadPhotoBytes(m);
  if (!buf) return sendJson(res, { status: 404, body: { ok: false } });
  res.writeHead(200, { "Content-Type": m.mime, "Content-Length": buf.length, "X-Content-Type-Options": "nosniff",
    "Cache-Control": admin ? "no-store" : "public, max-age=3600", ETag: '"' + m.id + '"' });
  return res.end(buf);
}

/* Real reviews only — no seed, no fake rating, aggregates from visible real
   rows. Visible immediately (the owner asked to delete bad ones and may not
   check a pending queue), guarded by per-IP rate limit, duplicate check,
   link-spam rejection, size caps and Admin hide/show/delete. Name/text are
   stored with controls and angle brackets removed; the frontend must still
   escape on render. No email/phone is accepted or stored. */
function cleanReviewText(v, max) { return stripControls(v, max).replace(/[<>]/g, ""); }
function cleanReview(r) {
  if (!isPlainObject(r) || !MEDIA_ID_RE.test(String(r.id || ""))) return null;
  const productKey = canonicalProductKey(r.productKey), rating = Math.floor(Number(r.rating));
  const name = cleanReviewText(r.name, 60), text = cleanReviewText(r.text, 600);
  if (!productKey || rating < 1 || rating > 5 || !name || !text) return null;
  return { id: r.id, productKey, name, rating, text, status: r.status === "hidden" ? "hidden" : "visible",
    createdAt: Number.isFinite(Number(r.createdAt)) ? Number(r.createdAt) : 0 };
}
let serverReviews = [];
try { const a = JSON.parse(fs.readFileSync(REVIEWS_FILE, "utf8")); if (Array.isArray(a)) serverReviews = a.map(cleanReview).filter(Boolean).slice(0, REVIEWS_CAP); } catch (_) {}
async function persistReviews() {
  try { fs.mkdirSync(path.dirname(REVIEWS_FILE), { recursive: true }); fs.writeFileSync(REVIEWS_FILE, JSON.stringify(serverReviews)); }
  catch (e) { console.error("reviews persist failed:", e.message); }
  if (redisOn) return redisSet(NK_REDIS.reviews, JSON.stringify(serverReviews));
  return true;
}
const reviewHits = new Map(), reviewListHits = new Map();
function reviewAggregate(rows) {
  return rows.length ? { count: rows.length, average: Math.round(rows.reduce((s, r) => s + r.rating, 0) / rows.length * 10) / 10 } : { count: 0, average: 0 };
}
async function reviewSubmitApi(req, body) {
  if (hitsLimited(reviewHits, clientIp(req), 5, 60 * 60_000)) return tooMany(hitsRetryInSec(reviewHits, clientIp(req), 5, 60 * 60_000));
  const productKey = canonicalProductKey(body && body.productKey);
  const rating = Number(body && body.rating);
  const name = cleanReviewText(body && body.name, 60), text = cleanReviewText(body && body.text, 600);
  if (!productKey) return { status: 400, body: { ok: false, error: "Product galat hai" } };
  if (isProductDeleted(productKey)) return { status: 409, body: { ok: false, error: "Ye product ab available nahi hai" } };
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) return { status: 400, body: { ok: false, error: "1 se 5 star chuniye" } };
  if (name.length < 2 || text.length < 3) return { status: 400, body: { ok: false, error: "Naam aur review likhiye" } };
  if (/(https?:\/\/|www\.)/i.test(text) || /(https?:\/\/|www\.)/i.test(name)) return { status: 400, body: { ok: false, error: "Review me link nahi daal sakte" } };
  if (serverReviews.length >= REVIEWS_CAP) return { status: 409, body: { ok: false, error: "Review abhi nahi le sakte" } };
  const n = Date.now(), norm = (s) => s.toLowerCase().replace(/\s+/g, " ");
  if (serverReviews.some((r) => r.productKey === productKey && norm(r.text) === norm(text) && norm(r.name) === norm(name) && n - r.createdAt < 24 * 60 * 60_000))
    return { status: 409, body: { ok: false, error: "Ye review pehle se aa chuka hai" } };
  const rec = { id: crypto.randomBytes(16).toString("hex"), productKey, name, rating, text, status: "visible", createdAt: n };
  serverReviews.push(rec);
  if (!(await persistReviews())) { serverReviews = serverReviews.filter((r) => r.id !== rec.id); return { status: 503, body: { ok: false, error: "Review abhi save nahi hua — baad mein try karein." } }; }
  return { status: 200, body: { ok: true, review: rec } };
}
function reviewListApi(req, url, admin) {
  if (admin) { if (!adminSession(req)) return admin401(); }
  else if (hitsLimited(reviewListHits, clientIp(req), 300, 60_000)) return tooMany(hitsRetryInSec(reviewListHits, clientIp(req), 300, 60_000));
  const q = url.searchParams.get("product");
  const productKey = q ? canonicalProductKey(q) : "";
  if (q && !productKey) return { status: 400, body: { ok: false, error: "Product galat hai" } };
  let rows = serverReviews.filter((r) => (admin || (r.status === "visible" && !isProductDeleted(r.productKey))) && (!productKey || r.productKey === productKey));
  rows = rows.slice().sort((x, y) => y.createdAt - x.createdAt).slice(0, admin ? REVIEWS_CAP : 500);
  const visible = serverReviews.filter((r) => r.status === "visible" && (admin || !isProductDeleted(r.productKey)) && (!productKey || r.productKey === productKey));
  const aggregates = {};
  for (const r of serverReviews) if (r.status === "visible" && (admin || !isProductDeleted(r.productKey))) (aggregates[r.productKey] = aggregates[r.productKey] || []).push(r);
  for (const k of Object.keys(aggregates)) aggregates[k] = reviewAggregate(aggregates[k]);
  return { status: 200, body: { ok: true, reviews: rows, aggregate: reviewAggregate(visible), aggregates } };
}
async function reviewModerateApi(req, body) {
  const a = adminSession(req, true); if (!a) return admin401();
  const action = String((body && body.action) || "");
  const r = serverReviews.find((x) => x.id === String((body && body.id) || ""));
  if (!r) return { status: 404, body: { ok: false, error: "Review nahi mila" } };
  if (!["hide", "show", "delete"].includes(action)) return { status: 400, body: { ok: false, error: "Action galat hai" } };
  const beforeReviews = serverReviews, beforeStatus = r.status;
  if (action === "delete") serverReviews = serverReviews.filter((x) => x.id !== r.id);
  else r.status = action === "hide" ? "hidden" : "visible";
  if (!(await persistReviews())) {
    serverReviews = beforeReviews; r.status = beforeStatus; // undo delete/hide/show
    writeLocalJson(REVIEWS_FILE, serverReviews, "reviews");
    return { status: 503, body: { ok: false, error: "Durable storage abhi available nahi hai." } };
  }
  auditEvent("review-" + action, "Review " + action + " (" + r.productKey + ")", sessionActor(a.session, req)); // key only, never review text/name
  return { status: 200, body: { ok: true } };
}

/* ---------- product delete/restore + real customer accounts (2026-12-15) ----------
   LOCAL package only; nothing here deploys itself.

   PRODUCT DELETE IS A TOMBSTONE, NEVER AN ARRAY SPLICE. Product keys are
   positional (marbles "ci-j", other sections "sec|ci-j"; Admin-added items
   occupy the positions after the originals), so physically removing an
   item from madd/extra/newSecs would shift every later item in that
   category onto another item's prices/stock/media/reviews. The recoverable
   truth is therefore settings.del[canonicalKey] — the key the customer site
   already reads (legacy value 1 for original marbles is still accepted),
   now valid for every section and for Admin-added keys, with the item left
   exactly where it is. "Permanent" is honest about the same limit: originals
   live in the HTML and added items cannot be spliced safely, so permanent =
   a tombstone the restore endpoint and settings saves refuse to remove; no
   physical deletion is claimed. Historical orders keep their own name/price
   snapshots. Public media/reviews for a deleted key are withheld; Admin
   still sees them. A stale, already-paid cart is deliberately NOT rejected
   at /api/order (that could lose a genuine paid order) — the frontend must
   prune deleted keys from cart/wishlist/search when settings load.

   CUSTOMER ACCOUNTS are server-backed (Upstash "nk:customers" + file
   fallback, capped; one durable value like orders/reviews, so a much larger
   shop will eventually need a real database). Passwords exist only as
   salted scrypt hashes and are never returned, logged or audited. Signup is
   bound to an email OTP (the existing OTP maps, under kinds the public OTP
   endpoint cannot request), sessions are hashed tokens in memory only — a
   server restart logs customers out, exactly like Admin. Local-only browser
   accounts cannot be migrated (their weak local hash is never uploaded);
   those customers register once more. Wholesale accounts are NOT touched
   here: they remain the existing local-only flow with local documents, and
   no PAN or wholesale document is accepted or stored by this code. */
const DELETED_PRODUCTS_CAP = 2000;
function cleanProductName(v) { return stripControls(v, 120).replace(/[<>]/g, ""); }
function cleanDeletedRecord(v, allowPermanent) {
  if (!v) return null;
  if (!isPlainObject(v)) return { deletedAt: 0, name: "", permanent: false }; // legacy A.del[key] = 1
  const at = Number(v.deletedAt);
  return { deletedAt: Number.isFinite(at) && at > 0 ? Math.floor(at) : 0,
    name: cleanProductName(v.name), permanent: allowPermanent === true && v.permanent === true };
}
function cleanDeletedMap(v, allowPermanent) {
  const out = {};
  if (!isPlainObject(v)) return out;
  for (const key of Object.keys(v)) {
    if (Object.keys(out).length >= DELETED_PRODUCTS_CAP) break;
    const ck = canonicalProductKey(key), rec = ck ? cleanDeletedRecord(v[key], allowPermanent) : null;
    if (ck && rec) out[ck] = rec;
  }
  return out;
}
function deletedMap() { return cleanDeletedMap((serverSettings.data || {}).del, true); }
function isProductDeleted(productKey) { return !!productKey && Object.prototype.hasOwnProperty.call(deletedMap(), productKey); }
async function saveDeletedMap(map) {
  const beforeDel = (serverSettings.data || {}).del;
  serverSettings = { updatedAt: Date.now(), data: { ...(serverSettings.data || {}), del: map } };
  if (await persistSettingsDurable()) return true;
  /* Durable store refused: roll the in-memory del map back (other keys a
     concurrent save may have changed stay), rewrite the local file to
     match, and let the caller answer 503 instead of a false success. */
  const data = { ...(serverSettings.data || {}) };
  if (beforeDel === undefined) delete data.del; else data.del = beforeDel;
  serverSettings = { ...serverSettings, data };
  writeLocalJson(SETTINGS_FILE, serverSettings, "settings");
  return false;
}
function deletedProductRows(map) {
  return Object.keys(map).sort().map((productKey) => ({ productKey, name: map[productKey].name,
    deletedAt: map[productKey].deletedAt, permanent: map[productKey].permanent === true }));
}
const productWriteHits = new Map(), deletedListHits = new Map();
function publicDeletedProductsApi(req) {
  if (hitsLimited(deletedListHits, clientIp(req), 300, 60_000)) return tooMany(hitsRetryInSec(deletedListHits, clientIp(req), 300, 60_000));
  const map = deletedMap(), del = {};
  for (const k of Object.keys(map)) del[k] = 1; // keys only; names/dates stay in Admin
  return { status: 200, body: { ok: true, productKeys: Object.keys(map).sort(), del } };
}
function adminDeletedProductsApi(req) {
  if (!adminSession(req)) return admin401(); // GET read: never refreshes idle
  const map = deletedMap();
  return { status: 200, body: { ok: true, deleted: deletedProductRows(map), del: map } };
}
async function productDeleteApi(req, body, permanent) {
  const a = adminSession(req, true); if (!a) return admin401();
  if (hitsLimited(productWriteHits, a.session.id, 120, 60 * 60_000)) return tooMany(hitsRetryInSec(productWriteHits, a.session.id, 120, 60 * 60_000));
  const productKey = canonicalProductKey(body && body.productKey);
  if (!productKey) return { status: 400, body: { ok: false, error: "Product key galat hai" } };
  const map = deletedMap(), existing = map[productKey];
  if (existing && (!permanent || existing.permanent))
    return { status: 200, body: { ok: true, alreadyDeleted: true, productKey, deleted: { productKey, ...existing }, tombstone: true, physicalDelete: false } };
  if (!existing && Object.keys(map).length >= DELETED_PRODUCTS_CAP)
    return { status: 409, body: { ok: false, error: "Deleted products ki seema poori ho gayi hai" } };
  const rec = { deletedAt: existing && existing.deletedAt ? existing.deletedAt : Date.now(),
    name: cleanProductName(body && body.name) || (existing ? existing.name : ""), permanent: permanent === true };
  map[productKey] = rec;
  if (!(await saveDeletedMap(map)))
    return { status: 503, body: { ok: false, error: "Product delete save nahi hua — server store jawab nahi de raha. Thodi der baad dobara try karein." } };
  const actor = sessionActor(a.session, req);
  const summary = (permanent ? "Product hamesha ke liye delete (tombstone): " : "Product delete kiya: ") + productKey + (rec.name ? " — " + rec.name : "");
  auditEvent(permanent ? "product-permanent-delete" : "product-delete", summary, actor);
  sendSecurityAlert(permanent ? "product-permanent-delete" : "product-delete", summary, actor); // spam-limited, never blocks
  return { status: 200, body: { ok: true, productKey, deleted: { productKey, ...rec }, tombstone: true, physicalDelete: false,
    note: permanent ? "Item hamesha ke liye site se hata rahega; index-shift se bachne ke liye data physically splice nahi hua." : "Restore se item wapas aa sakta hai." } };
}
async function productRestoreApi(req, body) {
  const a = adminSession(req, true); if (!a) return admin401();
  if (hitsLimited(productWriteHits, a.session.id, 120, 60 * 60_000)) return tooMany(hitsRetryInSec(productWriteHits, a.session.id, 120, 60 * 60_000));
  const productKey = canonicalProductKey(body && body.productKey);
  if (!productKey) return { status: 400, body: { ok: false, error: "Product key galat hai" } };
  const map = deletedMap(), existing = map[productKey];
  if (!existing) return { status: 404, body: { ok: false, error: "Ye product deleted list me nahi hai" } };
  if (existing.permanent) return { status: 409, body: { ok: false, permanent: true, error: "Ye product hamesha ke liye delete hai — restore nahi ho sakta" } };
  delete map[productKey];
  if (!(await saveDeletedMap(map)))
    return { status: 503, body: { ok: false, error: "Product restore save nahi hua — server store jawab nahi de raha. Thodi der baad dobara try karein." } };
  auditEvent("product-restore", "Product restore kiya: " + productKey + (existing.name ? " — " + existing.name : ""), sessionActor(a.session, req));
  return { status: 200, body: { ok: true, productKey } };
}

/* ----- customers: store, password hashing, sessions ----- */
const CUSTOMERS_FILE = path.join(__dirname, "data", "customers.json");
const CUSTOMER_CAP = 5000, CUSTOMER_PENDING_CAP = 1000;
const CUSTOMER_ID_RE = /^NKC-[A-Z2-9]{6}$/;
const CUSTOMER_USERNAME_RE = /^[A-Za-z0-9_]{3,20}$/;
const CUSTOMER_CONSENT_VERSION = "customer-account-v1";
const CUSTOMER_SESSION_MS = testMs("NK_TEST_CUSTOMER_SESSION_MS", 14 * 24 * 60 * 60 * 1000);
const SCRYPT_PARAMS = { N: 65536, r: 8, p: 1, keylen: 64, maxmem: 128 * 1024 * 1024 };
function normalizePhone(v) {
  const t = typeof v === "string" ? v.trim() : "";
  if (!/^\+?[\d\s-]+$/.test(t)) return "";
  let d = t.replace(/\D/g, "");
  if (d.length === 12 && d.startsWith("91")) d = d.slice(2);
  else if (d.length === 11 && d.startsWith("0")) d = d.slice(1);
  return /^\d{10}$/.test(d) ? d : "";
}
function cleanCustomerName(v) { return stripControls(v, 80).replace(/[<>]/g, "").replace(/\s+/g, " "); }
function cleanPasswordHash(v) {
  if (!isPlainObject(v) || v.algo !== "scrypt") return null;
  if (![16384, 32768, 65536, 131072].includes(v.N) || v.r !== 8 || v.p !== 1 || v.keylen !== 64) return null;
  const b64 = (s, n) => typeof s === "string" && /^[A-Za-z0-9+/]+={0,2}$/.test(s) && Buffer.from(s, "base64").length === n;
  if (!b64(v.salt, 16) || !b64(v.hash, 64)) return null;
  return { algo: "scrypt", N: v.N, r: 8, p: 1, keylen: 64, salt: v.salt, hash: v.hash };
}
function cleanCustomerRecord(c) {
  if (!isPlainObject(c)) return null;
  const id = String(c.id || "").trim().toUpperCase();
  const username = typeof c.username === "string" ? c.username.trim().replace(/^@/, "") : "";
  const email = typeof c.email === "string" ? c.email.trim().toLowerCase() : "";
  const phone = normalizePhone(c.phone), name = cleanCustomerName(c.name), passwordHash = cleanPasswordHash(c.passwordHash);
  if (!CUSTOMER_ID_RE.test(id) || !CUSTOMER_USERNAME_RE.test(username) || email.length > 200 || !EMAIL_RE.test(email) || !phone || name.length < 2 || !passwordHash) return null;
  const ms = (v) => Number.isFinite(Number(v)) && Number(v) > 0 ? Math.floor(Number(v)) : 0;
  const consent = isPlainObject(c.consent) ? c.consent : {};
  return { id, name, username, email, phone, passwordHash,
    status: c.status === "disabled" ? "disabled" : "active",
    createdAt: ms(c.createdAt), lastLoginAt: ms(c.lastLoginAt),
    consent: { version: /^[A-Za-z0-9._-]{1,40}$/.test(String(consent.version || "")) ? String(consent.version) : CUSTOMER_CONSENT_VERSION, at: ms(consent.at) } };
}
function cleanCustomers(arr) {
  const out = [], seen = new Set();
  for (const raw of (Array.isArray(arr) ? arr : [])) {
    if (out.length >= CUSTOMER_CAP) break;
    const c = cleanCustomerRecord(raw);
    if (!c) continue;
    const keys = ["id:" + c.id, "u:" + c.username.toLowerCase(), "e:" + c.email, "p:" + c.phone];
    if (keys.some((k) => seen.has(k))) continue;
    keys.forEach((k) => seen.add(k)); out.push(c);
  }
  return out;
}
let serverCustomers = [];
try { serverCustomers = cleanCustomers(JSON.parse(fs.readFileSync(CUSTOMERS_FILE, "utf8"))); } catch (_) {}
async function persistCustomers() {
  let fileOk = false;
  try { fs.mkdirSync(path.dirname(CUSTOMERS_FILE), { recursive: true }); fs.writeFileSync(CUSTOMERS_FILE, JSON.stringify(serverCustomers), { mode: 0o600 }); fileOk = true; }
  catch (e) { console.error("customers persist failed:", e.message); }
  if (redisOn) return redisSet(NK_REDIS.customers, JSON.stringify(serverCustomers)); // durable write must succeed
  return fileOk;
}
function scryptKey(password, salt, params) {
  return new Promise((resolve, reject) => crypto.scrypt(password, salt, params.keylen,
    { N: params.N, r: params.r, p: params.p, maxmem: 256 * 1024 * 1024 }, (e, k) => e ? reject(e) : resolve(k)));
}
async function hashCustomerPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scryptKey(password, salt, SCRYPT_PARAMS);
  return { algo: "scrypt", N: SCRYPT_PARAMS.N, r: 8, p: 1, keylen: 64, salt: salt.toString("base64"), hash: key.toString("base64") };
}
// Unknown accounts verify against this runtime-random record, so login
// timing does not reveal whether an identifier exists.
const DUMMY_PASSWORD_HASH = { algo: "scrypt", N: SCRYPT_PARAMS.N, r: 8, p: 1, keylen: 64,
  salt: crypto.randomBytes(16).toString("base64"), hash: crypto.randomBytes(64).toString("base64") };
async function verifyCustomerPassword(password, rec) {
  const clean = cleanPasswordHash(rec) || DUMMY_PASSWORD_HASH;
  try {
    const key = await scryptKey(password, Buffer.from(clean.salt, "base64"), clean);
    return crypto.timingSafeEqual(key, Buffer.from(clean.hash, "base64"));
  } catch (_) { return false; }
}
function validCustomerPassword(v) {
  return typeof v === "string" && v.length >= 8 && v.length <= 128 && !/[\u0000-\u001f\u007f]/.test(v);
}
const customerSessions = new Map(); // token hash -> {customerId, createdAt, lastActiveAt, expiresAt}; memory only
function pruneCustomerSessions() {
  const n = Date.now();
  for (const [k, s] of customerSessions) if (s.expiresAt < n) customerSessions.delete(k);
}
function createCustomerSession(customer) {
  pruneCustomerSessions();
  const mine = [...customerSessions.entries()].filter(([, s]) => s.customerId === customer.id)
    .sort((x, y) => x[1].createdAt - y[1].createdAt);
  while (mine.length >= 10) customerSessions.delete(mine.shift()[0]); // oldest device falls off
  const tok = crypto.randomBytes(32).toString("hex"), n = Date.now();
  const session = { customerId: customer.id, createdAt: n, lastActiveAt: n, expiresAt: n + CUSTOMER_SESSION_MS };
  customerSessions.set(sha256Hex(tok), session);
  return { token: tok, expiresAt: session.expiresAt };
}
function revokeCustomerSessions(customerId) {
  for (const [k, s] of [...customerSessions]) if (s.customerId === customerId) customerSessions.delete(k);
}
function customerAuth(req) {
  const tok = String(req.headers["x-customer-token"] || "");
  if (!tok || tok.length > 200) return null;
  const hash = sha256Hex(tok), session = customerSessions.get(hash);
  if (!session) return null;
  if (session.expiresAt < Date.now()) { customerSessions.delete(hash); return null; }
  const customer = serverCustomers.find((c) => c.id === session.customerId);
  if (!customer || customer.status !== "active") { customerSessions.delete(hash); return null; }
  session.lastActiveAt = Date.now(); // activity only; absolute expiry never moves
  return { hash, session, customer };
}
const customer401 = () => ({ status: 401, body: { ok: false, error: "Dobara login karein" } });
function customerView(c) {
  // The ONLY customer shape that ever leaves this server: no password hash,
  // salt, OTP or session data, in customer, Admin or Excel-bound responses.
  return { id: c.id, customerId: c.id, loginId: c.id, name: c.name, username: c.username,
    email: c.email, phone: c.phone, status: c.status, createdAt: c.createdAt,
    lastLoginAt: c.lastLoginAt, consentVersion: c.consent.version, consentAt: c.consent.at };
}
function findCustomerByIdentifier(v) {
  const t = typeof v === "string" ? v.trim() : "";
  if (!t || t.length > 200) return null;
  if (t.startsWith("@")) { const u = t.slice(1).toLowerCase(); return serverCustomers.find((c) => c.username.toLowerCase() === u) || null; }
  if (CUSTOMER_ID_RE.test(t.toUpperCase())) return serverCustomers.find((c) => c.id === t.toUpperCase()) || null;
  if (t.includes("@")) return serverCustomers.find((c) => c.email === t.toLowerCase()) || null;
  const phone = normalizePhone(t);
  if (phone) { const byPhone = serverCustomers.find((c) => c.phone === phone); if (byPhone) return byPhone; }
  return serverCustomers.find((c) => c.username.toLowerCase() === t.toLowerCase()) || null;
}
function customerOrderSummary(customerId) {
  let orderCount = 0, cancelledOrders = 0, totalSpent = 0, lastOrderAt = 0;
  for (const rec of serverOrders) {
    if (!rec || rec.customerId !== customerId) continue; // server-linked only, never email/phone guessing
    const at = Date.parse(rec.receivedAt || rec.date || "") || 0;
    if (at > lastOrderAt) lastOrderAt = at;
    if (rec.stage === "cancelled") { cancelledOrders++; continue; }
    orderCount++;
    if (["confirmed", "dispatched", "delivered"].includes(rec.stage)) totalSpent += Number(rec.total) || 0;
  }
  return { orders: orderCount, orderCount, cancelledOrders, totalSpent, lastOrderAt };
}

/* ----- customer OTPs: the existing OTP maps, private kinds ----- */
function customerOtpCooldownSec(kind, email) {
  const state = otpState.get(kind + ":" + email), now = Date.now();
  return state && now - state.lastSent < RESEND_MS ? Math.ceil((RESEND_MS - (now - state.lastSent)) / 1000) : 0;
}
async function issueCustomerOtp(kind, email, subject, purpose) {
  const key = kind + ":" + email, now = Date.now();
  const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
  const salt = crypto.randomBytes(16).toString("hex");
  otps.set(key, { hash: sha(code, salt), salt, expires: now + OTP_TTL, tries: 0 });
  const NL = String.fromCharCode(10);
  try {
    await sendMail(email, subject, ["Aapka Nai Kala OTP: " + code, "", purpose,
      "Ye 5 minute tak valid hai, ek hi baar chalega, sirf " + MAX_TRIES + " try milte hain.",
      "Agar aapne request nahi kiya to is mail ko ignore karein — OTP kisi ko na dein.", "", "— Nai Kala"].join(NL), false);
  } catch (e) { otps.delete(key); console.error("customer OTP mail failed:", e.message); return false; }
  otpState.set(key, { lastSent: now });
  return true;
}
function consumeCustomerOtp(kind, email, code) {
  const key = kind + ":" + email, c = otps.get(key);
  if (!c || c.expires < Date.now()) { otps.delete(key); return false; }
  if (typeof code !== "string" || !/^\d{6}$/.test(code.trim())) return false;
  if (!crypto.timingSafeEqual(sha(code.trim(), c.salt), c.hash)) {
    c.tries++;
    if (c.tries >= MAX_TRIES) otps.delete(key);
    return false;
  }
  otps.delete(key); // one-time; cooldown state survives
  return true;
}

/* ----- signup: fields + consent are bound to the OTP, then created ----- */
const pendingSignups = new Map(); // email -> validated fields + password HASH (never plaintext), memory only
const signupHits = new Map(), customerVerifyHits = new Map(), customerLoginHits = new Map(), resetHits = new Map(), customerWriteHits = new Map();
function customerDuplicate(fields) {
  if (serverCustomers.some((c) => c.username.toLowerCase() === fields.username.toLowerCase())) return "username";
  if (serverCustomers.some((c) => c.email === fields.email || c.phone === fields.phone)) return "details";
  return "";
}
function duplicateResponse(kind) {
  // Username is a public handle, so it may be named. Email/phone are never
  // distinguished, so the response does not say which one is registered.
  return kind === "username"
    ? { status: 409, body: { ok: false, usernameTaken: true, error: "Ye username kisi ne le liya hai — koi aur username chuniye" } }
    : { status: 409, body: { ok: false, duplicate: true, error: "In details se naya account nahi ban sakta — login karein ya password reset karein" } };
}
async function customerSignupRequestApi(req, body) {
  if (hitsLimited(signupHits, clientIp(req), 10, 60 * 60_000)) return tooMany(hitsRetryInSec(signupHits, clientIp(req), 10, 60 * 60_000));
  const name = cleanCustomerName(body && body.name);
  const username = typeof (body && body.username) === "string" ? body.username.trim().replace(/^@/, "") : "";
  const email = typeof (body && body.email) === "string" ? body.email.trim().toLowerCase() : "";
  const phone = normalizePhone(body && body.phone);
  if (name.length < 2) return { status: 400, body: { ok: false, error: "Apna naam likhiye" } };
  if (!CUSTOMER_USERNAME_RE.test(username)) return { status: 400, body: { ok: false, error: "Username 3-20 akshar ka ho — sirf a-z, 0-9 aur _" } };
  if (email.length > 200 || !EMAIL_RE.test(email)) return { status: 400, body: { ok: false, error: "Sahi email likhiye — OTP isi par aayega" } };
  if (!phone) return { status: 400, body: { ok: false, error: "Mobile number 10 digit ka hona chahiye" } };
  if (!validCustomerPassword(body && body.password)) return { status: 400, body: { ok: false, error: "Password kam se kam 8 akshar ka rakhiye" } };
  if (!body || body.consent !== true) return { status: 400, body: { ok: false, consentRequired: true, error: "Account banane ke liye Terms aur Privacy Policy par sahmati zaroori hai" } };
  const consentVersion = body.consentVersion === undefined ? CUSTOMER_CONSENT_VERSION : String(body.consentVersion || "");
  if (!/^[A-Za-z0-9._-]{1,40}$/.test(consentVersion)) return { status: 400, body: { ok: false, error: "Galat request." } };
  if (serverCustomers.length >= CUSTOMER_CAP) return { status: 503, body: { ok: false, error: "Naye account abhi nahi ban rahe — baad mein try karein" } };
  const fields = { name, username, email, phone };
  const dup = customerDuplicate(fields);
  if (dup) return duplicateResponse(dup);
  const retryInSec = customerOtpCooldownSec("customer-signup", email);
  if (retryInSec) return { status: 429, body: { ok: false, retryInSec, error: "Naya OTP bhejne ke liye thoda ruk jaiye." } };
  const n = Date.now();
  for (const [k, p] of pendingSignups) if (p.expiresAt < n) pendingSignups.delete(k);
  if (!pendingSignups.has(email) && pendingSignups.size >= CUSTOMER_PENDING_CAP) return tooMany();
  const pending = { ...fields, passwordHash: await hashCustomerPassword(body.password),
    consent: { version: consentVersion, at: n }, expiresAt: n + OTP_TTL };
  pendingSignups.set(email, pending);
  if (!(await issueCustomerOtp("customer-signup", email, "Nai Kala — Account OTP", "Ye OTP aapka Nai Kala customer account verify karega."))) {
    if (pendingSignups.get(email) === pending) pendingSignups.delete(email);
    return { status: 502, body: { ok: false, error: "Email nahi bheja ja saka — baad mein dobara koshish karein." } };
  }
  return { status: 200, body: { ok: true, sentTo: mask(email), expiresInSec: OTP_TTL / 1000 } };
}
function newCustomerId() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // same alphabet the site already shows
  let id = "";
  do { id = "NKC-" + Array.from({ length: 6 }, () => chars[crypto.randomInt(chars.length)]).join(""); }
  while (serverCustomers.some((c) => c.id === id));
  return id;
}
async function customerSignupVerifyApi(req, body) {
  if (hitsLimited(customerVerifyHits, clientIp(req), 30, 15 * 60_000)) return tooMany(hitsRetryInSec(customerVerifyHits, clientIp(req), 30, 15 * 60_000));
  const email = typeof (body && body.email) === "string" ? body.email.trim().toLowerCase() : "";
  const pending = pendingSignups.get(email);
  const bad = { status: 400, body: { ok: false, error: "OTP galat hai ya expire ho gaya — naya OTP bhejein." } };
  if (!pending || pending.expiresAt < Date.now()) { pendingSignups.delete(email); return bad; }
  if (!consumeCustomerOtp("customer-signup", email, body && body.otp)) return bad;
  pendingSignups.delete(email);
  const dup = customerDuplicate(pending); // someone may have registered meanwhile
  if (dup) return duplicateResponse(dup);
  if (serverCustomers.length >= CUSTOMER_CAP) return { status: 503, body: { ok: false, error: "Naye account abhi nahi ban rahe — baad mein try karein" } };
  const n = Date.now();
  const customer = { id: newCustomerId(), name: pending.name, username: pending.username, email: pending.email,
    phone: pending.phone, passwordHash: pending.passwordHash, status: "active", createdAt: n, lastLoginAt: n, consent: pending.consent };
  serverCustomers.push(customer); // pushed before the await, so a parallel verify sees the duplicate
  if (!(await persistCustomers())) {
    serverCustomers = serverCustomers.filter((c) => c.id !== customer.id);
    return { status: 503, body: { ok: false, error: "Account abhi save nahi hua — baad mein dobara try karein." } };
  }
  const s = createCustomerSession(customer);
  return { status: 200, body: { ok: true, customerToken: s.token, expiresAt: s.expiresAt, customer: customerView(customer) } };
}

/* ----- login / me / profile / logout ----- */
const customerLoginFailures = new Map(); // hash(account|ip) -> {count, locks, lockUntil, updatedAt}
const CUSTOMER_LOCK_MS = [60_000, 5 * 60_000, 15 * 60_000, 60 * 60_000];
async function customerLoginApi(req, body) {
  const ip = clientIp(req);
  if (hitsLimited(customerLoginHits, ip, 30, 15 * 60_000)) return tooMany(hitsRetryInSec(customerLoginHits, ip, 30, 15 * 60_000));
  const identifier = typeof (body && (body.identifier !== undefined ? body.identifier : body.loginId)) === "string"
    ? String(body.identifier !== undefined ? body.identifier : body.loginId) : "";
  const password = typeof (body && body.password) === "string" ? body.password : "";
  const generic = { status: 401, body: { ok: false, error: "Login details ya password galat hai" } };
  if (!identifier.trim() || identifier.length > 200 || !password || password.length > 128) return generic;
  const customer = findCustomerByIdentifier(identifier);
  // Lockout is per account+IP pair (unknown identifiers get their own pair),
  // so one attacker cannot lock the real customer out everywhere.
  const pair = sha256Hex((customer ? customer.id : "id:" + sha256Hex(identifier.trim().toLowerCase())) + "|" + ip);
  const n = Date.now();
  for (const [k, f] of customerLoginFailures) if (n - f.updatedAt > 24 * 60 * 60_000) customerLoginFailures.delete(k);
  const failure = customerLoginFailures.get(pair);
  if (failure && failure.lockUntil > n)
    return { status: 429, body: { ok: false, locked: true, retryInSec: Math.ceil((failure.lockUntil - n) / 1000), error: "Bahut galat koshishein — kuch der baad dobara login karein" } };
  const good = await verifyCustomerPassword(password, customer ? customer.passwordHash : DUMMY_PASSWORD_HASH);
  if (!customer || !good) {
    const f = failure || { count: 0, locks: 0, lockUntil: 0, updatedAt: n };
    f.count++; f.updatedAt = n;
    if (f.count >= 5) {
      f.lockUntil = n + CUSTOMER_LOCK_MS[Math.min(f.locks, CUSTOMER_LOCK_MS.length - 1)];
      f.locks++; f.count = 0; customerLoginFailures.set(pair, f);
      return { status: 429, body: { ok: false, locked: true, retryInSec: Math.ceil((f.lockUntil - n) / 1000), error: "Bahut galat koshishein — kuch der baad dobara login karein" } };
    }
    customerLoginFailures.set(pair, f);
    return generic; // unknown account and wrong password are the same answer
  }
  if (customer.status !== "active") return { status: 403, body: { ok: false, disabled: true, error: "Ye account abhi band hai — Nai Kala se sampark karein" } };
  customerLoginFailures.delete(pair);
  customer.lastLoginAt = Date.now();
  await persistCustomers(); // a storage hiccup must not lock a real customer out
  const s = createCustomerSession(customer);
  return { status: 200, body: { ok: true, customerToken: s.token, expiresAt: s.expiresAt, customer: customerView(customer) } };
}
function customerMeApi(req) {
  const a = customerAuth(req); if (!a) return customer401();
  return { status: 200, body: { ok: true, customer: customerView(a.customer), expiresAt: a.session.expiresAt,
    ...customerOrderSummary(a.customer.id) } };
}
function customerOrdersApi(req) {
  const a = customerAuth(req); if (!a) return customer401();
  // Own server-linked orders only (any device). No payment screenshot is
  // ever sent back; the snapshot is the one stored at order time.
  const orders = serverOrders.filter((r) => r && r.customerId === a.customer.id).slice().reverse().map((r) => ({
    id: r.id, date: r.date, receivedAt: r.receivedAt, stage: r.stage, cancelledBy: r.cancelledBy || "", ...customerCancelFields(r),
    tier: r.tier, method: r.method, mid: r.mid, subtotal: r.subtotal, discount: r.discount,
    delivery: r.delivery, total: r.total, utr: r.utr || "", items: Array.isArray(r.items) ? r.items : [],
    // Safe sale snapshot only (own order): sale ids + amounts, total sale
    // discount and the coupon code this customer themselves used. No
    // saleWarning/priceWarning or other server-set admin flags.
    sales: (Array.isArray(r.sales) ? r.sales : []).filter(isPlainObject).slice(0, 20)
      .map((e) => ({ saleId: cleanStr(e.saleId, 80), discountAmount: Number(e.discountAmount) || 0 })),
    saleDiscount: Number(r.saleDiscount) || 0, couponCode: cleanStr(r.couponCode, 40),
    customer: isPlainObject(r.customer) ? r.customer : {} }));
  return { status: 200, body: { ok: true, orders } };
}
async function customerProfileApi(req, body) {
  const a = customerAuth(req); if (!a) return customer401();
  if (hitsLimited(customerWriteHits, a.customer.id, 30, 60 * 60_000)) return tooMany(hitsRetryInSec(customerWriteHits, a.customer.id, 30, 60 * 60_000));
  // Name/username only. Email and phone are login + OTP anchors and are not
  // changeable in this version (that needs its own OTP-verified flow).
  const before = { name: a.customer.name, username: a.customer.username };
  if (body && body.name !== undefined) {
    const name = cleanCustomerName(body.name);
    if (name.length < 2) return { status: 400, body: { ok: false, error: "Apna naam likhiye" } };
    a.customer.name = name;
  }
  if (body && body.username !== undefined) {
    const username = typeof body.username === "string" ? body.username.trim().replace(/^@/, "") : "";
    if (!CUSTOMER_USERNAME_RE.test(username)) { Object.assign(a.customer, before); return { status: 400, body: { ok: false, error: "Username 3-20 akshar ka ho — sirf a-z, 0-9 aur _" } }; }
    if (serverCustomers.some((c) => c.id !== a.customer.id && c.username.toLowerCase() === username.toLowerCase())) {
      Object.assign(a.customer, before); return duplicateResponse("username");
    }
    a.customer.username = username;
  }
  if (!(await persistCustomers())) { Object.assign(a.customer, before); return { status: 503, body: { ok: false, error: "Details abhi save nahi hui — baad mein try karein." } }; }
  return { status: 200, body: { ok: true, customer: customerView(a.customer) } };
}
function customerLogoutApi(req) {
  const tok = String(req.headers["x-customer-token"] || "");
  if (tok && tok.length <= 200) customerSessions.delete(sha256Hex(tok));
  return { status: 200, body: { ok: true } }; // idempotent
}

/* ----- password reset: generic request, one-time hashed OTP ----- */
async function customerResetRequestApi(req, body) {
  if (hitsLimited(resetHits, clientIp(req), 10, 15 * 60_000)) return tooMany(hitsRetryInSec(resetHits, clientIp(req), 10, 15 * 60_000));
  const customer = findCustomerByIdentifier(body && (body.identifier !== undefined ? body.identifier : body.email));
  if (customer && !customerOtpCooldownSec("customer-reset", customer.email))
    await issueCustomerOtp("customer-reset", customer.email, "Nai Kala — Password Reset OTP",
      "Ye OTP aapka Nai Kala password reset karega. Purana password kabhi email nahi kiya jata.");
  // Same answer whether the account exists, is in cooldown, or mail failed.
  return { status: 200, body: { ok: true, message: "Agar is details se account hai to OTP registered email par bheja gaya hai." } };
}
async function customerResetConfirmApi(req, body) {
  if (hitsLimited(customerVerifyHits, clientIp(req), 30, 15 * 60_000)) return tooMany(hitsRetryInSec(customerVerifyHits, clientIp(req), 30, 15 * 60_000));
  const newPassword = body && (body.newPassword !== undefined ? body.newPassword : body.password);
  if (!validCustomerPassword(newPassword)) return { status: 400, body: { ok: false, error: "Naya password kam se kam 8 akshar ka rakhiye" } };
  const customer = findCustomerByIdentifier(body && (body.identifier !== undefined ? body.identifier : body.email));
  const bad = { status: 400, body: { ok: false, error: "OTP galat hai ya expire ho gaya — naya OTP bhejein." } };
  if (!customer || !consumeCustomerOtp("customer-reset", customer.email, body && body.otp)) return bad;
  const before = customer.passwordHash;
  customer.passwordHash = await hashCustomerPassword(newPassword);
  if (!(await persistCustomers())) { customer.passwordHash = before; return { status: 503, body: { ok: false, error: "Password abhi save nahi hua — naya OTP mangakar dobara try karein." } }; }
  revokeCustomerSessions(customer.id); // every device must log in again
  auditEvent("customer-password-reset", "Customer password reset hua (" + customer.id + ")",
    { client: "customer", device: deviceFromUA(req.headers["user-agent"]), ip: clientIp(req) }); // ID only
  return { status: 200, body: { ok: true } };
}

/* ----- account deletion + Admin customer control ----- */
async function removeCustomerAccount(customer) {
  const before = serverCustomers;
  serverCustomers = serverCustomers.filter((c) => c.id !== customer.id);
  if (!(await persistCustomers())) { serverCustomers = before; return false; }
  revokeCustomerSessions(customer.id);
  pendingSignups.delete(customer.email);
  otps.delete("customer-signup:" + customer.email); otps.delete("customer-reset:" + customer.email);
  if (credits[customer.id]) { delete credits[customer.id]; persistCredits(); } // loyalty PII goes with the account
  // Orders stay as business/transaction records with their order-time
  // snapshot, but the account link is removed, so nothing can be listed,
  // cancelled or credited through the deleted account again.
  let changed = false;
  for (const rec of serverOrders) {
    if (rec && rec.customerId === customer.id) { delete rec.customerId; changed = true; }
    if (rec && rec.customer && rec.customer.loginId === customer.id) { rec.customer.loginId = ""; changed = true; }
  }
  if (changed) persistOrders();
  return true;
}
async function customerDeleteApi(req, body) {
  const a = customerAuth(req); if (!a) return customer401();
  if (hitsLimited(customerWriteHits, a.customer.id, 30, 60 * 60_000)) return tooMany(hitsRetryInSec(customerWriteHits, a.customer.id, 30, 60 * 60_000));
  const password = typeof (body && body.password) === "string" ? body.password : "";
  if (!password || password.length > 128 || !(await verifyCustomerPassword(password, a.customer.passwordHash)))
    return { status: 401, body: { ok: false, error: "Account delete karne ke liye sahi password likhiye" } };
  const id = a.customer.id;
  if (!(await removeCustomerAccount(a.customer))) return { status: 503, body: { ok: false, error: "Account abhi delete nahi hua — baad mein try karein." } };
  auditEvent("customer-self-delete", "Customer ne apna account delete kiya (" + id + ")",
    { client: "customer", device: deviceFromUA(req.headers["user-agent"]), ip: clientIp(req) });
  return { status: 200, body: { ok: true, deleted: true } };
}
const adminCustomerHits = new Map();
function adminCustomersApi(req) {
  if (!adminSession(req)) return admin401(); // GET read: never refreshes idle
  if (hitsLimited(adminCustomerHits, clientIp(req), 120, 60_000)) return tooMany(hitsRetryInSec(adminCustomerHits, clientIp(req), 120, 60_000));
  const customers = serverCustomers.slice().sort((x, y) => y.createdAt - x.createdAt)
    .map((c) => ({ ...customerView(c), ...customerOrderSummary(c.id) }));
  return { status: 200, body: { ok: true, count: customers.length, customers } };
}
async function adminCustomerActionApi(req, body, action) {
  const a = adminSession(req, true); if (!a) return admin401();
  const id = String((body && (body.customerId !== undefined ? body.customerId : body.id)) || "").trim().toUpperCase();
  const customer = CUSTOMER_ID_RE.test(id) ? serverCustomers.find((c) => c.id === id) : null;
  if (!customer) return { status: 404, body: { ok: false, error: "Customer nahi mila" } };
  const actor = sessionActor(a.session, req);
  if (action === "delete") {
    if (!(await removeCustomerAccount(customer))) return { status: 503, body: { ok: false, error: "Durable storage abhi available nahi hai." } };
    const summary = "Admin ne customer account delete kiya (" + id + ")"; // ID only, never name/email/phone
    auditEvent("customer-admin-delete", summary, actor);
    sendSecurityAlert("customer-admin-delete", summary, actor);
    return { status: 200, body: { ok: true, deleted: true, customerId: id } };
  }
  const before = customer.status;
  customer.status = action === "disable" ? "disabled" : "active";
  if (!(await persistCustomers())) { customer.status = before; return { status: 503, body: { ok: false, error: "Durable storage abhi available nahi hai." } }; }
  if (customer.status === "disabled") revokeCustomerSessions(id);
  if (before !== customer.status) auditEvent("customer-" + action, "Customer account " + action + " kiya (" + id + ")", actor);
  return { status: 200, body: { ok: true, customer: { ...customerView(customer), ...customerOrderSummary(id) } } };
}

/* ---------- sale campaigns (2026-12-15, LOCAL package) ----------
   Admin "Sale chalani hai / Create Sale" campaigns, durable like the other
   capped stores (Upstash "nk:sales" + data/sales.json fallback, 100 sales).
   This server stores and serves campaign RULES; it has no catalogue, so it
   is NOT price-authoritative — the customer frontend derives prices and
   the owner still matches amount + UTR by hand before confirming.

   KEYS (same canonical keys as stock/media/reviews):
     productKey  marbles "ci-j" ("0-3"), other sections "sec|ci-j"
                 ("footwear|0-1"); cart form "sec|ci|j" is normalised.
     categoryKey "<sectionId>|<ci>" for EVERY section, marbles included
                 ("marbles|0", "footwear|2") — never a bare ci.
     sectionId   a known section (never "wholesale") or an Admin newSecs id.
   Scope "all" = every retail product with a canonical key. Wholesale is
   always excluded, and gift-wrap add-on lines (skey "") never get a sale.
   excludeKeys always win over the scope.

   DATES are epoch milliseconds; the client converts IST picks. A sale is
   active when enabled && startsAt <= now < endsAt (end EXCLUSIVE, so a
   sale "till 20 Dec" sends the 21 Dec 00:00 IST instant as endsAt).
   visible=false only hides the banner/poster; an enabled in-window sale
   still discounts. A coupon-required sale is never in the public active
   list (no code, no discount, no poster leaks): the customer enters the
   code and POST /api/sales/validate-coupon returns that one sale.

   PRICE RULES the frontend must implement exactly (documented here so the
   price warning below and the shop can never drift apart):
   - Base unit price = today's retail price (dp when 0 < dp < p, else p).
   - percent: discount = base - max(1, round(base * (100-value)/100));
     fixed: discount = value rupees. Both are PER UNIT, then capped by
     maxDiscount (per unit, null = no cap) and at base-1, so a unit is
     never below Rs 1.
   - minOrder (0 = none): the sale applies only when the PRE-sale subtotal
     of the cart items inside that sale's scope is >= minOrder.
   - NO stacking: per product exactly ONE sale wins — a validated
     coupon sale first (a code the customer typed must never silently do
     nothing because an automatic sale outranked it), then among the
     active, minOrder-met sales covering it, highest priority, then newest
     createdAt, then lowest id. Lists are served in priority order.
   - Coupons: a settings coupon ({code,pct}, as today) applies AFTER
     automatic sales, on the sale subtotal. A coupon-required sale and a
     settings coupon never combine on one order — the one coupon box takes
     one code, and a sale code wins. Sale codes are unique across sales
     and may not collide with an existing settings coupon.
   - LEGACY settings.sale ({on,pct,name}, site-wide percent) is untouched
     in settings, but once ANY campaign record exists the frontend must
     ignore it (legacySaleIgnored:true in the sales responses), so the two
     systems can never double-discount. Deleting every campaign brings
     the legacy sale back. */
const SALES_FILE = path.join(__dirname, "data", "sales.json");
const SALES_CAP = 100, SALE_KEYS_CAP = 500;
const SALE_ID_RE = /^[a-f0-9]{32}$/;
const SALE_COUPON_RE = /^[A-Z0-9_-]{4,32}$/;
const SALE_GRACE_BEFORE_MS = 5 * 60 * 1000, SALE_GRACE_AFTER_MS = 2 * 60 * 60 * 1000; // order-snapshot check only; a customer may pay, then submit
function cleanSaleText(v, max) { return stripControls(v, max).replace(/[<>]/g, ""); }
function saleSectionIds() {
  const ids = new Set(KNOWN_SECTIONS.filter((s) => s !== "wholesale"));
  const list = (serverSettings.data || {}).newSecs;
  if (Array.isArray(list)) for (const x of list) if (Array.isArray(x) && /^[A-Za-z0-9_-]{1,40}$/.test(String(x[0] || "")) && x[0] !== "wholesale") ids.add(String(x[0]));
  return ids;
}
function sectionOfProductKey(key) { const i = String(key || "").indexOf("|"); return i > 0 ? key.slice(0, i) : "marbles"; }
function categoryKeyOfProductKey(key) {
  const m = /^(?:([A-Za-z0-9_-]{1,40})\|)?(\d{1,3})-\d{1,3}$/.exec(String(key || ""));
  return m ? (m[1] || "marbles") + "|" + m[2] : "";
}
function saleInt(v, lo, hi) {
  if (typeof v !== "number" && typeof v !== "string") return undefined;
  if (typeof v === "string" && !/^-?\d+$/.test(v.trim())) return undefined;
  const n = Number(v);
  return Number.isInteger(n) && n >= lo && n <= hi ? n : undefined;
}
function saleTextPair(v, max) {
  if (typeof v === "string") return { en: cleanSaleText(v, max), hi: "" };
  if (!isPlainObject(v)) return { en: "", hi: "" };
  return { en: cleanSaleText(v.en, max), hi: cleanSaleText(v.hi, max) };
}
function cleanSaleKeyList(v) {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v) || v.length > SALE_KEYS_CAP) return null;
  const out = [];
  for (const x of v) { const k = canonicalProductKey(x); if (!k) return null; if (!out.includes(k)) out.push(k); }
  return out;
}
// One validator for writes and for stored records. Writes additionally
// require a section that exists now and a poster that exists now; a stored
// sale must survive its section/poster being removed later, so loading
// only checks the shape. Returns {sale} or {error, status}.
function validateSale(v, opts) {
  const o = opts || {}, bad = (error, status) => ({ error, status: status || 400 });
  if (!isPlainObject(v)) return bad("Sale ki details galat hain");
  const title = saleTextPair(v.title, 120), description = saleTextPair(v.description, 600);
  if (!title.en && !title.hi) return bad("Sale ka naam likhiye");
  if (typeof v.visible !== "boolean" || typeof v.enabled !== "boolean") return bad("Sale on/off galat hai");
  const startsAt = epochMsOrNull(v.startsAt), endsAt = epochMsOrNull(v.endsAt);
  if (!startsAt || !endsAt) return bad("Sale ki tareekh galat hai");
  if (endsAt <= startsAt) return bad("Sale khatam hone ki tareekh shuru se baad honi chahiye");
  if (endsAt - startsAt > 731 * 24 * 60 * 60 * 1000) return bad("Sale 2 saal se zyada lambi nahi ho sakti");
  const priority = saleInt(v.priority, -100, 100);
  if (priority === undefined) return bad("Priority -100 se 100 ke beech honi chahiye");
  const sc = isPlainObject(v.scope) ? v.scope : {};
  if (!["all", "section", "category", "products"].includes(sc.type)) return bad("Sale kis par hai, ye chuniye");
  const excludeKeys = cleanSaleKeyList(sc.excludeKeys);
  if (!excludeKeys) return bad("Exclude kiye products galat hain");
  const scope = { type: sc.type, sectionId: "", categoryKey: "", productKeys: [], excludeKeys };
  const sectionOk = (id) => /^[A-Za-z0-9_-]{1,40}$/.test(id) && id !== "wholesale" && (!o.strictSection || id === o.allowSectionId || saleSectionIds().has(id)); // an update may keep a since-removed section
  if (sc.type === "section") {
    const id = typeof sc.sectionId === "string" ? sc.sectionId.trim() : "";
    if (!sectionOk(id)) return bad("Section galat hai — wholesale par sale nahi lagti");
    scope.sectionId = id;
  } else if (sc.type === "category") {
    const m = /^([A-Za-z0-9_-]{1,40})\|(\d{1,3})$/.exec(typeof sc.categoryKey === "string" ? sc.categoryKey.trim() : "");
    if (!m || !sectionOk(m[1])) return bad("Category galat hai");
    scope.categoryKey = m[1] + "|" + m[2];
  } else if (sc.type === "products") {
    const keys = cleanSaleKeyList(sc.productKeys);
    if (!keys || !keys.length) return bad("Kam se kam ek product chuniye");
    if (!keys.some((k) => !excludeKeys.includes(k))) return bad("Saare chune products exclude ho gaye hain");
    scope.productKeys = keys;
  }
  const d = isPlainObject(v.discount) ? v.discount : {};
  if (!["percent", "fixed"].includes(d.type)) return bad("Discount percent ya rupees me chuniye");
  const value = d.type === "percent" ? saleInt(d.value, 1, 90) : saleInt(d.value, 1, 1000000);
  if (value === undefined) return bad(d.type === "percent" ? "Discount 1 se 90 percent ke beech hona chahiye" : "Discount rupees me sahi likhiye");
  const maxDiscount = (d.maxDiscount === null || d.maxDiscount === undefined || d.maxDiscount === "") ? null : saleInt(d.maxDiscount, 1, 1000000);
  if (maxDiscount === undefined) return bad("Zyada se zyada discount galat hai");
  const minOrder = (d.minOrder === null || d.minOrder === undefined || d.minOrder === "") ? 0 : saleInt(d.minOrder, 0, 10000000);
  if (minOrder === undefined) return bad("Minimum order galat hai");
  let couponCode = "";
  if (d.couponCode !== null && d.couponCode !== undefined && d.couponCode !== "") {
    if (typeof d.couponCode !== "string") return bad("Coupon code galat hai");
    couponCode = d.couponCode.trim().toUpperCase();
    if (!SALE_COUPON_RE.test(couponCode)) return bad("Coupon code 4-32 letters/numbers ka hona chahiye");
  }
  let posterMediaId = "";
  if (v.posterMediaId !== null && v.posterMediaId !== undefined && v.posterMediaId !== "") {
    if (!MEDIA_ID_RE.test(String(v.posterMediaId))) return bad("Poster galat hai");
    posterMediaId = String(v.posterMediaId);
    if (o.strictPoster && posterMediaId !== o.allowPosterId && !mediaIndex.some((m) => m.id === posterMediaId && m.kind === "poster")) return bad("Poster nahi mila — pehle poster upload karein");
  }
  return { sale: { title, description, posterMediaId, visible: v.visible, enabled: v.enabled,
    startsAt, endsAt, scope, discount: { type: d.type, value, maxDiscount, minOrder, couponCode }, priority } };
}
function cleanStoredSale(v) {
  if (!isPlainObject(v) || !SALE_ID_RE.test(String(v.id || ""))) return null;
  const r = validateSale(v, {});
  if (!r.sale) return null;
  return { id: v.id, ...r.sale,
    createdAt: Number.isFinite(Number(v.createdAt)) ? Number(v.createdAt) : 0,
    updatedAt: Number.isFinite(Number(v.updatedAt)) ? Number(v.updatedAt) : 0 };
}
function cleanStoredSales(arr) {
  const out = [], ids = new Set(), codes = new Set();
  for (const v of (Array.isArray(arr) ? arr : [])) {
    const s = cleanStoredSale(v);
    if (!s || ids.has(s.id) || (s.discount.couponCode && codes.has(s.discount.couponCode))) continue;
    ids.add(s.id); if (s.discount.couponCode) codes.add(s.discount.couponCode);
    out.push(s);
    if (out.length >= SALES_CAP) break;
  }
  return out;
}
let serverSales = [];
try { serverSales = cleanStoredSales(JSON.parse(fs.readFileSync(SALES_FILE, "utf8"))); } catch (_) {}
async function persistSales() {
  let fileOk = false;
  try { fs.mkdirSync(path.dirname(SALES_FILE), { recursive: true }); fs.writeFileSync(SALES_FILE, JSON.stringify(serverSales)); fileOk = true; }
  catch (e) { console.error("sales persist failed:", e.message); }
  if (redisOn) return redisSet(NK_REDIS.sales, JSON.stringify(serverSales)); // durable write must succeed
  return fileOk;
}
function saleStatus(s, n) {
  if (!s.enabled) return "off";
  if (n < s.startsAt) return "scheduled";
  if (n >= s.endsAt) return "expired";
  return "active";
}
function saleSort(x, y) { return (y.priority - x.priority) || (y.createdAt - x.createdAt) || (x.id < y.id ? -1 : x.id > y.id ? 1 : 0); }
function salePoster(s) { return s.posterMediaId ? mediaIndex.find((m) => m.id === s.posterMediaId && m.kind === "poster") : null; }
function saleView(s, admin, n) {
  const p = salePoster(s);
  const v = { id: s.id, title: s.title, description: s.description, posterMediaId: s.posterMediaId,
    // Public src only when the poster bytes are really servable now (media
    // visible + inside the poster's own window), never a link that 404s.
    posterSrc: p ? (admin ? "/api/admin/media/" + p.id : (p.visible && posterInWindow(p, n) ? "/api/media/" + p.id : "")) : "",
    visible: s.visible, enabled: s.enabled, status: saleStatus(s, n),
    startsAt: s.startsAt, endsAt: s.endsAt, scope: s.scope, priority: s.priority,
    discount: { type: s.discount.type, value: s.discount.value, maxDiscount: s.discount.maxDiscount,
      minOrder: s.discount.minOrder, requiresCoupon: !!s.discount.couponCode },
    createdAt: s.createdAt, updatedAt: s.updatedAt };
  if (admin) { v.discount.couponCode = s.discount.couponCode; v.posterExists = !!p; }
  return v; // a public view NEVER carries the coupon code
}
const SALE_RULES = { stacking: false, winner: "validated-coupon-then-highest-priority-then-newest-then-lowest-id", wholesaleExcluded: true,
  settingsCoupon: "after-automatic-sales-on-sale-subtotal", couponSalePlusSettingsCoupon: false, endExclusive: true };
const saleHits = new Map(), saleListHits = new Map(), saleCouponHits = new Map();
function saleWriteLimited(a) { return hitsLimited(saleHits, a.session.id, 120, 60 * 60_000); }
function saleCouponCollision(code, selfId) {
  if (!code) return "";
  if (serverSales.some((s) => s.id !== selfId && s.discount.couponCode === code)) return "Ye coupon code pehle se ek sale me hai";
  const cs = (serverSettings.data || {}).coupons;
  if (Array.isArray(cs) && cs.some((c) => isPlainObject(c) && String(c.code || "").trim().toUpperCase() === code)) return "Ye coupon code pehle se Coupons me hai — doosra code chuniye";
  return "";
}
function mergeSaleInput(base, input) {
  // Full record on create, partial-friendly on update: nested objects merge
  // field by field, and the merged result is validated as a whole, so a
  // toggle can never leave a half-valid sale behind.
  const v = isPlainObject(input) ? input : {};
  const pair = (b, x) => typeof x === "string" ? { ...b, en: x } : isPlainObject(x) ? { ...b, ...x } : b;
  return { ...base, ...v,
    title: pair(base.title, v.title), description: pair(base.description, v.description),
    scope: isPlainObject(v.scope) ? { ...base.scope, ...v.scope } : base.scope,
    discount: isPlainObject(v.discount) ? { ...base.discount, ...v.discount } : base.discount };
}
function saleAuditSummary(verb, s) {
  // Id + Admin's own cleaned title + rule shape only; the coupon code never
  // reaches the audit log or an alert mail.
  const name = (s.title.en || s.title.hi || "").slice(0, 60);
  return "Sale " + verb + " (" + s.id + (name ? ", " + name : "") + ", " + s.scope.type + ", " +
    (s.discount.type === "percent" ? s.discount.value + "%" : "Rs " + s.discount.value) +
    (s.discount.couponCode ? ", coupon-wali" : "") + ", " + saleStatus(s, Date.now()) + ")";
}
function saleListApi(req) {
  if (!adminSession(req)) return admin401(); // GET read: never refreshes idle
  const n = Date.now();
  return { status: 200, body: { ok: true, serverTime: n, legacySaleIgnored: serverSales.length > 0, rules: SALE_RULES,
    limits: { sales: SALES_CAP, keysPerList: SALE_KEYS_CAP, percentMax: 90 },
    sales: serverSales.slice().sort(saleSort).map((s) => saleView(s, true, n)) } };
}
function salesActiveApi(req) {
  if (hitsLimited(saleListHits, clientIp(req), 300, 60_000)) return tooMany(hitsRetryInSec(saleListHits, clientIp(req), 300, 60_000));
  const n = Date.now();
  const rows = serverSales.filter((s) => saleStatus(s, n) === "active" && !s.discount.couponCode)
    .slice().sort(saleSort).map((s) => saleView(s, false, n));
  return { status: 200, body: { ok: true, serverTime: n, legacySaleIgnored: serverSales.length > 0, rules: SALE_RULES, sales: rows } };
}
function saleValidateCouponApi(req, body) {
  // Tight per-IP limit: this is the one place a code can be guessed at.
  if (hitsLimited(saleCouponHits, clientIp(req), 20, 15 * 60_000)) return tooMany(hitsRetryInSec(saleCouponHits, clientIp(req), 20, 15 * 60_000));
  const code = typeof (body && body.code) === "string" ? body.code.trim().toUpperCase() : "";
  const n = Date.now();
  let found = null;
  if (SALE_COUPON_RE.test(code)) {
    const want = crypto.createHash("sha256").update(code).digest();
    for (const s of serverSales) {
      if (!s.discount.couponCode || saleStatus(s, n) !== "active") continue;
      if (crypto.timingSafeEqual(want, crypto.createHash("sha256").update(s.discount.couponCode).digest())) found = s;
    }
  }
  // One answer for wrong / off / scheduled / expired: nothing to probe.
  if (!found) return { status: 404, body: { ok: false, error: "Coupon sahi nahi hai" } };
  return { status: 200, body: { ok: true, serverTime: n, legacySaleIgnored: true, rules: SALE_RULES, sale: saleView(found, false, n) } };
}
async function saleCreateApi(req, body) {
  const a = adminSession(req, true); if (!a) return admin401();
  if (saleWriteLimited(a)) return tooMany(hitsRetryInSec(saleHits, a.session.id, 120, 60 * 60_000));
  if (serverSales.length >= SALES_CAP) return { status: 409, body: { ok: false, error: "Sale ki seema poori ho gayi hai — kuch purani delete karein" } };
  const input = isPlainObject(body && body.sale) ? body.sale : body;
  const base = { title: { en: "", hi: "" }, description: { en: "", hi: "" }, posterMediaId: "", visible: true, enabled: false,
    startsAt: null, endsAt: null, scope: { type: "all", sectionId: "", categoryKey: "", productKeys: [], excludeKeys: [] },
    discount: { type: "percent", value: null, maxDiscount: null, minOrder: 0, couponCode: "" }, priority: 0 };
  const r = validateSale(mergeSaleInput(base, input), { strictSection: true, strictPoster: true });
  if (!r.sale) return { status: r.status, body: { ok: false, error: r.error } };
  const clash = saleCouponCollision(r.sale.discount.couponCode, "");
  if (clash) return { status: 409, body: { ok: false, error: clash } };
  const n = Date.now();
  const rec = { id: crypto.randomBytes(16).toString("hex"), ...r.sale, createdAt: n, updatedAt: n };
  serverSales.push(rec);
  if (!(await persistSales())) { serverSales = serverSales.filter((s) => s.id !== rec.id); return { status: 503, body: { ok: false, error: "Durable storage abhi available nahi hai — baad mein dobara try karein." } }; }
  const actor = sessionActor(a.session, req), summary = saleAuditSummary("bani", rec);
  auditEvent("sale-create", summary, actor);
  if (rec.enabled) sendSecurityAlert("sale-publish", summary, actor);
  return { status: 200, body: { ok: true, serverTime: n, legacySaleIgnored: true, sale: saleView(rec, true, n) } };
}
async function saleUpdateApi(req, body) {
  const a = adminSession(req, true); if (!a) return admin401();
  if (saleWriteLimited(a)) return tooMany(hitsRetryInSec(saleHits, a.session.id, 120, 60 * 60_000));
  const input = isPlainObject(body && body.sale) ? body.sale : body;
  const id = String((body && body.id) || (input && input.id) || "");
  const at = serverSales.findIndex((s) => s.id === id);
  if (at < 0) return { status: 404, body: { ok: false, error: "Sale nahi mili" } };
  const before = serverSales[at];
  const r = validateSale(mergeSaleInput(before, input), { strictSection: true, strictPoster: true,
    allowPosterId: before.posterMediaId, // toggling must not fail because the poster was deleted since
    allowSectionId: before.scope.sectionId || String(before.scope.categoryKey || "").split("|")[0] });
  if (!r.sale) return { status: r.status, body: { ok: false, error: r.error } };
  const clash = saleCouponCollision(r.sale.discount.couponCode, id);
  if (clash) return { status: 409, body: { ok: false, error: clash } };
  const n = Date.now();
  const rec = { id, ...r.sale, createdAt: before.createdAt, updatedAt: n };
  serverSales[at] = rec;
  if (!(await persistSales())) { serverSales[at] = before; return { status: 503, body: { ok: false, error: "Durable storage abhi available nahi hai." } }; }
  const actor = sessionActor(a.session, req);
  const toggled = before.enabled !== rec.enabled;
  const summary = saleAuditSummary(toggled ? (rec.enabled ? "ON hui" : "OFF hui") : "update hui", rec);
  auditEvent(toggled ? (rec.enabled ? "sale-on" : "sale-off") : "sale-update", summary, actor);
  if (toggled && rec.enabled) sendSecurityAlert("sale-publish", summary, actor);
  return { status: 200, body: { ok: true, serverTime: n, legacySaleIgnored: true, sale: saleView(rec, true, n) } };
}
async function saleToggleApi(req, body) {
  const a = adminSession(req, true); if (!a) return admin401();
  const s = serverSales.find((x) => x.id === String((body && body.id) || ""));
  if (!s) return { status: 404, body: { ok: false, error: "Sale nahi mili" } };
  const want = body && typeof body.enabled === "boolean" ? body.enabled : !s.enabled;
  return saleUpdateApi(req, { id: s.id, sale: { enabled: want } }); // one validated/audited path
}
async function saleDuplicateApi(req, body) {
  const a = adminSession(req, true); if (!a) return admin401();
  if (saleWriteLimited(a)) return tooMany(hitsRetryInSec(saleHits, a.session.id, 120, 60 * 60_000));
  const s = serverSales.find((x) => x.id === String((body && body.id) || ""));
  if (!s) return { status: 404, body: { ok: false, error: "Sale nahi mili" } };
  if (serverSales.length >= SALES_CAP) return { status: 409, body: { ok: false, error: "Sale ki seema poori ho gayi hai — kuch purani delete karein" } };
  const n = Date.now(), copy = (t) => t ? (t.slice(0, 113) + " (Copy)") : "";
  // A copy starts OFF and never carries the coupon code (codes stay unique);
  // a poster deleted since is dropped rather than copied as a dead link.
  const rec = { ...s, id: crypto.randomBytes(16).toString("hex"), enabled: false,
    title: { en: copy(s.title.en), hi: copy(s.title.hi) }, description: { ...s.description },
    posterMediaId: salePoster(s) ? s.posterMediaId : "",
    scope: { ...s.scope, productKeys: s.scope.productKeys.slice(), excludeKeys: s.scope.excludeKeys.slice() },
    discount: { ...s.discount, couponCode: "" }, createdAt: n, updatedAt: n };
  serverSales.push(rec);
  if (!(await persistSales())) { serverSales = serverSales.filter((x) => x.id !== rec.id); return { status: 503, body: { ok: false, error: "Durable storage abhi available nahi hai." } }; }
  auditEvent("sale-duplicate", saleAuditSummary("ki copy bani", rec), sessionActor(a.session, req));
  return { status: 200, body: { ok: true, serverTime: n, legacySaleIgnored: true, sale: saleView(rec, true, n) } };
}
async function saleDeleteApi(req, body) {
  const a = adminSession(req, true); if (!a) return admin401();
  if (saleWriteLimited(a)) return tooMany(hitsRetryInSec(saleHits, a.session.id, 120, 60 * 60_000));
  const s = serverSales.find((x) => x.id === String((body && body.id) || ""));
  if (!s) return { status: 404, body: { ok: false, error: "Sale nahi mili" } };
  serverSales = serverSales.filter((x) => x.id !== s.id); // old orders keep their own snapshot
  if (!(await persistSales())) { serverSales.push(s); return { status: 503, body: { ok: false, error: "Durable storage abhi available nahi hai." } }; }
  auditEvent("sale-delete", saleAuditSummary("delete hui", s), sessionActor(a.session, req));
  return { status: 200, body: { ok: true, legacySaleIgnored: serverSales.length > 0 } };
}
function saleAppliesToKey(s, key) {
  if (!s || !key || s.scope.excludeKeys.includes(key)) return false;
  if (s.scope.type === "all") return true;
  if (s.scope.type === "section") return sectionOfProductKey(key) === s.scope.sectionId;
  if (s.scope.type === "category") return categoryKeyOfProductKey(key) === s.scope.categoryKey;
  return s.scope.productKeys.includes(key);
}
function saleUnitPrice(base, s) {
  const b = Number(base);
  if (!Number.isFinite(b) || b <= 0) return null;
  let off = s.discount.type === "percent" ? b - Math.max(1, Math.round(b * (100 - s.discount.value) / 100)) : s.discount.value;
  if (s.discount.maxDiscount) off = Math.min(off, s.discount.maxDiscount);
  return Math.max(1, b - Math.min(off, b - 1));
}
function saleActiveIsh(s, n) { return !!s && s.enabled && n >= s.startsAt - SALE_GRACE_BEFORE_MS && n < s.endsAt + SALE_GRACE_AFTER_MS; }
function orderCouponCode(o) {
  const t = typeof (o && o.couponCode) === "string" ? o.couponCode.trim().toUpperCase().slice(0, 40) : "";
  return /^[A-Z0-9 _-]{1,40}$/.test(t) ? t : "";
}
function orderProductKey(x) {
  if (!isPlainObject(x) || x.skey === "") return ""; // gift add-on line
  return canonicalProductKey(x.skey) || canonicalProductKey(x.k);
}
/* Order sale snapshot: the frontend sends items[].saleId, sales[]
   ({saleId, discountAmount}), saleDiscount, couponCode and
   settingsUpdatedAt. Everything is checked but NOTHING here rejects an
   order — the customer has already paid manually, and a sale may end or
   be switched off mid-checkout. A mismatch becomes a server-set
   saleWarning for the owner, exactly like priceWarning. Unknown/malformed
   ids are not stored as sales, wholesale sales are dropped, and amounts
   stay client-reported (this server has no catalogue to re-price with). */
function orderSaleSnapshot(o) {
  const out = { sales: [], saleDiscount: 0, couponCode: orderCouponCode(o), settingsUpdatedAt: 0, saleWarning: null, lineSaleIds: [] };
  try {
    const sv = Number(o && o.settingsUpdatedAt);
    if (Number.isFinite(sv) && sv > 0 && sv < 4102444800000) out.settingsUpdatedAt = Math.floor(sv);
    const wholesale = !o || o.tier === "wholesaler" || o.mid === "wholesale";
    const items = (Array.isArray(o && o.items) ? o.items : []).slice(0, 50);
    out.lineSaleIds = items.map(() => "");
    const issues = [], seenIssue = new Set();
    const issue = (saleId, reason) => {
      const k = saleId + ":" + reason;
      if (!seenIssue.has(k) && issues.length < 20) { seenIssue.add(k); issues.push({ saleId, reason }); }
    };
    const amounts = new Map(); // known saleId -> client-reported discount
    const money = (v) => { const n = Number(v); return Number.isFinite(n) && n >= 0 && n <= 100000000 ? Math.round(n) : 0; };
    const claimed = [];
    if (Array.isArray(o && o.sales)) for (const e of o.sales.slice(0, 20)) if (isPlainObject(e)) claimed.push({ id: e.saleId || e.id, amount: money(e.discountAmount) });
    if (Array.isArray(o && o.saleIds)) for (const id of o.saleIds.slice(0, 20)) claimed.push({ id, amount: 0 });
    items.forEach((x) => { if (isPlainObject(x) && x.saleId) claimed.push({ id: x.saleId, amount: 0 }); });
    if (!claimed.length) return out;
    if (wholesale) { issue("", "wholesale-sale"); out.saleWarning = { at: Date.now(), issues }; return out; }
    const n = Date.now();
    for (const c of claimed) {
      const id = typeof c.id === "string" ? c.id : "";
      if (!SALE_ID_RE.test(id)) { issue("", "invalid-sale-id"); continue; }
      const s = serverSales.find((x) => x.id === id);
      if (!s) { issue(id, "unknown-sale"); continue; }
      if (!amounts.has(id)) amounts.set(id, 0);
      amounts.set(id, amounts.get(id) + c.amount);
      if (!saleActiveIsh(s, n)) issue(id, "inactive-sale");
      if (s.discount.couponCode && out.couponCode !== s.discount.couponCode) issue(id, "coupon-mismatch");
    }
    items.forEach((x, i) => {
      const id = isPlainObject(x) && typeof x.saleId === "string" ? x.saleId : "";
      if (!id || !amounts.has(id)) return;
      out.lineSaleIds[i] = id;
      const s = serverSales.find((y) => y.id === id);
      if (s && !saleAppliesToKey(s, orderProductKey(x))) issue(id, "scope-mismatch");
    });
    out.sales = [...amounts].map(([saleId, discountAmount]) => ({ saleId, discountAmount }));
    const total = money(o.saleDiscount);
    out.saleDiscount = total || out.sales.reduce((t, e) => t + e.discountAmount, 0);
    if (issues.length) out.saleWarning = { at: n, issues };
    return out;
  } catch (e) { console.error("sale snapshot check failed:", e.message); return out; }
}
function saleAnalyticsApi(req) {
  if (!adminSession(req)) return admin401();
  const n = Date.now(), rows = new Map();
  const blank = (saleId, s) => ({ saleId, title: s ? s.title : { en: "", hi: "" }, status: s ? saleStatus(s, n) : "deleted",
    deleted: !s, orders: 0, placedCount: 0, confirmedPlusCount: 0, cancelledCount: 0, units: 0,
    revenueConfirmedPlus: 0, saleItemsRevenueConfirmedPlus: 0, saleDiscountConfirmedPlus: 0 });
  for (const s of serverSales.slice().sort(saleSort)) rows.set(s.id, blank(s.id, s));
  for (const rec of serverOrders) {
    if (!isPlainObject(rec)) continue;
    const ids = new Set(), amounts = new Map();
    if (Array.isArray(rec.sales)) for (const e of rec.sales) if (isPlainObject(e) && SALE_ID_RE.test(String(e.saleId || ""))) { ids.add(e.saleId); amounts.set(e.saleId, Number(e.discountAmount) || 0); }
    const items = Array.isArray(rec.items) ? rec.items : [];
    for (const x of items) if (isPlainObject(x) && SALE_ID_RE.test(String(x.saleId || ""))) ids.add(x.saleId);
    const confirmedPlus = ["confirmed", "dispatched", "delivered"].includes(rec.stage);
    for (const id of ids) { // an order counts once per sale, however many lines
      if (!rows.has(id)) rows.set(id, blank(id, null));
      const r = rows.get(id);
      r.orders++;
      if (rec.stage === "placed") r.placedCount++;
      else if (rec.stage === "cancelled") r.cancelledCount++;
      else if (confirmedPlus) r.confirmedPlusCount++;
      for (const x of items) if (isPlainObject(x) && x.saleId === id) {
        const q = Math.min(999, Math.max(0, Math.floor(Number(x.qty) || 0)));
        if (rec.stage !== "cancelled") r.units += q;
        if (confirmedPlus) r.saleItemsRevenueConfirmedPlus += (Number(x.price) || 0) * q;
      }
      if (confirmedPlus) {
        r.revenueConfirmedPlus += Number(rec.total) || 0; // WHOLE order total: other items, coupon and delivery included
        r.saleDiscountConfirmedPlus += amounts.get(id) || 0; // client-reported at checkout
      }
    }
  }
  return { status: 200, body: { ok: true, serverTime: n, sales: [...rows.values()] } };
}

/* Razorpay PREPARED, off by default, checkout deliberately NOT ready.
   Env (Render only): RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET,
   RAZORPAY_WEBHOOK_SECRET and explicit NK_RAZORPAY_ENABLED=1. This round
   ships config + timing-safe signature verification (checkout signature and
   raw-body webhook) only. It creates no Razorpay order and marks nothing
   paid: the server has no catalogue to re-price a cart, so auto-paid on a
   client-submitted amount would let a lowered price pay itself. Before
   enabling checkout: server-side price source/quote, create-order bound to
   that quote, payment capture/amount check, idempotent webhook order
   update, refund flow, and Razorpay test-mode end-to-end. Manual UPI is
   untouched and /api/order still rejects mid="razorpay". */
const RAZORPAY_KEY_ID = String(process.env.RAZORPAY_KEY_ID || "").trim();
const RAZORPAY_KEY_SECRET = String(process.env.RAZORPAY_KEY_SECRET || "").trim();
const RAZORPAY_WEBHOOK_SECRET = String(process.env.RAZORPAY_WEBHOOK_SECRET || "").trim();
function razorpayEnabled() { return process.env.NK_RAZORPAY_ENABLED === "1" && !!RAZORPAY_KEY_ID && !!RAZORPAY_KEY_SECRET && !!RAZORPAY_WEBHOOK_SECRET; }
function hmacHexEqual(secret, payload, given) {
  const want = crypto.createHmac("sha256", secret).update(payload).digest();
  const t = typeof given === "string" ? given.trim() : "";
  if (!/^[a-f0-9]{64}$/i.test(t)) return false;
  return crypto.timingSafeEqual(want, Buffer.from(t, "hex"));
}
const razorpayHits = new Map();
function razorpayConfigApi(req) {
  if (hitsLimited(razorpayHits, clientIp(req), 120, 60_000)) return tooMany(hitsRetryInSec(razorpayHits, clientIp(req), 120, 60_000));
  if (!razorpayEnabled()) return { status: 200, body: { ok: true, enabled: false, checkoutReady: false } };
  return { status: 200, body: { ok: true, enabled: true, checkoutReady: false, keyId: RAZORPAY_KEY_ID } }; // public key id only, only when enabled
}
function razorpayVerifyApi(req, body) {
  if (hitsLimited(razorpayHits, clientIp(req), 60, 60_000)) return tooMany(hitsRetryInSec(razorpayHits, clientIp(req), 60, 60_000));
  if (!razorpayEnabled()) return { status: 503, body: { ok: false, enabled: false, error: "Razorpay abhi live nahi hai" } };
  const oid = cleanStr(body && body.razorpay_order_id, 80), pid = cleanStr(body && body.razorpay_payment_id, 80);
  if (!/^[A-Za-z0-9_-]{4,80}$/.test(oid) || !/^[A-Za-z0-9_-]{4,80}$/.test(pid)) return { status: 400, body: { ok: false, valid: false } };
  const valid = hmacHexEqual(RAZORPAY_KEY_SECRET, oid + "|" + pid, body && body.razorpay_signature);
  return valid ? { status: 200, body: { ok: true, valid: true, checkoutReady: false } } // signature fact only; no order is marked paid
    : { status: 400, body: { ok: false, valid: false } };
}
function razorpayCreateOrderApi() {
  return { status: 503, body: { ok: false, enabled: razorpayEnabled(), checkoutReady: false,
    error: "Razorpay checkout abhi taiyaar nahi hai — kripya UPI se pay karein" } };
}
const readRawBody = (req, max) => new Promise((resolve) => {
  let n = 0, over = false; const chunks = [];
  req.on("data", (c) => { n += c.length; if (n > max) { over = true; chunks.length = 0; } else if (!over) chunks.push(c); });
  req.on("end", () => resolve(over ? null : Buffer.concat(chunks)));
  req.on("error", () => resolve(null));
});
async function razorpayWebhookApi(req) {
  const raw = await readRawBody(req, 100000);
  if (!razorpayEnabled()) return { status: 503, body: { ok: false, enabled: false } };
  if (!raw || !hmacHexEqual(RAZORPAY_WEBHOOK_SECRET, raw, req.headers["x-razorpay-signature"]))
    return { status: 400, body: { ok: false, valid: false } };
  let event = "";
  try { event = cleanStr(JSON.parse(raw.toString("utf8")).event, 60); } catch (_) {}
  if (/^[a-z0-9._-]{1,60}$/i.test(event)) auditEvent("razorpay-webhook", "Razorpay webhook verified (" + event + "); checkout not ready, koi order paid nahi hua", { client: "customer", device: "", ip: clientIp(req) });
  return { status: 200, body: { ok: true, valid: true, checkoutReady: false } };
}

await loadFromRedis();

/* ---------- http ---------- */
/* ===== SPLIT HOSTING (CORS): frontend Vercel par, backend Render par =====
   NK_CORS_ORIGINS me frontend ka link daalna, e.g. "https://nai-kala.vercel.app".
   Khaali ho to CORS bilkul band rehta hai — behavior aaj jaisa hi rahega. */
const NK_CORS_ORIGINS = ["https://nai-kala.vercel.app", "https://nai-kala.naikalalluxury.workers.dev", "https://nai-kala.pages.dev", "https://naikala.new.tg", "https://naikala.sitey.one", "https://naikala.sitey.my", "https://naikalaadmin.vercel.app", "https://nai-kala-v-10.pages.dev", "https://naikala-app.local"]; // LIVE FRONTENDS — Vercel + Cloudflare Workers + custom domains
const corsOrigin = (req) => { const o = String(req.headers.origin || ""); if (!o) return ""; return NK_CORS_ORIGINS.filter(Boolean).includes(o) ? o : ""; };
const sameOrigin = (req) => { const o = req.headers.origin; if (!o) return true; try { return new URL(o).host === req.headers.host; } catch { return false; } };
// JSON body, strictly: plain object only, clean 413 JSON when oversize
// (the socket is drained, never destroyed mid-response), 400 on bad JSON.
const readJsonBody = (req, max = 1e6) => new Promise((resolve) => {
  let n = 0, over = false; const chunks = [];
  req.on("data", (c) => { n += c.length; if (n > max) { over = true; chunks.length = 0; } else if (!over) chunks.push(c); });
  req.on("end", () => {
    if (over) return resolve({ error: { status: 413, body: { ok: false, error: "Request bahut badi hai" } } });
    const raw = Buffer.concat(chunks).toString("utf8").trim();
    if (!raw) return resolve({ body: {} });
    let parsed; try { parsed = JSON.parse(raw); } catch (_) { return resolve({ error: { status: 400, body: { ok: false, error: "Galat request" } } }); }
    if (!isPlainObject(parsed)) return resolve({ error: { status: 400, body: { ok: false, error: "Galat request" } } });
    resolve({ body: parsed });
  });
  req.on("error", () => resolve({ error: { status: 400, body: { ok: false, error: "Galat request" } } }));
});
const sendJson = (res, { status, body }) => { res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" }); res.end(JSON.stringify(body)); };
// Client IP: the socket address, unless NK_TRUST_PROXY=1 says a trusted
// proxy sits in front (Render) — then the LAST X-Forwarded-For entry, the
// one that proxy itself appended. Earlier entries are client-supplied and
// spoofable, so they are never trusted. Without the flag, rate limits on
// Render may bucket by proxy address; set NK_TRUST_PROXY=1 there.
const clientIp = (req) => {
  if (process.env.NK_TRUST_PROXY === "1") {
    const parts = String(req.headers["x-forwarded-for"] || "").split(",").map((x) => x.trim()).filter(Boolean);
    if (parts.length) return parts[parts.length - 1];
  }
  return req.socket.remoteAddress || "";
};

http.createServer(async (req, res) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "same-origin");
  const co = corsOrigin(req);
  if (co) { res.setHeader("Access-Control-Allow-Origin", co); res.setHeader("Vary", "Origin"); res.setHeader("Access-Control-Allow-Headers", "Content-Type, x-admin-token, x-customer-token, x-nk-gate"); res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS"); }
  const url = new URL(req.url, "http://x");
  try {
    if (url.pathname.startsWith("/api/")) {
      // Every API response (Admin data included): never cached, no referrer
      // leak; nosniff is set for all responses above. The customer page
      // keeps same-origin referrer behaviour.
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Referrer-Policy", "no-referrer");
      if (req.method === "GET" && url.pathname === "/api/health") return sendJson(res, { status: 200, body: { ok: true } });
      if (req.method === "GET" && url.pathname === "/api/admin/recaptcha-config") return sendJson(res, recaptchaConfigApi(req));
      if (req.method === "GET" && url.pathname === "/api/admin/login/review") { const p = loginReviewPage(url); res.writeHead(p.status, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }); return res.end(p.html); }
      const sessionGate = await adminSessionGate(req, url.pathname);
      if (sessionGate) return sendJson(res, sessionGate);
      if (req.method === "GET" && url.pathname === "/api/admin/me") return sendJson(res, adminMeApi(req));
      if (req.method === "GET" && url.pathname === "/api/admin/sessions") return sendJson(res, listSessionsApi(req));
      if (req.method === "GET" && url.pathname === "/api/admin/audit") return sendJson(res, auditListApi(req));
      if (req.method === "GET" && url.pathname === "/api/admin/counts") return sendJson(res, await adminCountsApi(req));
      if (req.method === "GET" && url.pathname === "/api/orders") return sendJson(res, listOrders(req));
      if (req.method === "GET" && url.pathname === "/api/settings/meta") return sendJson(res, { status: 200, body: { ok: true, updatedAt: serverSettings.updatedAt, keys: Object.keys(serverSettings.data) } });
      if (req.method === "GET" && url.pathname === "/api/settings") return sendJson(res, { status: 200, body: { ok: true, updatedAt: serverSettings.updatedAt, settings: publicSettings(req) } });
      if (req.method === "GET" && url.pathname === "/api/track") return sendJson(res, trackOrderApi(req, url));
      if (req.method === "GET" && url.pathname === "/api/credits") return sendJson(res, getCreditsApi(req, url));
      if (req.method === "GET" && url.pathname === "/api/credits/list") return sendJson(res, listCreditsApi(req));
      if (req.method === "GET" && url.pathname === "/api/media") return sendJson(res, mediaListApi(req, false));
      if (req.method === "GET" && url.pathname === "/api/admin/media") return sendJson(res, mediaListApi(req, true));
      if (req.method === "GET" && url.pathname.startsWith("/api/media/")) return serveMediaBytes(req, res, url.pathname.slice(11), false);
      if (req.method === "GET" && url.pathname.startsWith("/api/admin/media/")) return serveMediaBytes(req, res, url.pathname.slice(17), true);
      if (req.method === "GET" && url.pathname === "/api/reviews") return sendJson(res, reviewListApi(req, url, false));
      if (req.method === "GET" && url.pathname === "/api/admin/reviews") return sendJson(res, reviewListApi(req, url, true));
      if (req.method === "GET" && url.pathname === "/api/deleted-products") return sendJson(res, publicDeletedProductsApi(req));
      if (req.method === "GET" && url.pathname === "/api/admin/deleted-products") return sendJson(res, adminDeletedProductsApi(req));
      if (req.method === "GET" && url.pathname === "/api/customer/me") return sendJson(res, customerMeApi(req));
      if (req.method === "GET" && url.pathname === "/api/customer/orders") return sendJson(res, customerOrdersApi(req));
      if (req.method === "GET" && url.pathname === "/api/admin/customers") return sendJson(res, adminCustomersApi(req));
      if (req.method === "GET" && url.pathname === "/api/sales/active") return sendJson(res, salesActiveApi(req));
      if (req.method === "GET" && url.pathname === "/api/admin/sales") return sendJson(res, saleListApi(req));
      if (req.method === "GET" && url.pathname === "/api/admin/sales/analytics") return sendJson(res, saleAnalyticsApi(req));
      if (req.method === "GET" && url.pathname === "/api/payments/razorpay/config") return sendJson(res, razorpayConfigApi(req));
      if (req.method === "GET" && url.pathname === "/api/invoice") {
        if (!requireAdmin(req)) return sendJson(res, { status: 401, body: { ok: false, error: "Admin login dobara karein" } });
        const invId = String(url.searchParams.get("id") || "").trim().slice(0, 40);
        const invRec = serverOrders.find((x) => x.id === invId);
        if (!invRec) return sendJson(res, { status: 404, body: { ok: false } });
        const invPdf = await makeInvoicePDF(invRec);
        if (!invPdf || !invPdf.length) return sendJson(res, { status: 500, body: { ok: false } });
        res.writeHead(200, { "Content-Type": "application/pdf", "Content-Disposition": 'attachment; filename="' + safeInvoiceFilename(invId) + '"', "Content-Length": invPdf.length, "Cache-Control": "no-store" });
        return res.end(invPdf);
      }
      if (req.method === "OPTIONS" && co) { res.writeHead(204); return res.end(); }
      if (req.method !== "POST") return sendJson(res, { status: 405, body: { ok: false } });
      if (!sameOrigin(req) && !co) return sendJson(res, { status: 403, body: { ok: false } }); // Origin "null" and unknown origins are rejected
      if (url.pathname === "/api/payments/razorpay/webhook") return sendJson(res, await razorpayWebhookApi(req)); // raw body: HMAC is over exact bytes
      const BODY_LIMITS = { "/api/admin/open-code": 2000, "/api/otp/request": 8000, "/api/otp/verify": 2000, "/api/admin/login/status": 2000, "/api/admin/login/review": 2000, "/api/admin/logout": 2000, "/api/admin/sessions/revoke": 2000, "/api/admin/sessions/revoke-others": 2000, "/api/admin/sessions/revoke-all": 2000, "/api/order": 1000000, "/api/order/cancel-customer": 8000, "/api/order/stage": 1000000, "/api/order/cancel": 1000000, "/api/order/refund-sent": 2000, "/api/order/delete": 2000, "/api/credits/gift-given": 2000, "/api/admin/settings": 5000000, "/api/admin/activity": 2000, "/api/admin/stepup/request": 2000, "/api/admin/stepup/verify": 2000, "/api/admin/media/photo": 800000, "/api/admin/media/poster": 800000, "/api/admin/media/video-url": 4000, "/api/admin/media/video-upload": 22000000, "/api/admin/media/update": 4000, "/api/admin/media/delete": 2000, "/api/reviews": 4000, "/api/admin/reviews/moderate": 2000, "/api/payments/razorpay/verify": 2000, "/api/payments/razorpay/create-order": 4000, "/api/admin/products/delete": 2000, "/api/admin/products/restore": 2000, "/api/admin/products/permanent-delete": 2000, "/api/customer/signup/request": 4000, "/api/customer/signup/verify": 2000, "/api/customer/login": 2000, "/api/customer/logout": 2000, "/api/customer/profile": 2000, "/api/customer/password-reset/request": 2000, "/api/customer/password-reset/confirm": 2000, "/api/customer/delete": 2000, "/api/admin/customers/disable": 2000, "/api/admin/customers/reactivate": 2000, "/api/admin/customers/delete": 2000, "/api/admin/sales/create": 60000, "/api/admin/sales/update": 60000, "/api/admin/sales/delete": 2000, "/api/admin/sales/duplicate": 2000, "/api/admin/sales/toggle": 2000, "/api/sales/validate-coupon": 2000, "/api/count": 500 };
      if (!(url.pathname in BODY_LIMITS)) return sendJson(res, { status: 404, body: { ok: false } });
      if (!/^application\/json\s*(;.*)?$/i.test(String(req.headers["content-type"] || "")))
        return sendJson(res, { status: 415, body: { ok: false, error: "Galat request" } });
      const parsed = await readJsonBody(req, BODY_LIMITS[url.pathname]);
      if (parsed.error) return sendJson(res, parsed.error);
      const body = parsed.body;
      if (url.pathname === "/api/admin/open-code") return sendJson(res, openCodeApi(req, body));
      if (url.pathname === "/api/otp/request") return sendJson(res, await requestOtp(body, clientIp(req), req));
      if (url.pathname === "/api/otp/verify") return sendJson(res, await verifyOtp(body, req));
      if (url.pathname === "/api/admin/login/status") return sendJson(res, await loginStatusApi(body, clientIp(req)));
      if (url.pathname === "/api/admin/login/review") return sendJson(res, await loginReviewApi(body));
      if (url.pathname === "/api/admin/logout") return sendJson(res, await adminLogoutApi(req));
      if (url.pathname === "/api/admin/sessions/revoke") return sendJson(res, await revokeSessionApi(req, body));
      if (url.pathname === "/api/admin/sessions/revoke-others") return sendJson(res, await revokeOthersApi(req));
      if (url.pathname === "/api/admin/sessions/revoke-all") return sendJson(res, await revokeAllApi(req, body));
      if (url.pathname === "/api/admin/activity") return sendJson(res, await adminActivityApi(req));
      if (url.pathname === "/api/admin/stepup/request") return sendJson(res, await stepupRequestApi(req, body));
      if (url.pathname === "/api/admin/stepup/verify") return sendJson(res, stepupVerifyApi(req, body));
      if (url.pathname === "/api/count") return sendJson(res, await countApi(req, body));
      if (url.pathname === "/api/order") return sendJson(res, await handleOrder(body, req));
      if (url.pathname === "/api/order/cancel-customer") return sendJson(res, await cancelCustomerOrderApi(req, body));
      if (url.pathname === "/api/order/stage") return sendJson(res, await setOrderStageApi(req, body));
      if (url.pathname === "/api/order/cancel") return sendJson(res, await cancelOrderApi(req, body));
      if (url.pathname === "/api/order/refund-sent") return sendJson(res, await refundSentApi(req, body));
      if (url.pathname === "/api/order/delete") return sendJson(res, await deleteOrderApi(req, body));
      if (url.pathname === "/api/credits/gift-given") return sendJson(res, await giftGivenApi(req, body));
      if (url.pathname === "/api/admin/settings") return sendJson(res, await saveSettingsApi(req, body));
      if (url.pathname === "/api/admin/media/photo") return sendJson(res, await mediaPhotoApi(req, body, "photo"));
      if (url.pathname === "/api/admin/media/poster") return sendJson(res, await mediaPhotoApi(req, body, "poster"));
      if (url.pathname === "/api/admin/media/video-url") return sendJson(res, await mediaVideoUrlApi(req, body));
      if (url.pathname === "/api/admin/media/video-upload") return sendJson(res, await mediaVideoUploadApi(req, body));
      if (url.pathname === "/api/admin/media/update") return sendJson(res, await mediaUpdateApi(req, body));
      if (url.pathname === "/api/admin/media/delete") return sendJson(res, await mediaDeleteApi(req, body));
      if (url.pathname === "/api/reviews") return sendJson(res, await reviewSubmitApi(req, body));
      if (url.pathname === "/api/admin/reviews/moderate") return sendJson(res, await reviewModerateApi(req, body));
      if (url.pathname === "/api/admin/products/delete") return sendJson(res, await productDeleteApi(req, body, false));
      if (url.pathname === "/api/admin/products/restore") return sendJson(res, await productRestoreApi(req, body));
      if (url.pathname === "/api/admin/products/permanent-delete") return sendJson(res, await productDeleteApi(req, body, true));
      if (url.pathname === "/api/customer/signup/request") return sendJson(res, await customerSignupRequestApi(req, body));
      if (url.pathname === "/api/customer/signup/verify") return sendJson(res, await customerSignupVerifyApi(req, body));
      if (url.pathname === "/api/customer/login") return sendJson(res, await customerLoginApi(req, body));
      if (url.pathname === "/api/customer/logout") return sendJson(res, customerLogoutApi(req));
      if (url.pathname === "/api/customer/profile") return sendJson(res, await customerProfileApi(req, body));
      if (url.pathname === "/api/customer/password-reset/request") return sendJson(res, await customerResetRequestApi(req, body));
      if (url.pathname === "/api/customer/password-reset/confirm") return sendJson(res, await customerResetConfirmApi(req, body));
      if (url.pathname === "/api/customer/delete") return sendJson(res, await customerDeleteApi(req, body));
      if (url.pathname === "/api/admin/customers/disable") return sendJson(res, await adminCustomerActionApi(req, body, "disable"));
      if (url.pathname === "/api/admin/customers/reactivate") return sendJson(res, await adminCustomerActionApi(req, body, "reactivate"));
      if (url.pathname === "/api/admin/customers/delete") return sendJson(res, await adminCustomerActionApi(req, body, "delete"));
      if (url.pathname === "/api/admin/sales/create") return sendJson(res, await saleCreateApi(req, body));
      if (url.pathname === "/api/admin/sales/update") return sendJson(res, await saleUpdateApi(req, body));
      if (url.pathname === "/api/admin/sales/delete") return sendJson(res, await saleDeleteApi(req, body));
      if (url.pathname === "/api/admin/sales/duplicate") return sendJson(res, await saleDuplicateApi(req, body));
      if (url.pathname === "/api/admin/sales/toggle") return sendJson(res, await saleToggleApi(req, body));
      if (url.pathname === "/api/sales/validate-coupon") return sendJson(res, saleValidateCouponApi(req, body));
      if (url.pathname === "/api/payments/razorpay/verify") return sendJson(res, razorpayVerifyApi(req, body));
      if (url.pathname === "/api/payments/razorpay/create-order") return sendJson(res, razorpayCreateOrderApi());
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
  const mail = [BREVO_KEY ? "Brevo ON" : "", RESEND_KEY ? "Resend ON" : ""].filter(Boolean).join(" + ") || (NK_DEV_MAIL ? "DEV console (NK_DEV_MAIL=1, local test only)" : "NOT set — mail will FAIL CLOSED");
  console.log("====================================================");
  console.log("  NAI KALA v10 — server (real email OTP)");
  console.log(`  Site: http://localhost:${PORT}`);
  console.log(`  Mail: ${mail}`);
  console.log(`  Redis: ${redisOn ? "Upstash ON (durable store)" : "OFF - memory + data/*.json only (set UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN for durability)"}`);
  console.log(adminConfigured() ? "  Admin: ADMIN_EMAIL set (Google reCAPTCHA v2 + OTP + email approve/deny)" : "  WARNING: ADMIN_EMAIL is not set — Admin login is DISABLED (fail closed), the shop still serves customers");
  console.log(recaptchaConfigured() ? "  Google reCAPTCHA: keys set" : "  WARNING: RECAPTCHA_SITE_KEY / RECAPTCHA_SECRET_KEY missing — Admin login is DISABLED (fail closed), the shop still serves customers");
  console.log("====================================================");
});
