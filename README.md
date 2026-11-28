# Nai Kala v10 — Render-ready server (real email OTP)

Ye project Nai Kala Preview v10 website ko ek Node server se chalata hai.
Site wahi ek file hai (`public/index.html`) — catalogue, prices, UPI,
design sab kuch waisa hi hai. Farak sirf itna hai: **OTP ab asli email
par jata hai** — code screen par nahi dikhta.

## Local run

```bash
npm install
npm start
```

Browser mein kholo: **http://localhost:8000**
(Port badalna ho to `PORT=3000 npm start` — Render apna PORT khud deta hai.)

Band karne ke liye `Ctrl+C` dabao.

## APIs

- `POST /api/otp/request` `{kind:'admin'|'wholesale'|'me', email}` —
  6-digit OTP bhejta hai (5 minute valid, 30 second resend limit, max 5
  verify tries). `kind:'admin'` hamesha `ADMIN_EMAIL` par bhejta hai,
  chahe body mein kuch bhi ho. Baaki kinds us email par bhejte hain jo
  user ne signup/login mein likhi thi. Code kabhi response mein nahi aata.
- `POST /api/otp/verify` `{kind, email, otp}` — ek baar use hone wala OTP
  check karta hai.
- `POST /api/order` `{order:{...}}` — order ki details admin email par
  bhejta hai. Mail fail bhi ho to checkout kabhi nahi rukta — hamesha
  `{ok:true}` milta hai.
- `GET /api/health` — mail mode batata hai (`resend` / `smtp` / `console`).

## Environment variables

| Variable | Kya hai |
|---|---|
| `RESEND_API_KEY` | Resend API key (asli email bhejne ke liye). Render dashboard → Environment mein daalein. |
| `ADMIN_EMAIL` | Admin OTP + order mails yahin aate hain. Default: `naikalalluxury@gmail.com` |
| `CONTACT_EMAIL` | Site par dikhne wala contact email. Default: `adminnaikala8@gmail.com` |
| `SMTP_USER` / `SMTP_PASS` | Gmail SMTP (optional, Resend ke badle ya backup). Gmail App Password chahiye (16 digit), normal password nahi. |
| `PORT` | Local run ke liye. Render khud set karta hai. |

## Asli email ke liye kya chahiye

Bina `RESEND_API_KEY` (ya SMTP) ke server **testing mode** mein chalta hai:
OTP aur order mails email par nahi jate — code sirf **server ke console
(log)** mein dikhta hai. Site aur OTP flow phir bhi kaam karte hain.

Asli email ke liye Render dashboard mein `RESEND_API_KEY` daalni hai
(API key kabhi chat ya file mein mat likhna).

**Ek zaroori baat:** Resend ka free test sender (`onboarding@resend.dev`)
sirf account owner ki apni inbox (`naikalalluxury@gmail.com`) tak mail
bhej sakta hai. Isliye:
- Admin OTP (owner ki inbox) — Resend se chal jayega.
- Wholesale / customer OTP (unki apni email par) — ke liye ya to
  Resend mein apni domain verify karni hogi, ya Gmail SMTP
  (`SMTP_USER` + `SMTP_PASS` App Password) set karna hoga.

## Render deploy

Repo mein `render.yaml` hai (free plan web service). Render dashboard →
New → Blueprint → repo chuniye → Apply. `RESEND_API_KEY` dashboard mein
daalne ke baad service redeploy hogi.
