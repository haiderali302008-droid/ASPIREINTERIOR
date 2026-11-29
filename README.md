# ASPIRE INTERIORS — Business Website, Booking System & Admin Dashboard

Production web application for **ASPIRE INTERIORS** (Kadhar / Phalia, Punjab, Pakistan), covering 3D wallpaper installation, PVC ceiling, China ceiling, gypsum board ceiling, vinyl flooring, interior painting, decorative wall finishes, and interior decoration.

## Folder Structure

- `server.ts` — Express server with public APIs, atomic booking engine, admin authentication, media upload handling, SEO routes (`/sitemap.xml`, `/robots.txt`), and Vite SSR/static serving.
- `server/db.ts` — Relational SQLite (`node:sqlite`) schema with foreign keys, indexes, partial unique slot constraints, and factual seed data.
- `server/auth.ts` — `scrypt` password hashing, HMAC-SHA256 Bearer sessions with server-side revocation, and rate limiting.
- `server/slots.ts` — `Asia/Karachi` (PKT) calendar/slot generation, break & buffer handling, and atomic `BEGIN IMMEDIATE` booking/rescheduling transactions.
- `server/notifications.ts` — Notification readiness & optional webhook dispatch.
- `supabase/migrations/001_initial_schema.sql` — Complete Supabase PostgreSQL schema, indexes, unique slot guards, and Row Level Security (RLS) policies.
- `src/` — React + TypeScript + Tailwind CSS frontend (`pages/`, `components/`, `components/admin/`, `context/`).

## First-Time Owner Configuration Checklist

1. **Claim Admin Account**: Visit `/admin` on first launch and create your administrator email and password (or set `ADMIN_INITIAL_PASSWORD` in server environment variables).
2. **Confirm Working Hours**: Open **Admin → Hours & Blocked Dates** to confirm daily opening/closing times, breaks, appointment durations, buffer time, and upcoming holidays.
3. **Upload Real Project Photos**: Open **Admin → Gallery & Projects** to upload real completed interior photographs (and Before/After comparisons) and uncheck *Label as Sample Concept*.
4. **Review Services & Content**: Edit service descriptions/durations under **Admin → Services**, and update contact info, hero copy, or logo under **Admin → Website & Profile**.
5. **Optional Notification Providers**: Configure `WHATSAPP_WEBHOOK_URL` / `WHATSAPP_API_TOKEN` or `SMTP_*` environment variables if you want automated webhook/email dispatch in addition to WhatsApp click-to-chat.

## Running Locally & Deploying

```bash
npm install
npm run dev      # Starts Express + Vite on port 3000
npm run lint     # TypeScript check
npm run build    # Production frontend bundle
npm start        # Production server (NODE_ENV=production tsx server.ts)
```

## Supabase PostgreSQL Migration

If deploying with an external Supabase project:
1. Create a Supabase project and run `supabase/migrations/001_initial_schema.sql` in the SQL Editor.
2. Create a public storage bucket (e.g. `aspire-media`) for uploaded images.
3. Set `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` exclusively in server-side environment variables (never in client `VITE_` variables).
