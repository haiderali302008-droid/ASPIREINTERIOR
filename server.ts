import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createServer as createViteServer } from 'vite';
import { db, initDatabase, getSettingsMap, logAdminActivity, UPLOADS_PATH } from './server/db.ts';
import {
  hashPassword,
  verifyPassword,
  signSessionToken,
  verifySessionToken,
  revokeSessionToken,
  requireAdmin,
  rateLimit,
} from './server/auth.ts';
import {
  computeAvailabilityForDate,
  createBookingAtomic,
  rescheduleBookingAtomic,
  getKarachiNow,
  normalizePhone,
  parseTimeToMinutes,
  formatTime12h,
  PK_TIMEZONE,
} from './server/slots.ts';
import { dispatchBookingNotifications } from './server/notifications.ts';

initDatabase();

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

app.set('trust proxy', 1);
app.use(express.json({ limit: '12mb' }));

// Security headers for iframe-compatible operation
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// Helper: validate and save base64 data-URL image safely
function saveBase64Image(dataUrl: string, prefix = 'img'): string {
  const match = /^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(dataUrl.trim());
  if (!match) {
    throw new Error('Only JPEG, PNG, and WebP images are allowed.');
  }
  const mime = match[1];
  const base64Body = match[2];
  const buffer = Buffer.from(base64Body, 'base64');
  if (buffer.length === 0 || buffer.length > 4 * 1024 * 1024) {
    throw new Error('Image size must be under 4 MB.');
  }

  // Magic-byte verification
  const isJpeg = buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  const isPng =
    buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47;
  const isWebp =
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP';

  if (
    (mime === 'image/jpeg' && !isJpeg) ||
    (mime === 'image/png' && !isPng) ||
    (mime === 'image/webp' && !isWebp)
  ) {
    throw new Error('Uploaded file content does not match image format.');
  }

  const ext = mime === 'image/png' ? 'png' : mime === 'image/webp' ? 'webp' : 'jpg';
  const filename = `${prefix}_${Date.now()}_${crypto.randomBytes(6).toString('hex')}.${ext}`;
  const targetPath = path.resolve(UPLOADS_PATH, filename);
  if (!targetPath.startsWith(UPLOADS_PATH + path.sep)) {
    throw new Error('Invalid upload target path.');
  }

  fs.writeFileSync(targetPath, buffer);
  return `/uploads/${filename}`;
}

// Safe uploaded file serving
app.get('/uploads/:filename', (req, res) => {
  const rawName = String(req.params.filename || '');
  if (!/^[a-zA-Z0-9._-]+$/.test(rawName)) {
    res.status(400).send('Invalid filename');
    return;
  }
  const resolved = path.resolve(UPLOADS_PATH, rawName);
  if (!resolved.startsWith(UPLOADS_PATH + path.sep) || !fs.existsSync(resolved)) {
    res.status(404).send('Not found');
    return;
  }
  res.setHeader('Cache-Control', 'public, max-age=86400');
  res.sendFile(resolved);
});

// =============================================================================
// SEO: SITEMAP.XML & ROBOTS.TXT
// =============================================================================
app.get('/robots.txt', (req, res) => {
  const baseUrl = process.env.APP_URL || `${req.protocol}://${req.get('host')}`;
  res.type('text/plain').send(
    `User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api/\n\nSitemap: ${baseUrl.replace(/\/$/, '')}/sitemap.xml\n`
  );
});

app.get('/sitemap.xml', (req, res) => {
  const baseUrl = (process.env.APP_URL || `${req.protocol}://${req.get('host')}`).replace(/\/$/, '');
  const services = db
    .prepare('SELECT slug, updated_at FROM services WHERE is_active = 1 ORDER BY display_order ASC')
    .all() as Array<{ slug: string; updated_at: string }>;

  const staticPaths = [
    '/',
    '/about',
    '/services',
    '/projects',
    '/gallery',
    '/book',
    '/contact',
    '/privacy-policy',
    '/terms',
  ];

  const urls = [
    ...staticPaths.map((p) => `<url><loc>${baseUrl}${p}</loc><changefreq>weekly</changefreq></url>`),
    ...services.map(
      (s) => `<url><loc>${baseUrl}/services/${s.slug}</loc><changefreq>weekly</changefreq></url>`
    ),
  ];

  res.type('application/xml').send(
    `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.join('\n')}\n</urlset>`
  );
});

// =============================================================================
// PUBLIC API
// =============================================================================
app.get('/api/public/bootstrap', (_req, res) => {
  const settings = getSettingsMap();
  // Never expose admin_notification_email publicly
  const { admin_notification_email: _hidden, ...publicSettings } = settings;

  const services = db
    .prepare(`
      SELECT id, slug, title, short_description, detailed_description, benefits_json,
             image_url, duration_minutes, is_specialty, display_order
      FROM services
      WHERE is_active = 1
      ORDER BY display_order ASC, id ASC
    `)
    .all() as Array<{
      id: number;
      slug: string;
      title: string;
      short_description: string;
      detailed_description: string;
      benefits_json: string;
      image_url: string;
      duration_minutes: number;
      is_specialty: number;
      display_order: number;
    }>;

  const parsedServices = services.map((s) => ({
    ...s,
    benefits: JSON.parse(s.benefits_json || '[]') as string[],
    is_specialty: s.is_specialty === 1,
  }));

  const categories = db
    .prepare('SELECT id, name, slug, display_order FROM project_categories ORDER BY display_order ASC, id ASC')
    .all();

  const gallery = db
    .prepare(`
      SELECT g.id, g.title, g.category_id, c.name as category_name, c.slug as category_slug,
             g.description, g.location, g.image_url, g.before_image_url, g.after_image_url,
             g.is_sample_showcase, g.is_featured, g.display_order
      FROM gallery g
      LEFT JOIN project_categories c ON c.id = g.category_id
      WHERE g.is_published = 1
      ORDER BY g.display_order ASC, g.id DESC
    `)
    .all();

  const hours = db
    .prepare(`
      SELECT day_of_week, day_name, is_open, open_time, close_time, break_start, break_end,
             appointment_duration_minutes, booking_interval_minutes, min_advance_hours, max_advance_days
      FROM business_hours
      ORDER BY CASE WHEN day_of_week = 0 THEN 7 ELSE day_of_week END ASC
    `)
    .all();

  res.json({
    settings: publicSettings,
    services: parsedServices,
    categories,
    gallery,
    businessHours: hours,
    timezone: PK_TIMEZONE,
    karachiNow: getKarachiNow(),
  });
});

app.get('/api/availability', (req, res) => {
  const dateStr = String(req.query.date || '');
  const serviceId = req.query.serviceId ? Number(req.query.serviceId) : null;
  const result = computeAvailabilityForDate(dateStr, serviceId);
  res.json(result);
});

app.get('/api/availability/month', (req, res) => {
  const year = Number(req.query.year);
  const month = Number(req.query.month); // 1-12
  const serviceId = req.query.serviceId ? Number(req.query.serviceId) : null;

  if (!Number.isInteger(year) || !Number.isInteger(month) || month < 1 || month > 12) {
    res.status(400).json({ error: 'Valid year and month (1-12) are required.' });
    return;
  }

  const daysInMonth = new Date(Date.UTC(year, month, 0)).getUTCDate();
  const days: Array<{
    date: string;
    isOpen: boolean;
    availableCount: number;
    reason: string;
  }> = [];

  for (let d = 1; d <= daysInMonth; d++) {
    const dateStr = `${year}-${String(month).padStart(2, '0')}-${String(d).padStart(2, '0')}`;
    const info = computeAvailabilityForDate(dateStr, serviceId);
    const availableCount = info.slots.filter((s) => s.available).length;
    days.push({
      date: dateStr,
      isOpen: info.isOpen && availableCount > 0,
      availableCount,
      reason: !info.isOpen ? info.reason : availableCount === 0 ? 'Fully booked' : '',
    });
  }

  res.json({ year, month, timezone: PK_TIMEZONE, days });
});

app.post('/api/public/upload-photo', rateLimit('public-upload', 15, 60_000), (req, res) => {
  try {
    const { dataUrl } = req.body as { dataUrl?: string };
    if (!dataUrl || typeof dataUrl !== 'string') {
      res.status(400).json({ error: 'Image payload is required.' });
      return;
    }
    const url = saveBase64Image(dataUrl, 'booking');
    res.json({ url });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to upload image.' });
  }
});

app.post('/api/bookings', rateLimit('create-booking', 10, 60_000), async (req, res) => {
  try {
    const body = req.body as Record<string, unknown>;

    // Honeypot anti-spam trap
    if (typeof body.website_url === 'string' && body.website_url.trim().length > 0) {
      res.status(400).json({ error: 'Invalid form submission.' });
      return;
    }

    const customerName = String(body.customerName || '').trim();
    const phone = String(body.phone || '').trim();
    const whatsappNumber = String(body.whatsappNumber || '').trim();
    const email = String(body.email || '').trim();
    const serviceId = Number(body.serviceId);
    const projectLocation = String(body.projectLocation || '').trim();
    const appointmentDate = String(body.appointmentDate || '').trim();
    const appointmentTime = String(body.appointmentTime || '').trim();
    const appointmentType = String(body.appointmentType || '').trim();
    const projectDescription = String(body.projectDescription || '').trim();
    const additionalNotes = String(body.additionalNotes || '').trim();
    const attachmentUrls = Array.isArray(body.attachmentUrls)
      ? body.attachmentUrls.filter((u): u is string => typeof u === 'string' && u.startsWith('/uploads/')).slice(0, 3)
      : [];

    if (customerName.length < 2 || customerName.length > 100) {
      res.status(400).json({ error: 'Please enter your full name (2-100 characters).' });
      return;
    }
    const phoneDigits = normalizePhone(phone);
    if (phoneDigits.length < 10 || phoneDigits.length > 15) {
      res.status(400).json({ error: 'Please enter a valid phone number.' });
      return;
    }
    if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }
    if (!Number.isInteger(serviceId) || serviceId <= 0) {
      res.status(400).json({ error: 'Please select a valid service.' });
      return;
    }
    if (projectLocation.length < 2 || projectLocation.length > 180) {
      res.status(400).json({ error: 'Please enter your project location or city.' });
      return;
    }
    if (!/^\d{4}-\d{2}-\d{2}$/.test(appointmentDate)) {
      res.status(400).json({ error: 'Please select a valid appointment date.' });
      return;
    }
    if (parseTimeToMinutes(appointmentTime) < 0) {
      res.status(400).json({ error: 'Please select a valid time slot.' });
      return;
    }
    if (
      appointmentType !== 'In-Store Consultation' &&
      appointmentType !== 'Site Visit' &&
      appointmentType !== 'Design Consultation'
    ) {
      res.status(400).json({ error: 'Please select a valid appointment type.' });
      return;
    }
    if (projectDescription.length < 5 || projectDescription.length > 2000) {
      res.status(400).json({ error: 'Please describe your project requirements (minimum 5 characters).' });
      return;
    }

    const booking = createBookingAtomic({
      customerName,
      phone,
      whatsappNumber,
      email,
      serviceId,
      projectLocation,
      appointmentDate,
      appointmentTime,
      appointmentType,
      projectDescription,
      additionalNotes,
      attachmentUrls,
      notificationStatusJson: JSON.stringify({ pending: true }),
    });

    const notificationStatus = await dispatchBookingNotifications({
      referenceNumber: booking.reference_number,
      customerName,
      phone,
      email,
      serviceTitle: booking.service_title_snapshot,
      appointmentDate: booking.appointment_date,
      appointmentTime: formatTime12h(booking.appointment_time),
      appointmentType,
      projectLocation,
    });

    db.prepare('UPDATE bookings SET notification_status_json = ? WHERE id = ?').run(
      JSON.stringify(notificationStatus),
      booking.id
    );

    res.status(201).json({
      booking: {
        reference_number: booking.reference_number,
        customer_name: customerName,
        phone,
        service_title: booking.service_title_snapshot,
        appointment_date: booking.appointment_date,
        appointment_time: booking.appointment_time,
        appointment_time_label: formatTime12h(booking.appointment_time),
        appointment_type: appointmentType,
        project_location: projectLocation,
        status: booking.status,
        notification_status: notificationStatus,
      },
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unable to complete booking.';
    const isConflict =
      message.includes('Already booked') ||
      message.includes('no longer available') ||
      message.includes('overlaps') ||
      message.includes('UNIQUE');
    res.status(isConflict ? 409 : 400).json({ error: message });
  }
});

app.post('/api/bookings/lookup', rateLimit('lookup-booking', 15, 60_000), (req, res) => {
  const { referenceNumber, phone } = req.body as { referenceNumber?: string; phone?: string };
  const ref = String(referenceNumber || '').trim().toUpperCase();
  const phoneNorm = normalizePhone(String(phone || ''));

  if (!ref || phoneNorm.length < 8) {
    res.status(400).json({ error: 'Booking reference number and phone number are both required.' });
    return;
  }

  const row = db
    .prepare(`
      SELECT reference_number, customer_name, service_title_snapshot, project_location,
             appointment_date, appointment_time, duration_minutes, appointment_type,
             status, created_at
      FROM bookings
      WHERE reference_number = ? AND phone_normalized = ?
    `)
    .get(ref, phoneNorm) as
    | {
        reference_number: string;
        customer_name: string;
        service_title_snapshot: string;
        project_location: string;
        appointment_date: string;
        appointment_time: string;
        duration_minutes: number;
        appointment_type: string;
        status: string;
        created_at: string;
      }
    | undefined;

  if (!row) {
    res.status(404).json({ error: 'No booking found matching that reference number and phone number.' });
    return;
  }

  res.json({
    booking: {
      ...row,
      appointment_time_label: formatTime12h(row.appointment_time),
    },
  });
});

app.post('/api/contact', rateLimit('contact-form', 10, 60_000), (req, res) => {
  const body = req.body as Record<string, unknown>;
  if (typeof body.website_url === 'string' && body.website_url.trim().length > 0) {
    res.status(400).json({ error: 'Invalid submission.' });
    return;
  }

  const name = String(body.name || '').trim();
  const phone = String(body.phone || '').trim();
  const email = String(body.email || '').trim();
  const subject = String(body.subject || '').trim();
  const message = String(body.message || '').trim();

  if (name.length < 2 || name.length > 100) {
    res.status(400).json({ error: 'Please enter your name.' });
    return;
  }
  if (normalizePhone(phone).length < 10) {
    res.status(400).json({ error: 'Please enter a valid phone number.' });
    return;
  }
  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    res.status(400).json({ error: 'Please enter a valid email address.' });
    return;
  }
  if (subject.length < 2 || subject.length > 160) {
    res.status(400).json({ error: 'Please enter a subject.' });
    return;
  }
  if (message.length < 5 || message.length > 3000) {
    res.status(400).json({ error: 'Please enter your message (minimum 5 characters).' });
    return;
  }

  const result = db
    .prepare(`
      INSERT INTO contact_messages (name, phone, email, subject, message)
      VALUES (?, ?, ?, ?, ?)
    `)
    .run(name, phone, email, subject, message);

  res.status(201).json({ id: Number(result.lastInsertRowid), status: 'New' });
});

// =============================================================================
// ADMIN AUTHENTICATION
// =============================================================================
app.get('/api/admin/auth/status', (req, res) => {
  const countRow = db.prepare('SELECT COUNT(*) as cnt FROM admin_users').get() as { cnt: number };
  const envPasscodeSet = Boolean(process.env.ADMIN_INITIAL_PASSWORD && process.env.ADMIN_INITIAL_PASSWORD.trim().length > 0);
  const needsSetup = countRow.cnt === 0 && !envPasscodeSet;

  const authHeader = req.headers.authorization;
  let admin = null;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    admin = verifySessionToken(authHeader.slice(7).trim());
  }

  res.json({
    needsSetup,
    envOverrideActive: envPasscodeSet,
    authenticated: Boolean(admin),
    admin,
  });
});

app.post('/api/admin/auth/setup', rateLimit('admin-setup', 10, 60_000), (req, res) => {
  const envPasscode = process.env.ADMIN_INITIAL_PASSWORD?.trim();
  if (envPasscode) {
    res.status(403).json({ error: 'Setup is disabled when ADMIN_INITIAL_PASSWORD environment secret is configured.' });
    return;
  }

  const countRow = db.prepare('SELECT COUNT(*) as cnt FROM admin_users').get() as { cnt: number };
  if (countRow.cnt > 0) {
    res.status(409).json({ error: 'Administrator account already exists. Please sign in.' });
    return;
  }

  const { name, email, password } = req.body as { name?: string; email?: string; password?: string };
  const cleanName = String(name || '').trim();
  const cleanEmail = String(email || '').trim().toLowerCase();
  const cleanPass = String(password || '');

  if (cleanName.length < 2) {
    res.status(400).json({ error: 'Administrator name is required.' });
    return;
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    res.status(400).json({ error: 'Valid administrator email is required.' });
    return;
  }
  if (cleanPass.length < 8) {
    res.status(400).json({ error: 'Password must be at least 8 characters.' });
    return;
  }

  const passwordHash = hashPassword(cleanPass);
  const insert = db
    .prepare(`
      INSERT INTO admin_users (name, email, password_hash, role)
      VALUES (?, ?, ?, 'super_admin')
    `)
    .run(cleanName, cleanEmail, passwordHash);

  const adminId = Number(insert.lastInsertRowid);
  const session = signSessionToken(adminId);
  logAdminActivity(adminId, cleanEmail, 'ADMIN_INITIAL_SETUP', 'admin_users', adminId, 'Initial administrator claimed');

  res.status(201).json({
    token: session.token,
    admin: { id: adminId, name: cleanName, email: cleanEmail, role: 'super_admin' },
  });
});

app.post('/api/admin/auth/login', rateLimit('admin-login', 15, 60_000), (req, res) => {
  const { email, password } = req.body as { email?: string; password?: string };
  const cleanEmail = String(email || '').trim().toLowerCase();
  const cleanPass = String(password || '');

  const envPasscode = process.env.ADMIN_INITIAL_PASSWORD?.trim();
  if (envPasscode && cleanPass === envPasscode) {
    let existing = db
      .prepare('SELECT id, name, email, role FROM admin_users WHERE email = ?')
      .get(cleanEmail || 'owner@aspireinteriors.pk') as
      | { id: number; name: string; email: string; role: 'super_admin' | 'manager' }
      | undefined;

    if (!existing) {
      const anyAdmin = db
        .prepare('SELECT id, name, email, role FROM admin_users ORDER BY id ASC LIMIT 1')
        .get() as { id: number; name: string; email: string; role: 'super_admin' | 'manager' } | undefined;

      if (anyAdmin) {
        existing = anyAdmin;
      } else {
        const created = db
          .prepare('INSERT INTO admin_users (name, email, password_hash, role) VALUES (?, ?, ?, ?)')
          .run('Aspire Owner', cleanEmail || 'owner@aspireinteriors.pk', hashPassword(envPasscode), 'super_admin');
        existing = {
          id: Number(created.lastInsertRowid),
          name: 'Aspire Owner',
          email: cleanEmail || 'owner@aspireinteriors.pk',
          role: 'super_admin',
        };
      }
    }

    const session = signSessionToken(existing.id);
    logAdminActivity(existing.id, existing.email, 'ADMIN_LOGIN', 'admin_users', existing.id, 'Signed in');
    res.json({ token: session.token, admin: existing });
    return;
  }

  const user = db
    .prepare('SELECT id, name, email, password_hash, role FROM admin_users WHERE email = ?')
    .get(cleanEmail) as
    | { id: number; name: string; email: string; password_hash: string; role: 'super_admin' | 'manager' }
    | undefined;

  if (!user || !verifyPassword(cleanPass, user.password_hash)) {
    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }

  const session = signSessionToken(user.id);
  logAdminActivity(user.id, user.email, 'ADMIN_LOGIN', 'admin_users', user.id, 'Signed in');
  res.json({
    token: session.token,
    admin: { id: user.id, name: user.name, email: user.email, role: user.role },
  });
});

app.post('/api/admin/auth/logout', requireAdmin, (req, res) => {
  if (req.admin) {
    revokeSessionToken(req.admin.tokenId);
    logAdminActivity(req.admin.id, req.admin.email, 'ADMIN_LOGOUT', 'admin_users', req.admin.id, 'Signed out');
  }
  res.json({ ok: true });
});

app.post('/api/admin/auth/request-reset', rateLimit('admin-reset', 5, 60_000), (req, res) => {
  const { email } = req.body as { email?: string };
  const cleanEmail = String(email || '').trim().toLowerCase();
  const user = db.prepare('SELECT id, email FROM admin_users WHERE email = ?').get(cleanEmail) as
    | { id: number; email: string }
    | undefined;

  // Always return neutral confirmation; only generate token if account exists
  if (user) {
    const rawToken = crypto.randomBytes(16).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();
    db.prepare('UPDATE admin_users SET reset_token_hash = ?, reset_token_expires_at = ? WHERE id = ?').run(
      tokenHash,
      expiresAt,
      user.id
    );
    logAdminActivity(user.id, user.email, 'PASSWORD_RESET_REQUESTED', 'admin_users', user.id, 'Reset token issued');
    // Note: In production with SMTP configured, email this token instead of logging/returning.
    if (!process.env.SMTP_HOST) {
      console.info(`[ASPIRE ADMIN RESET] One-time recovery code for ${user.email}: ${rawToken}`);
    }
  }

  res.json({
    message:
      'If that administrator email exists, a recovery token has been issued. Check your configured email provider or server logs.',
  });
});

app.post('/api/admin/auth/reset-password', rateLimit('admin-reset-submit', 10, 60_000), (req, res) => {
  const { email, token, newPassword } = req.body as {
    email?: string;
    token?: string;
    newPassword?: string;
  };
  const cleanEmail = String(email || '').trim().toLowerCase();
  const rawToken = String(token || '').trim();
  const pass = String(newPassword || '');

  if (pass.length < 8) {
    res.status(400).json({ error: 'New password must be at least 8 characters.' });
    return;
  }

  const user = db
    .prepare('SELECT id, email, reset_token_hash, reset_token_expires_at FROM admin_users WHERE email = ?')
    .get(cleanEmail) as
    | { id: number; email: string; reset_token_hash: string | null; reset_token_expires_at: string | null }
    | undefined;

  if (!user || !user.reset_token_hash || !user.reset_token_expires_at) {
    res.status(400).json({ error: 'Invalid or expired reset token.' });
    return;
  }

  if (new Date(user.reset_token_expires_at).getTime() < Date.now()) {
    res.status(400).json({ error: 'Reset token has expired.' });
    return;
  }

  const candidateHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  if (!crypto.timingSafeEqual(Buffer.from(candidateHash), Buffer.from(user.reset_token_hash))) {
    res.status(400).json({ error: 'Invalid or expired reset token.' });
    return;
  }

  db.prepare(`
    UPDATE admin_users
    SET password_hash = ?, reset_token_hash = NULL, reset_token_expires_at = NULL, updated_at = datetime('now')
    WHERE id = ?
  `).run(hashPassword(pass), user.id);

  logAdminActivity(user.id, user.email, 'PASSWORD_RESET_COMPLETED', 'admin_users', user.id, 'Password updated via reset token');
  res.json({ ok: true });
});

// =============================================================================
// PROTECTED ADMIN ROUTES
// =============================================================================
app.use('/api/admin', (req, res, next) => {
  // Auth routes handled above
  if (req.path.startsWith('/auth/')) {
    next();
    return;
  }
  requireAdmin(req, res, next);
});

app.post('/api/admin/upload', (req, res) => {
  try {
    const { dataUrl, prefix } = req.body as { dataUrl?: string; prefix?: string };
    if (!dataUrl || typeof dataUrl !== 'string') {
      res.status(400).json({ error: 'Image data is required.' });
      return;
    }
    const safePrefix = String(prefix || 'studio').replace(/[^a-z0-9_-]/gi, '').slice(0, 16) || 'studio';
    const url = saveBase64Image(dataUrl, safePrefix);
    logAdminActivity(req.admin!.id, req.admin!.email, 'MEDIA_UPLOADED', 'uploads', url, safePrefix);
    res.json({ url });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Upload failed.' });
  }
});

app.put('/api/admin/profile', (req, res) => {
  const { name, email, currentPassword, newPassword } = req.body as {
    name?: string;
    email?: string;
    currentPassword?: string;
    newPassword?: string;
  };
  const admin = req.admin!;
  const currentUser = db
    .prepare('SELECT id, name, email, password_hash, role FROM admin_users WHERE id = ?')
    .get(admin.id) as { id: number; name: string; email: string; password_hash: string; role: string };

  const nextName = String(name || currentUser.name).trim();
  const nextEmail = String(email || currentUser.email).trim().toLowerCase();

  if (nextName.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(nextEmail)) {
    res.status(400).json({ error: 'Valid name and email are required.' });
    return;
  }

  let nextHash = currentUser.password_hash;
  if (newPassword && newPassword.trim().length > 0) {
    if (!currentPassword || !verifyPassword(currentPassword, currentUser.password_hash)) {
      res.status(400).json({ error: 'Current password is incorrect.' });
      return;
    }
    if (newPassword.trim().length < 8) {
      res.status(400).json({ error: 'New password must be at least 8 characters.' });
      return;
    }
    nextHash = hashPassword(newPassword.trim());
  }

  try {
    db.prepare(`
      UPDATE admin_users SET name = ?, email = ?, password_hash = ?, updated_at = datetime('now')
      WHERE id = ?
    `).run(nextName, nextEmail, nextHash, admin.id);
    logAdminActivity(admin.id, nextEmail, 'PROFILE_UPDATED', 'admin_users', admin.id, 'Updated profile settings');
    res.json({ admin: { id: admin.id, name: nextName, email: nextEmail, role: currentUser.role } });
  } catch {
    res.status(409).json({ error: 'Email address is already in use.' });
  }
});

app.get('/api/admin/overview', (_req, res) => {
  const pkNow = getKarachiNow();
  const counts = db
    .prepare(`
      SELECT
        COUNT(*) as total,
        SUM(CASE WHEN status = 'Pending' THEN 1 ELSE 0 END) as pending,
        SUM(CASE WHEN status = 'Confirmed' THEN 1 ELSE 0 END) as confirmed,
        SUM(CASE WHEN status = 'Completed' THEN 1 ELSE 0 END) as completed,
        SUM(CASE WHEN status = 'Cancelled' THEN 1 ELSE 0 END) as cancelled,
        SUM(CASE WHEN status = 'Rejected' THEN 1 ELSE 0 END) as rejected
      FROM bookings
    `)
    .get() as Record<string, number>;

  const svcCount = db.prepare('SELECT COUNT(*) as cnt FROM services WHERE is_active = 1').get() as { cnt: number };
  const contactNewCount = db.prepare("SELECT COUNT(*) as cnt FROM contact_messages WHERE status = 'New'").get() as {
    cnt: number;
  };

  const upcoming = db
    .prepare(`
      SELECT id, reference_number, customer_name, phone, service_title_snapshot,
             project_location, appointment_date, appointment_time, appointment_type, status
      FROM bookings
      WHERE appointment_date >= ? AND status IN ('Pending', 'Confirmed')
      ORDER BY appointment_date ASC, start_minutes ASC
      LIMIT 8
    `)
    .all(pkNow.dateStr) as Array<Record<string, unknown>>;

  const recent = db
    .prepare(`
      SELECT id, reference_number, customer_name, phone, service_title_snapshot,
             project_location, appointment_date, appointment_time, appointment_type, status, created_at
      FROM bookings
      ORDER BY id DESC
      LIMIT 8
    `)
    .all() as Array<Record<string, unknown>>;

  const monthlyStats = db
    .prepare(`
      SELECT substr(appointment_date, 1, 7) as month,
             COUNT(*) as total,
             SUM(CASE WHEN status = 'Confirmed' THEN 1 ELSE 0 END) as confirmed,
             SUM(CASE WHEN status = 'Completed' THEN 1 ELSE 0 END) as completed,
             SUM(CASE WHEN status = 'Pending' THEN 1 ELSE 0 END) as pending
      FROM bookings
      GROUP BY substr(appointment_date, 1, 7)
      ORDER BY month ASC
      LIMIT 12
    `)
    .all();

  const dailyActivity = db
    .prepare(`
      SELECT appointment_date as date, COUNT(*) as bookings
      FROM bookings
      GROUP BY appointment_date
      ORDER BY appointment_date DESC
      LIMIT 14
    `)
    .all()
    .reverse();

  res.json({
    stats: {
      totalBookings: counts.total || 0,
      pendingBookings: counts.pending || 0,
      confirmedBookings: counts.confirmed || 0,
      completedBookings: counts.completed || 0,
      cancelledBookings: (counts.cancelled || 0) + (counts.rejected || 0),
      totalServices: svcCount.cnt || 0,
      upcomingAppointments: upcoming.length,
      newContactMessages: contactNewCount.cnt || 0,
    },
    upcoming: upcoming.map((u) => ({
      ...u,
      appointment_time_label: formatTime12h(String(u.appointment_time || '')),
    })),
    recent: recent.map((r) => ({
      ...r,
      appointment_time_label: formatTime12h(String(r.appointment_time || '')),
    })),
    monthlyStats,
    dailyActivity,
    notificationProviders: {
      emailConfigured: Boolean(process.env.SMTP_HOST),
      whatsappWebhookConfigured: Boolean(process.env.WHATSAPP_WEBHOOK_URL),
    },
  });
});

// BOOKINGS CRUD
app.get('/api/admin/bookings', (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  const status = String(req.query.status || '').trim();
  const date = String(req.query.date || '').trim();
  const serviceId = req.query.serviceId ? Number(req.query.serviceId) : null;

  let sql = 'SELECT * FROM bookings WHERE 1=1';
  const params: Array<string | number> = [];

  if (status && status !== 'All') {
    sql += ' AND status = ?';
    params.push(status);
  }
  if (date) {
    sql += ' AND appointment_date = ?';
    params.push(date);
  }
  if (serviceId) {
    sql += ' AND service_id = ?';
    params.push(serviceId);
  }
  if (q) {
    sql +=
      ' AND (LOWER(customer_name) LIKE ? OR LOWER(reference_number) LIKE ? OR LOWER(phone) LIKE ? OR LOWER(project_location) LIKE ?)';
    const like = `%${q}%`;
    params.push(like, like, like, like);
  }

  sql += ' ORDER BY appointment_date DESC, start_minutes DESC, id DESC';

  const rows = db.prepare(sql).all(...params) as Array<Record<string, unknown>>;
  res.json({
    bookings: rows.map((r) => ({
      ...r,
      appointment_time_label: formatTime12h(String(r.appointment_time || '')),
      attachment_urls: JSON.parse(String(r.attachment_urls_json || '[]')),
      notification_status: JSON.parse(String(r.notification_status_json || '{}')),
    })),
  });
});

app.patch('/api/admin/bookings/:id', (req, res) => {
  const id = Number(req.params.id);
  const { status, internalNotes, appointmentDate, appointmentTime } = req.body as {
    status?: string;
    internalNotes?: string;
    appointmentDate?: string;
    appointmentTime?: string;
  };

  const existing = db.prepare('SELECT * FROM bookings WHERE id = ?').get(id) as
    | { id: number; status: string; reference_number: string; appointment_date: string; appointment_time: string }
    | undefined;

  if (!existing) {
    res.status(404).json({ error: 'Booking not found.' });
    return;
  }

  try {
    if (
      appointmentDate &&
      appointmentTime &&
      (appointmentDate !== existing.appointment_date || appointmentTime !== existing.appointment_time)
    ) {
      rescheduleBookingAtomic(id, appointmentDate, appointmentTime);
      logAdminActivity(
        req.admin!.id,
        req.admin!.email,
        'BOOKING_RESCHEDULED',
        'bookings',
        id,
        `${existing.reference_number} -> ${appointmentDate} ${appointmentTime}`
      );
    }

    if (status) {
      const validStatuses = ['Pending', 'Confirmed', 'Completed', 'Cancelled', 'Rejected'];
      if (!validStatuses.includes(status)) {
        res.status(400).json({ error: 'Invalid status value.' });
        return;
      }
      db.prepare("UPDATE bookings SET status = ?, updated_at = datetime('now') WHERE id = ?").run(status, id);
      logAdminActivity(
        req.admin!.id,
        req.admin!.email,
        'BOOKING_STATUS_UPDATED',
        'bookings',
        id,
        `${existing.reference_number}: ${existing.status} -> ${status}`
      );
    }

    if (typeof internalNotes === 'string') {
      db.prepare("UPDATE bookings SET internal_notes = ?, updated_at = datetime('now') WHERE id = ?").run(
        internalNotes,
        id
      );
    }

    const updated = db.prepare('SELECT * FROM bookings WHERE id = ?').get(id) as Record<string, unknown>;
    res.json({
      booking: {
        ...updated,
        appointment_time_label: formatTime12h(String(updated.appointment_time || '')),
        attachment_urls: JSON.parse(String(updated.attachment_urls_json || '[]')),
        notification_status: JSON.parse(String(updated.notification_status_json || '{}')),
      },
    });
  } catch (err) {
    res.status(409).json({ error: err instanceof Error ? err.message : 'Unable to update booking.' });
  }
});

app.delete('/api/admin/bookings/:id', (req, res) => {
  const id = Number(req.params.id);
  const existing = db.prepare('SELECT reference_number FROM bookings WHERE id = ?').get(id) as
    | { reference_number: string }
    | undefined;
  if (!existing) {
    res.status(404).json({ error: 'Booking not found.' });
    return;
  }
  db.prepare('DELETE FROM bookings WHERE id = ?').run(id);
  logAdminActivity(req.admin!.id, req.admin!.email, 'BOOKING_DELETED', 'bookings', id, existing.reference_number);
  res.json({ ok: true });
});

// CONTACT MESSAGES
app.get('/api/admin/contacts', (_req, res) => {
  const rows = db.prepare('SELECT * FROM contact_messages ORDER BY id DESC').all();
  res.json({ contacts: rows });
});

app.patch('/api/admin/contacts/:id', (req, res) => {
  const id = Number(req.params.id);
  const { status, admin_notes } = req.body as { status?: string; admin_notes?: string };
  if (status) {
    db.prepare("UPDATE contact_messages SET status = ?, updated_at = datetime('now') WHERE id = ?").run(status, id);
  }
  if (typeof admin_notes === 'string') {
    db.prepare("UPDATE contact_messages SET admin_notes = ?, updated_at = datetime('now') WHERE id = ?").run(
      admin_notes,
      id
    );
  }
  const updated = db.prepare('SELECT * FROM contact_messages WHERE id = ?').get(id);
  res.json({ contact: updated });
});

app.delete('/api/admin/contacts/:id', (req, res) => {
  const id = Number(req.params.id);
  db.prepare('DELETE FROM contact_messages WHERE id = ?').run(id);
  res.json({ ok: true });
});

// SERVICES CRUD
app.get('/api/admin/services', (_req, res) => {
  const rows = db.prepare('SELECT * FROM services ORDER BY display_order ASC, id ASC').all() as Array<
    Record<string, unknown>
  >;
  res.json({
    services: rows.map((s) => ({
      ...s,
      benefits: JSON.parse(String(s.benefits_json || '[]')),
      is_active: s.is_active === 1,
      is_specialty: s.is_specialty === 1,
    })),
  });
});

app.post('/api/admin/services', (req, res) => {
  const body = req.body as {
    title?: string;
    slug?: string;
    short_description?: string;
    detailed_description?: string;
    benefits?: string[];
    image_url?: string;
    duration_minutes?: number;
    is_active?: boolean;
    is_specialty?: boolean;
    display_order?: number;
  };

  const title = String(body.title || '').trim();
  const slug = String(body.slug || title)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/(^-|-$)/g, '');
  if (!title || !slug) {
    res.status(400).json({ error: 'Service title is required.' });
    return;
  }

  try {
    const result = db
      .prepare(`
        INSERT INTO services (
          slug, title, short_description, detailed_description, benefits_json,
          image_url, duration_minutes, is_active, is_specialty, display_order
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        slug,
        title,
        String(body.short_description || '').trim(),
        String(body.detailed_description || '').trim(),
        JSON.stringify(Array.isArray(body.benefits) ? body.benefits.filter(Boolean) : []),
        String(body.image_url || '/src/assets/images/hero_aspire_living_1795941031700.jpg').trim(),
        Math.max(15, Math.min(480, Number(body.duration_minutes || 60))),
        body.is_active === false ? 0 : 1,
        body.is_specialty ? 1 : 0,
        Number(body.display_order || 10)
      );
    const id = Number(result.lastInsertRowid);
    logAdminActivity(req.admin!.id, req.admin!.email, 'SERVICE_CREATED', 'services', id, title);
    res.status(201).json({ id });
  } catch {
    res.status(409).json({ error: 'A service with this slug already exists.' });
  }
});

app.put('/api/admin/services/:id', (req, res) => {
  const id = Number(req.params.id);
  const body = req.body as {
    title?: string;
    slug?: string;
    short_description?: string;
    detailed_description?: string;
    benefits?: string[];
    image_url?: string;
    duration_minutes?: number;
    is_active?: boolean;
    is_specialty?: boolean;
    display_order?: number;
  };
  const existing = db.prepare('SELECT * FROM services WHERE id = ?').get(id);
  if (!existing) {
    res.status(404).json({ error: 'Service not found.' });
    return;
  }

  const title = String(body.title || '').trim();
  const slug = String(body.slug || title)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/(^-|-$)/g, '');

  try {
    db.prepare(`
      UPDATE services
      SET slug = ?, title = ?, short_description = ?, detailed_description = ?, benefits_json = ?,
          image_url = ?, duration_minutes = ?, is_active = ?, is_specialty = ?, display_order = ?,
          updated_at = datetime('now')
      WHERE id = ?
    `).run(
      slug,
      title,
      String(body.short_description || '').trim(),
      String(body.detailed_description || '').trim(),
      JSON.stringify(Array.isArray(body.benefits) ? body.benefits.filter(Boolean) : []),
      String(body.image_url || '').trim(),
      Math.max(15, Math.min(480, Number(body.duration_minutes || 60))),
      body.is_active ? 1 : 0,
      body.is_specialty ? 1 : 0,
      Number(body.display_order || 0),
      id
    );
    logAdminActivity(req.admin!.id, req.admin!.email, 'SERVICE_UPDATED', 'services', id, title);
    res.json({ ok: true });
  } catch {
    res.status(409).json({ error: 'Duplicate service slug.' });
  }
});

app.delete('/api/admin/services/:id', (req, res) => {
  const id = Number(req.params.id);
  db.prepare('DELETE FROM services WHERE id = ?').run(id);
  logAdminActivity(req.admin!.id, req.admin!.email, 'SERVICE_DELETED', 'services', id, 'Deleted service');
  res.json({ ok: true });
});

// BUSINESS HOURS
app.get('/api/admin/hours', (_req, res) => {
  const rows = db
    .prepare(`
      SELECT * FROM business_hours
      ORDER BY CASE WHEN day_of_week = 0 THEN 7 ELSE day_of_week END ASC
    `)
    .all();
  res.json({ hours: rows });
});

app.put('/api/admin/hours', (req, res) => {
  const { hours } = req.body as {
    hours?: Array<{
      day_of_week: number;
      is_open: boolean | number;
      open_time: string;
      close_time: string;
      break_start?: string;
      break_end?: string;
      appointment_duration_minutes: number;
      booking_interval_minutes: number;
      buffer_minutes: number;
      min_advance_hours: number;
      max_advance_days: number;
    }>;
  };
  if (!Array.isArray(hours)) {
    res.status(400).json({ error: 'Hours array is required.' });
    return;
  }

  const updateStmt = db.prepare(`
    UPDATE business_hours
    SET is_open = ?, open_time = ?, close_time = ?, break_start = ?, break_end = ?,
        appointment_duration_minutes = ?, booking_interval_minutes = ?, buffer_minutes = ?,
        min_advance_hours = ?, max_advance_days = ?, updated_at = datetime('now')
    WHERE day_of_week = ?
  `);

  db.exec('BEGIN IMMEDIATE');
  try {
    for (const h of hours) {
      updateStmt.run(
        h.is_open ? 1 : 0,
        String(h.open_time || '08:00'),
        String(h.close_time || '18:00'),
        String(h.break_start || ''),
        String(h.break_end || ''),
        Math.max(15, Math.min(480, Number(h.appointment_duration_minutes || 60))),
        Math.max(15, Math.min(240, Number(h.booking_interval_minutes || 60))),
        Math.max(0, Math.min(120, Number(h.buffer_minutes || 0))),
        Math.max(0, Math.min(168, Number(h.min_advance_hours || 0))),
        Math.max(1, Math.min(365, Number(h.max_advance_days || 60))),
        Number(h.day_of_week)
      );
    }
    db.exec('COMMIT');
    logAdminActivity(req.admin!.id, req.admin!.email, 'BUSINESS_HOURS_UPDATED', 'business_hours', '', 'Updated schedule');
    res.json({ ok: true });
  } catch (err) {
    db.exec('ROLLBACK');
    res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to update hours.' });
  }
});

// BLOCKED DATES & TIME SLOTS
app.get('/api/admin/blocked', (_req, res) => {
  const dates = db.prepare('SELECT * FROM blocked_dates ORDER BY blocked_date ASC').all();
  const slots = db.prepare('SELECT * FROM blocked_time_slots ORDER BY blocked_date ASC, start_minutes ASC').all();
  res.json({ blockedDates: dates, blockedSlots: slots });
});

app.post('/api/admin/blocked-dates', (req, res) => {
  const { blocked_date, reason, block_type } = req.body as {
    blocked_date?: string;
    reason?: string;
    block_type?: string;
  };
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(blocked_date || ''))) {
    res.status(400).json({ error: 'Valid YYYY-MM-DD date required.' });
    return;
  }
  try {
    const result = db
      .prepare(`
        INSERT INTO blocked_dates (blocked_date, reason, block_type, created_by)
        VALUES (?, ?, ?, ?)
      `)
      .run(
        String(blocked_date),
        String(reason || 'Closed').trim(),
        ['Holiday', 'Temporary Closure', 'Unavailable Period'].includes(String(block_type))
          ? String(block_type)
          : 'Holiday',
        req.admin!.id
      );
    logAdminActivity(req.admin!.id, req.admin!.email, 'DATE_BLOCKED', 'blocked_dates', String(blocked_date), String(reason || ''));
    res.status(201).json({ id: Number(result.lastInsertRowid) });
  } catch {
    res.status(409).json({ error: 'This date is already blocked.' });
  }
});

app.delete('/api/admin/blocked-dates/:id', (req, res) => {
  const id = Number(req.params.id);
  db.prepare('DELETE FROM blocked_dates WHERE id = ?').run(id);
  res.json({ ok: true });
});

app.post('/api/admin/blocked-slots', (req, res) => {
  const { blocked_date, start_time, end_time, reason } = req.body as {
    blocked_date?: string;
    start_time?: string;
    end_time?: string;
    reason?: string;
  };
  const startMins = parseTimeToMinutes(String(start_time || ''));
  const endMins = parseTimeToMinutes(String(end_time || ''));
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(blocked_date || '')) || startMins < 0 || endMins <= startMins) {
    res.status(400).json({ error: 'Valid date and start/end time range are required.' });
    return;
  }

  const result = db
    .prepare(`
      INSERT INTO blocked_time_slots (blocked_date, start_time, end_time, start_minutes, end_minutes, reason, created_by)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `)
    .run(
      String(blocked_date),
      String(start_time),
      String(end_time),
      startMins,
      endMins,
      String(reason || 'Blocked slot').trim(),
      req.admin!.id
    );
  logAdminActivity(
    req.admin!.id,
    req.admin!.email,
    'TIME_SLOT_BLOCKED',
    'blocked_time_slots',
    String(blocked_date),
    `${start_time}-${end_time}`
  );
  res.status(201).json({ id: Number(result.lastInsertRowid) });
});

app.delete('/api/admin/blocked-slots/:id', (req, res) => {
  const id = Number(req.params.id);
  db.prepare('DELETE FROM blocked_time_slots WHERE id = ?').run(id);
  res.json({ ok: true });
});

// GALLERY & CATEGORIES
app.get('/api/admin/gallery', (_req, res) => {
  const categories = db.prepare('SELECT * FROM project_categories ORDER BY display_order ASC, id ASC').all();
  const items = db
    .prepare(`
      SELECT g.*, c.name as category_name
      FROM gallery g
      LEFT JOIN project_categories c ON c.id = g.category_id
      ORDER BY g.display_order ASC, g.id DESC
    `)
    .all();
  res.json({ categories, items });
});

app.post('/api/admin/categories', (req, res) => {
  const { name } = req.body as { name?: string };
  const clean = String(name || '').trim();
  const slug = clean
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/(^-|-$)/g, '');
  if (!clean || !slug) {
    res.status(400).json({ error: 'Category name is required.' });
    return;
  }
  try {
    const r = db.prepare('INSERT INTO project_categories (name, slug) VALUES (?, ?)').run(clean, slug);
    res.status(201).json({ id: Number(r.lastInsertRowid), name: clean, slug });
  } catch {
    res.status(409).json({ error: 'Category already exists.' });
  }
});

app.delete('/api/admin/categories/:id', (req, res) => {
  db.prepare('DELETE FROM project_categories WHERE id = ?').run(Number(req.params.id));
  res.json({ ok: true });
});

app.post('/api/admin/gallery', (req, res) => {
  const b = req.body as {
    title?: string;
    category_id?: number | null;
    description?: string;
    location?: string;
    image_url?: string;
    before_image_url?: string;
    after_image_url?: string;
    is_sample_showcase?: boolean;
    is_featured?: boolean;
    is_published?: boolean;
    display_order?: number;
  };

  const title = String(b.title || '').trim();
  const imageUrl = String(b.image_url || '').trim();
  if (!title || !imageUrl) {
    res.status(400).json({ error: 'Project title and primary image are required.' });
    return;
  }

  const r = db
    .prepare(`
      INSERT INTO gallery (
        title, category_id, description, location, image_url,
        before_image_url, after_image_url, is_sample_showcase,
        is_featured, is_published, display_order
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `)
    .run(
      title,
      b.category_id ? Number(b.category_id) : null,
      String(b.description || '').trim(),
      String(b.location || '').trim(),
      imageUrl,
      String(b.before_image_url || '').trim(),
      String(b.after_image_url || '').trim(),
      b.is_sample_showcase ? 1 : 0,
      b.is_featured ? 1 : 0,
      b.is_published === false ? 0 : 1,
      Number(b.display_order || 0)
    );
  logAdminActivity(req.admin!.id, req.admin!.email, 'GALLERY_ITEM_ADDED', 'gallery', Number(r.lastInsertRowid), title);
  res.status(201).json({ id: Number(r.lastInsertRowid) });
});

app.put('/api/admin/gallery/:id', (req, res) => {
  const id = Number(req.params.id);
  const b = req.body as {
    title?: string;
    category_id?: number | null;
    description?: string;
    location?: string;
    image_url?: string;
    before_image_url?: string;
    after_image_url?: string;
    is_sample_showcase?: boolean;
    is_featured?: boolean;
    is_published?: boolean;
    display_order?: number;
  };
  db.prepare(`
    UPDATE gallery
    SET title = ?, category_id = ?, description = ?, location = ?, image_url = ?,
        before_image_url = ?, after_image_url = ?, is_sample_showcase = ?,
        is_featured = ?, is_published = ?, display_order = ?, updated_at = datetime('now')
    WHERE id = ?
  `).run(
    String(b.title || '').trim(),
    b.category_id ? Number(b.category_id) : null,
    String(b.description || '').trim(),
    String(b.location || '').trim(),
    String(b.image_url || '').trim(),
    String(b.before_image_url || '').trim(),
    String(b.after_image_url || '').trim(),
    b.is_sample_showcase ? 1 : 0,
    b.is_featured ? 1 : 0,
    b.is_published ? 1 : 0,
    Number(b.display_order || 0),
    id
  );
  logAdminActivity(req.admin!.id, req.admin!.email, 'GALLERY_ITEM_UPDATED', 'gallery', id, String(b.title || ''));
  res.json({ ok: true });
});

app.delete('/api/admin/gallery/:id', (req, res) => {
  const id = Number(req.params.id);
  db.prepare('DELETE FROM gallery WHERE id = ?').run(id);
  logAdminActivity(req.admin!.id, req.admin!.email, 'GALLERY_ITEM_DELETED', 'gallery', id, 'Deleted gallery item');
  res.json({ ok: true });
});

// WEBSITE SETTINGS
app.get('/api/admin/settings', (_req, res) => {
  res.json({ settings: getSettingsMap() });
});

app.put('/api/admin/settings', (req, res) => {
  const { settings } = req.body as { settings?: Record<string, string> };
  if (!settings || typeof settings !== 'object') {
    res.status(400).json({ error: 'Settings object is required.' });
    return;
  }

  const upsert = db.prepare(`
    INSERT INTO website_settings (key, value, updated_at)
    VALUES (?, ?, datetime('now'))
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
  `);

  db.exec('BEGIN IMMEDIATE');
  try {
    for (const [k, v] of Object.entries(settings)) {
      if (typeof k === 'string' && typeof v === 'string') {
        upsert.run(k, v);
      }
    }
    db.exec('COMMIT');
    logAdminActivity(req.admin!.id, req.admin!.email, 'SETTINGS_UPDATED', 'website_settings', '', 'Updated website configuration');
    res.json({ settings: getSettingsMap() });
  } catch (err) {
    db.exec('ROLLBACK');
    res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to save settings.' });
  }
});

// ACTIVITY LOGS
app.get('/api/admin/logs', (_req, res) => {
  const logs = db.prepare('SELECT * FROM admin_activity_logs ORDER BY id DESC LIMIT 100').all();
  res.json({ logs });
});

// =============================================================================
// VITE / PRODUCTION STATIC SERVING
// =============================================================================
async function startServer() {
  if (!isProduction) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ASPIRE INTERIORS server listening on http://localhost:${PORT}`);
  });
}

startServer();
