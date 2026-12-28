// ── TheExactMatch Dealer Portal API ──────────────────────────────
// Cloudflare Worker + D1 (dealer-portal database). Bearer-token sessions,
// PBKDF2 password hashing.

// US ZIP (ZCTA) -> [lat, lng] centroids, from the Census Bureau's public-domain
// 2024 Gazetteer file. Used to compute distance from a client's zip to a
// listing's coordinates without any extra geocoding API call. PO-box-only
// zips (e.g. 77001) have no ZCTA and won't be in this table.
import ZIP_CENTROIDS from './zip-centroids.json';
// The Tape's body_style/size/tier lookup, keyed "brand|model" (lowercase).
// See taxonomyLookup() further down for the normalized-key accessor.
import TAXONOMY from './taxonomy.json';
// Resizes/re-encodes Recent Matches teaser photos on upload — see
// resizeForWeb() below. Admin uploads land here at whatever resolution a
// phone camera produced (one real case: 3213x3761, 2.5MB), and that shipped
// unmodified to every visitor of /find-my-car and /recent-matches.
import { PhotonImage, resize as photonResize, SamplingFilter } from '@cf-wasm/photon/workerd';
// Free Deal Review: static reference tables + arithmetic (verdict, fee
// X-ray, doc-fee caps, payment math). See the "Free Deal Review" section.
import {
  normalizeDeal, buildDraft, applyManualMarket, dealSummaryLines, vehicleLabel, isState,
  usedCompWindow, selectComps, summarizeComps, parseTrimFacets, parseFacetValues, matchTrim, explainSelection, excludeReason, applyMarketResult,
  VERDICT, SECTION_ORDER, SECTION_TITLES, TIMING_LABELS,
} from './deal-review.js';
// Find My Car color preference: basic families, used only to nudge ordering.
import { cleanColorPref, colorBonusMiles } from './colors.js';

function zipCentroid(zip) {
  return ZIP_CENTROIDS[(zip || '').trim()] || null;
}

function haversineMiles([lat1, lng1], [lat2, lng2]) {
  const R = 3958.8; // Earth radius in miles
  const toRad = d => (d * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLng = toRad(lng2 - lng1);
  const a = Math.sin(dLat / 2) ** 2 + Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLng / 2) ** 2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DEALER_WELCOME_TEMPLATE_ID = 7; // Brevo "Dealer Welcome — Portal Invite Accepted"

// ── Password reset ────────────────────────────────────────────────
const PASSWORD_RESET_TOKEN_TTL_MINUTES = 30;
const PASSWORD_RESET_RATE_LIMIT_PER_HOUR = 3;
const PASSWORD_RESET_MIN_LENGTH = 12;
// Not exhaustive — just catches the handful of things people type when a
// form merely enforces a length minimum. Checked case-insensitively.
const COMMON_PASSWORD_BLOCKLIST = new Set([
  'password123', 'password1234', 'passw0rd123', 'letmein123', 'qwerty123456',
  '123456789012', 'admin12345678', 'welcome123456', 'changeme12345',
  'iloveyou12345', 'password!123', 'p@ssw0rd123', 'trustno112345',
]);

// Accepts "smithmotors.com" or "https://smithmotors.com" and normalizes to a
// full URL. Returns { url: null, error } if the input isn't a plausible website.
function normalizeWebsiteUrl(input) {
  const trimmed = (input || '').trim();
  if (!trimmed) return { url: null, error: null };
  const withProto = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const u = new URL(withProto);
    if (!u.hostname.includes('.')) return { url: null, error: 'Please enter a valid dealership website.' };
    return { url: u.toString(), error: null };
  } catch {
    return { url: null, error: 'Please enter a valid dealership website.' };
  }
}
const VALID_SUB_STATUSES    = ['pending', 'approved', 'rejected', 'published', 'sold'];
// 'highlights' = today's only behavior (candidate for the public newsletter);
// 'private' = admin-only, never surfaced anywhere else (Max Motors' wholesale
// flow); 'network' = browsable by other dealers on the Network Inventory tab;
// 'selected' = browsable only by the dealers listed in
// submission_dealer_access for that submission.
const VALID_SUBMISSION_VISIBILITY = ['highlights', 'private', 'network', 'selected'];
// 'pending'/'rejected'/'deactivated' added for the partner-network application
// flow — dealers ARE partners, one status vocabulary for the one account type.
const VALID_DEALER_STATUSES = ['active', 'suspended', 'pending', 'rejected', 'deactivated'];

const CORS_HEADERS = {
  'Access-Control-Allow-Origin':  '*',
  'Access-Control-Allow-Methods': 'GET,POST,PATCH,DELETE,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-View-As-Dealer',
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...CORS_HEADERS },
  });
}

// ── Crypto helpers ────────────────────────────────────────────────
function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  return bytes;
}

function randomHex(byteLen) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

// Base64url, no padding — used for reset tokens that go in a URL query string.
function randomTokenBase64Url(byteLen) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// One-way digest for values (reset tokens) we need to look up by exact match
// but never want recoverable from a DB read — unlike hashPassword, this
// isn't defending against offline brute force (the input is already 256 bits
// of randomness), so a plain fast digest is the right tool, not PBKDF2.
async function sha256Hex(str) {
  const enc = new TextEncoder();
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(str));
  return bytesToHex(new Uint8Array(digest));
}

async function hashPassword(password, saltHex) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: hexToBytes(saltHex), iterations: 100000, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  return bytesToHex(new Uint8Array(bits));
}

// ── Router ────────────────────────────────────────────────────────
function matchPath(pattern, pathname) {
  const patternParts = pattern.split('/').filter(Boolean);
  const pathParts    = pathname.split('/').filter(Boolean);
  if (patternParts.length !== pathParts.length) return null;
  const params = {};
  for (let i = 0; i < patternParts.length; i++) {
    if (patternParts[i].startsWith(':')) params[patternParts[i].slice(1)] = pathParts[i];
    else if (patternParts[i] !== pathParts[i]) return null;
  }
  return params;
}

async function authenticate(token, env) {
  return env.DB.prepare(
    `SELECT dealers.* FROM dealer_sessions JOIN dealers ON dealers.id = dealer_sessions.dealer_id
     WHERE dealer_sessions.id = ? AND dealer_sessions.expires_at > datetime('now')`
  ).bind(token).first();
}

// ── Setup (one-time bootstrap) ───────────────────────────────────
async function initAdmin(request, env) {
  const { count } = await env.DB.prepare('SELECT COUNT(*) as count FROM dealers').first();
  if (count > 0) return json({ error: 'Setup already completed.' }, 403);

  const body = await request.json().catch(() => ({}));
  const name            = (body.name || '').trim();
  const dealership_name = (body.dealership_name || 'TheExactMatch').trim();
  const email           = (body.email || '').trim().toLowerCase();
  const password        = body.password || '';

  if (!name || !email || !password) return json({ error: 'Name, email, and password are required.' }, 400);
  if (!EMAIL_RE.test(email)) return json({ error: 'Invalid email address.' }, 400);
  if (password.length < 8) return json({ error: 'Password must be at least 8 characters.' }, 400);

  const salt = randomHex(16);
  const hash = await hashPassword(password, salt);

  await env.DB.prepare(
    `INSERT INTO dealers (name, dealership_name, email, password_hash, password_salt, role, status)
     VALUES (?, ?, ?, ?, ?, 'admin', 'active')`
  ).bind(name, dealership_name, email, hash, salt).run();

  return json({ success: true });
}

// ── Dealer auth ───────────────────────────────────────────────────
async function dealerLogin(request, env) {
  const body     = await request.json().catch(() => ({}));
  const email    = (body.email || '').trim().toLowerCase();
  const password = body.password || '';
  if (!email || !password) return json({ error: 'Email and password are required.' }, 400);

  const dealer = await env.DB.prepare('SELECT * FROM dealers WHERE email = ?').bind(email).first();
  if (!dealer) return json({ error: 'Invalid email or password.' }, 401);
  if (dealer.status === 'pending') return json({ error: 'Your application is still under review. We\'ll email you as soon as it\'s approved.' }, 403);
  if (dealer.status !== 'active') return json({ error: 'This account has been suspended. Contact Jeff.' }, 403);

  const hash = await hashPassword(password, dealer.password_salt);
  if (hash !== dealer.password_hash) return json({ error: 'Invalid email or password.' }, 401);

  const token = randomHex(32);
  await env.DB.prepare(
    `INSERT INTO dealer_sessions (id, dealer_id, expires_at) VALUES (?, ?, datetime('now', '+30 days'))`
  ).bind(token, dealer.id).run();

  return json({
    token,
    dealer: {
      id: dealer.id, name: dealer.name, dealership_name: dealer.dealership_name, email: dealer.email, role: dealer.role,
      market: dealer.market, zone: dealer.zone, rating: dealer.rating,
    },
  });
}

async function dealerLogout(request, env, params, dealer, token) {
  await env.DB.prepare('DELETE FROM dealer_sessions WHERE id = ?').bind(token).run();
  return json({ success: true });
}

async function dealerMe(request, env, params, dealer) {
  return json({
    id: dealer.id, name: dealer.name, dealership_name: dealer.dealership_name, email: dealer.email, role: dealer.role,
    market: dealer.market, zone: dealer.zone, rating: dealer.rating, dealership_type: dealer.dealership_type,
  });
}

// ── Partner network: config, zone resolution ─────────────────────
// Everything tunable (timeouts, rating deltas, tolerances, boost,
// email cadence) lives in partner_config so Jeff can retune from
// the admin UI without a redeploy. Values are JSON-encoded; these defaults
// only apply if a row is somehow missing (e.g. a fresh environment before
// seed-partners.sql has run).
const PARTNER_CONFIG_DEFAULTS = {
  verify_reminder_3h_hours: 3,
  verify_reminder_8h_hours: 8,
  verify_timeout_hours: 24,
  buyer_holding_email_hours: 5,
  buyer_reroute_hours: 24,
  status_nudge_24h_hours: 24,
  status_nudge_3d_hours: 72,
  status_nudge_still_shopping_days: 5,
  fee_due_days: 30,
  rating_grace_lead_count: 5,
  rating_floor: 3,
  rating_cap: 10,
  rating_delta_verify_0_1h: 0,
  rating_delta_verify_1_3h: -0.2,
  rating_delta_verify_3_8h: -0.5,
  rating_delta_verify_8_24h: -1.0,
  rating_delta_verify_timeout: -2.0,
  rating_delta_update_no_nudge: 0,
  rating_delta_update_after_nudge: -0.3,
  rating_delta_went_dark: -1.0,
  rating_delta_stale_car: -0.3,
  rating_delta_clean_cycle: 0.3,
  matching_radius_miles: 100,
  matching_radius_fallback_miles: 300,
  matching_partner_tolerance_price_pct: 0.15,
  matching_partner_tolerance_mileage_pct: 0.25,
  matching_partner_boost_weight: 0.5,
  matching_rating_tiebreak_threshold: 10,
  lifecycle_email_dedupe_hours: 24,
  apply_rate_limit_per_ip_per_hour: 3,
};

function safeJsonParse(str, fallback) {
  if (str == null) return fallback;
  try { return JSON.parse(str); } catch { return fallback; }
}

async function getPartnerConfig(env) {
  const { results } = await env.DB.prepare('SELECT key, value FROM partner_config').all();
  const cfg = { ...PARTNER_CONFIG_DEFAULTS };
  for (const row of results) cfg[row.key] = safeJsonParse(row.value, row.value);
  return cfg;
}

// Geography is data, not a gate (Section 4) — a zip with no zone map entry
// is accepted, tagged unmapped, and flagged for review, never rejected.
async function resolveZoneForZip(env, zip, city, state) {
  const row = await env.DB.prepare(
    'SELECT market, zone, zone_label FROM partner_zone_maps WHERE zip = ?'
  ).bind((zip || '').trim()).first();
  if (row) return { market: row.market, zone: row.zone, zoneLabel: row.zone_label, unmapped: false };

  const label = [city, state].filter(Boolean).join(', ') || 'Unknown area';
  return { market: `${label} (unmapped)`, zone: null, zoneLabel: null, unmapped: true };
}

// Dealers ARE partners — one account type, one login (dealer_sessions,
// authenticate() above). No separate partner auth. This is the one new
// dealer-facing auth capability the partner-network build actually added:
// password reset (dealers never had one before).
async function logAdminAudit(env, event, { dealerId = null, dealerEmail = null, ip = null, detail = null } = {}) {
  await env.DB.prepare(
    `INSERT INTO admin_audit_log (event, dealer_id, dealer_email, ip, detail) VALUES (?, ?, ?, ?, ?)`
  ).bind(event, dealerId, dealerEmail, ip, detail).run().catch(err => console.error('audit log insert failed', event, err));
}

async function dealerRequestPasswordReset(request, env) {
  const body  = await request.json().catch(() => ({}));
  const email = (body.email || '').trim().toLowerCase();
  if (!email) return json({ error: 'Email is required.' }, 400);

  const ip = getClientIp(request);
  const { count } = await env.DB.prepare(
    `SELECT COUNT(*) as count FROM password_reset_attempts WHERE email = ? AND created_at > datetime('now', '-1 hour')`
  ).bind(email).first();
  if (count >= PASSWORD_RESET_RATE_LIMIT_PER_HOUR) {
    return json({ error: 'Too many reset requests for this email recently. Please try again later.' }, 429);
  }
  await env.DB.prepare('INSERT INTO password_reset_attempts (email, ip) VALUES (?, ?)').bind(email, ip).run();

  const dealer = await env.DB.prepare('SELECT * FROM dealers WHERE email = ?').bind(email).first();
  // Always report success — never confirm/deny whether an email is registered.
  if (!dealer) return json({ success: true });

  // A fresh request supersedes any reset link still sitting in an old email.
  await env.DB.prepare(
    `UPDATE dealer_password_resets SET used_at = datetime('now') WHERE dealer_id = ? AND used_at IS NULL`
  ).bind(dealer.id).run();

  const token     = randomTokenBase64Url(32);
  const tokenHash = await sha256Hex(token);
  await env.DB.prepare(
    `INSERT INTO dealer_password_resets (dealer_id, token_hash, expires_at)
     VALUES (?, ?, datetime('now', '+${PASSWORD_RESET_TOKEN_TTL_MINUTES} minutes'))`
  ).bind(dealer.id, tokenHash).run();

  await logAdminAudit(env, 'password_reset_requested', { dealerId: dealer.id, dealerEmail: dealer.email, ip });

  await sendBrevoEmail(env, {
    to: dealer.email,
    subject: 'Reset your TheExactMatch Dealer Portal password',
    html: brandedEmailHtml(`
      <p>Hey ${escapeHtml(dealer.name)},</p>
      <p>Click below to reset your Dealer Portal password. This link expires in ${PASSWORD_RESET_TOKEN_TTL_MINUTES} minutes.</p>
      <p><a href="https://theexactmatch.com/Dealerportal.html?reset=${encodeURIComponent(token)}" style="color:#C09A5B">Reset your password</a></p>
      <p>If you didn't request this, you can safely ignore this email — your password hasn't changed.</p>
    `),
  });

  return json({ success: true });
}

async function dealerResetPassword(request, env) {
  const body     = await request.json().catch(() => ({}));
  const token    = (body.token || '').trim();
  const password = body.password || '';
  if (!token || !password) return json({ error: 'Token and new password are required.' }, 400);
  if (password.length < PASSWORD_RESET_MIN_LENGTH) {
    return json({ error: `Password must be at least ${PASSWORD_RESET_MIN_LENGTH} characters.` }, 400);
  }
  if (COMMON_PASSWORD_BLOCKLIST.has(password.toLowerCase())) {
    return json({ error: 'That password is too common. Please choose something less guessable.' }, 400);
  }

  const tokenHash = await sha256Hex(token);
  const reset = await env.DB.prepare(
    `SELECT * FROM dealer_password_resets WHERE token_hash = ? AND expires_at > datetime('now') AND used_at IS NULL`
  ).bind(tokenHash).first();
  if (!reset) return json({ error: 'This reset link is invalid or has expired.' }, 400);

  const salt = randomHex(16);
  const hash = await hashPassword(password, salt);
  await env.DB.prepare('UPDATE dealers SET password_hash = ?, password_salt = ? WHERE id = ?')
    .bind(hash, salt, reset.dealer_id).run();

  await env.DB.prepare('UPDATE dealer_password_resets SET used_at = datetime(\'now\') WHERE id = ?').bind(reset.id).run();
  // Any other outstanding reset link for this dealer is now stale — kill it too.
  await env.DB.prepare(
    `UPDATE dealer_password_resets SET used_at = datetime('now') WHERE dealer_id = ? AND used_at IS NULL`
  ).bind(reset.dealer_id).run();
  // A password change invalidates every existing session — force re-login
  // everywhere, including whatever session an attacker may have open.
  await env.DB.prepare('DELETE FROM dealer_sessions WHERE dealer_id = ?').bind(reset.dealer_id).run();

  await logAdminAudit(env, 'password_reset_completed', { dealerId: reset.dealer_id, ip: getClientIp(request) });

  return json({ success: true });
}

// ── Dealer actions ────────────────────────────────────────────────
// Newsletter submissions reuse the exact schema.org → Claude-fallback
// extraction pipeline built for Find My Car's manual listing entry
// (adminScrapeListingUrl) instead of trusting dealer-typed spec fields —
// same reasoning as the report-accuracy fix: a listing URL is the source
// of truth, free-text is descriptive color only.
async function submitVehicle(request, env, params, dealer) {
  const body = await request.json().catch(() => ({}));
  const listingUrl = (body.listing_url || '').trim();
  const category = body.category;
  const notes = (body.description || '').trim();

  if (!/^https?:\/\//i.test(listingUrl)) return json({ error: 'Please paste a full listing URL.' }, 400);
  if (!category) return json({ error: 'Category is required.' }, 400);

  // Only an admin submitting through this shared endpoint (the "+ Submit a
  // Vehicle" form on the Vehicle Submissions tab) may pick the audience
  // explicitly — an ordinary dealer's visibility always comes from
  // dealer.default_submission_visibility below, never from client input.
  let explicitVisibility = null;
  let selectedDealerIds = [];
  if (dealer.role === 'admin' && 'visibility' in body) {
    if (!VALID_SUBMISSION_VISIBILITY.includes(body.visibility)) return json({ error: 'Invalid visibility.' }, 400);
    explicitVisibility = body.visibility;
    if (explicitVisibility === 'selected') {
      selectedDealerIds = Array.isArray(body.dealer_ids) ? body.dealer_ids.map(id => +id).filter(Boolean) : [];
      if (!selectedDealerIds.length) return json({ error: 'Select at least one dealer.' }, 400);
    }
  }

  let html;
  try {
    const res = await fetch(listingUrl, { headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchBot/1.0)' } });
    if (!res.ok) return json({ error: `Could not fetch that page (HTTP ${res.status}). Double-check the URL.` }, 400);
    html = await res.text();
  } catch {
    return json({ error: 'Could not fetch that page. Double-check the URL.' }, 400);
  }

  const structuredData = extractJsonLdVehicle(html);
  const ogData = extractOgTags(html);
  const photos = extractAllListingPhotos(structuredData, ogData, html, listingUrl);
  const structuredFields = extractStructuredVehicleFields(structuredData);
  const extracted = await extractListingWithClaude(env, html, structuredFields, ogData);
  const genericSpecs = extractGenericSpecLabelValues(cleanHtmlText(html));

  const hasAnyData = extracted.found_confidence !== 'none' || Object.values(structuredFields).some(v => v != null);
  if (!hasAnyData) return json({ error: "That page doesn't look like a vehicle listing. Double-check the URL." }, 400);

  const year = structuredFields.year ?? extracted.year ?? null;
  const make = structuredFields.make || extracted.make || null;
  const model = structuredFields.model || extracted.model || null;
  if (!year || !make || !model) {
    console.error('submitVehicle: failed to extract year/make/model', listingUrl, JSON.stringify({ structuredFields, extracted, ogTitle: ogData?.title }));
    return json({ error: "Couldn't determine year/make/model from that listing. Try a different URL or contact us directly." }, 400);
  }

  const trim = extracted.trim || null;
  const mileage = structuredFields.mileage ?? extracted.mileage ?? null;
  const price = structuredFields.price ?? extracted.price ?? null;
  const exteriorColor = structuredFields.color || genericSpecs.exterior_color || extracted.color || null;
  const engine = structuredFields.engine || genericSpecs.engine || extracted.engine || null;
  const transmission = structuredFields.transmission || genericSpecs.transmission || extracted.transmission || null;

  const writeUp = await generateSubmissionWriteUp(env, {
    year, make, model, trim, price, mileage, exterior_color: exteriorColor, engine, transmission, category,
  });

  const result = await env.DB.prepare(`
    INSERT INTO inventory_submissions (
      dealer_id, year, make, model, trim, mileage, asking_price, vin, exterior_color, engine, transmission,
      category, description, write_up, listing_url, photo_url, image_urls, status, visibility
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
  `).bind(
    dealer.id, year, make, model, trim, mileage, price,
    structuredFields.vin || genericSpecs.vin || extracted.vin || null,
    exteriorColor, engine, transmission,
    category, notes, writeUp, listingUrl, photos[0] || null, JSON.stringify(photos),
    explicitVisibility || dealer.default_submission_visibility || 'highlights'
  ).run();

  const submissionId = result.meta.last_row_id;
  if (selectedDealerIds.length) {
    await env.DB.batch(selectedDealerIds.map(dealerId =>
      env.DB.prepare('INSERT INTO submission_dealer_access (submission_id, dealer_id) VALUES (?, ?)').bind(submissionId, dealerId)
    ));
  }

  return json({ success: true, id: submissionId, confidence: extracted.found_confidence });
}

// Seller contact info (name/email/phone/zip) only ever reaches a dealer once
// they've actually expressed interest in that specific lead — same
// unlock-on-interest convention Buyer Leads uses (maskBuyerContactIfLocked),
// just gated on lead_interest instead of a verification step.
function maskSellerContactUnlessInterested(lead) {
  if (lead.i_expressed_interest) return lead;
  return { ...lead, first_name: null, last_name: null, email: null, phone: null, zip: null };
}

async function dealerLeads(request, env, params, dealer) {
  const { results } = await env.DB.prepare(
    `SELECT sell_my_car_leads.id, sell_my_car_leads.first_name, sell_my_car_leads.last_name, sell_my_car_leads.email,
       sell_my_car_leads.phone, sell_my_car_leads.zip, sell_my_car_leads.year, sell_my_car_leads.make, sell_my_car_leads.model,
       sell_my_car_leads.trim, sell_my_car_leads.mileage, sell_my_car_leads.vin, sell_my_car_leads.exterior_color,
       sell_my_car_leads.condition, sell_my_car_leads.title_status, sell_my_car_leads.remaining_balance, sell_my_car_leads.payoff_amount,
       sell_my_car_leads.accidents, sell_my_car_leads.accidents_count, sell_my_car_leads.accidents_damage,
       sell_my_car_leads.mechanical_issues, sell_my_car_leads.mechanical_desc, sell_my_car_leads.warning_lights,
       sell_my_car_leads.windshield, sell_my_car_leads.tires, sell_my_car_leads.modifications, sell_my_car_leads.modifications_desc,
       sell_my_car_leads.keys, sell_my_car_leads.timeline,
       sell_my_car_leads.city, sell_my_car_leads.state, sell_my_car_leads.notes, sell_my_car_leads.created_at,
       vehicle_valuations.status as valuation_status, vehicle_valuations.vin as valuation_vin,
       vehicle_valuations.final_retail_value, vehicle_valuations.final_cash_value, vehicle_valuations.final_trade_in_value, vehicle_valuations.final_private_sale_value,
       vehicle_valuations.photo_confirmed, vehicle_valuations.low_confidence,
       (SELECT url FROM valuation_photos WHERE valuation_id = vehicle_valuations.id AND slot = 'front_34' LIMIT 1) as front_photo_url,
       EXISTS(SELECT 1 FROM lead_interest WHERE lead_id = sell_my_car_leads.id AND dealer_id = ?) as i_expressed_interest
     FROM sell_my_car_leads
     LEFT JOIN vehicle_valuations ON vehicle_valuations.lead_id = sell_my_car_leads.id
     ORDER BY sell_my_car_leads.created_at DESC`
  ).bind(dealer.id).all();

  const leads = results
    .map(l => ({ ...l, i_expressed_interest: !!l.i_expressed_interest, photo_confirmed: !!l.photo_confirmed }))
    .map(maskSellerContactUnlessInterested);
  return json({ leads });
}

async function fetchPhotosBySlot(env, valuationId) {
  const { results: photoRows } = await env.DB.prepare(
    'SELECT slot, url FROM valuation_photos WHERE valuation_id = ? ORDER BY created_at'
  ).bind(valuationId).all();

  const photosBySlot = {};
  for (const row of photoRows) (photosBySlot[row.slot] ||= []).push(row.url);
  return photosBySlot;
}

async function dealerGetLeadValuation(request, env, params) {
  const valuation = await env.DB.prepare(`
    SELECT vehicle_valuations.*,
      sell_my_car_leads.zip, sell_my_car_leads.year AS lead_year, sell_my_car_leads.make AS lead_make,
      sell_my_car_leads.model AS lead_model, sell_my_car_leads.trim AS lead_trim,
      sell_my_car_leads.exterior_color, sell_my_car_leads.title_status AS lead_title_status
    FROM vehicle_valuations
    JOIN sell_my_car_leads ON sell_my_car_leads.id = vehicle_valuations.lead_id
    WHERE vehicle_valuations.lead_id = ?
  `).bind(+params.id).first();
  if (!valuation) return json({ error: 'No valuation found for this lead yet.' }, 404);
  const photos = await fetchPhotosBySlot(env, valuation.id);
  return json({ valuation: { ...valuation, photo_confirmed: !!valuation.photo_confirmed, low_confidence: !!valuation.low_confidence }, photos });
}

const LEAD_INTEREST_FLAG_REASONS = ['more_pics', 'estimate_too_high', 'need_info', 'other'];

// Also doubles as "adjust my offer" — the dealer can call this again after
// the initial interest click to change the amount/message/flag from the
// Interested tab; the unique (lead_id, dealer_id) index makes it an upsert.
async function expressInterest(request, env, params, dealer) {
  const leadId = +params.id;
  const lead = await env.DB.prepare('SELECT id FROM sell_my_car_leads WHERE id = ?').bind(leadId).first();
  if (!lead) return json({ error: 'Lead not found.' }, 404);

  const body = await request.json().catch(() => ({}));
  const offerAmount = body.offer_amount != null && body.offer_amount !== '' ? +body.offer_amount : null;
  const message     = (body.message || '').trim() || null;
  const flagReason  = LEAD_INTEREST_FLAG_REASONS.includes(body.flag_reason) ? body.flag_reason : null;
  const flagNotes   = (body.flag_notes || '').trim() || null;

  await env.DB.prepare(`
    INSERT INTO lead_interest (lead_id, dealer_id, offer_amount, message, flag_reason, flag_notes, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
    ON CONFLICT(lead_id, dealer_id) DO UPDATE SET
      offer_amount = excluded.offer_amount, message = excluded.message,
      flag_reason = excluded.flag_reason, flag_notes = excluded.flag_notes,
      updated_at = datetime('now')
  `).bind(leadId, dealer.id, offerAmount, message, flagReason, flagNotes).run();

  return json({ success: true });
}

// Seller Leads → "Interested" tab: only the leads this dealer has expressed
// interest in, with their offer/message/flag alongside the same vehicle +
// valuation fields dealerLeads returns.
async function dealerInterestedLeads(request, env, params, dealer) {
  const { results } = await env.DB.prepare(
    `SELECT sell_my_car_leads.id, sell_my_car_leads.first_name, sell_my_car_leads.last_name, sell_my_car_leads.email,
       sell_my_car_leads.phone, sell_my_car_leads.zip, sell_my_car_leads.year, sell_my_car_leads.make, sell_my_car_leads.model,
       sell_my_car_leads.trim, sell_my_car_leads.mileage, sell_my_car_leads.vin, sell_my_car_leads.exterior_color,
       sell_my_car_leads.condition, sell_my_car_leads.title_status, sell_my_car_leads.remaining_balance, sell_my_car_leads.payoff_amount,
       sell_my_car_leads.accidents, sell_my_car_leads.accidents_count, sell_my_car_leads.accidents_damage,
       sell_my_car_leads.mechanical_issues, sell_my_car_leads.mechanical_desc, sell_my_car_leads.warning_lights,
       sell_my_car_leads.windshield, sell_my_car_leads.tires, sell_my_car_leads.modifications, sell_my_car_leads.modifications_desc,
       sell_my_car_leads.keys, sell_my_car_leads.timeline,
       sell_my_car_leads.city, sell_my_car_leads.state, sell_my_car_leads.notes, sell_my_car_leads.created_at,
       vehicle_valuations.status as valuation_status, vehicle_valuations.vin as valuation_vin,
       vehicle_valuations.final_retail_value, vehicle_valuations.final_cash_value, vehicle_valuations.final_trade_in_value, vehicle_valuations.final_private_sale_value,
       vehicle_valuations.photo_confirmed, vehicle_valuations.low_confidence,
       (SELECT url FROM valuation_photos WHERE valuation_id = vehicle_valuations.id AND slot = 'front_34' LIMIT 1) as front_photo_url,
       lead_interest.offer_amount, lead_interest.message, lead_interest.flag_reason, lead_interest.flag_notes, lead_interest.updated_at as interest_updated_at
     FROM lead_interest
     JOIN sell_my_car_leads ON sell_my_car_leads.id = lead_interest.lead_id
     LEFT JOIN vehicle_valuations ON vehicle_valuations.lead_id = sell_my_car_leads.id
     WHERE lead_interest.dealer_id = ?
     ORDER BY lead_interest.updated_at DESC`
  ).bind(dealer.id).all();

  return json({ leads: results.map(l => ({ ...l, i_expressed_interest: true, photo_confirmed: !!l.photo_confirmed })) });
}

async function mySubmissions(request, env, params, dealer) {
  const { results } = await env.DB.prepare(
    `SELECT id, year, make, model, trim, mileage, asking_price AS price, vin, exterior_color, engine, transmission,
            category, description, write_up, listing_url, photo_url, image_urls, status, submission_method, sold_at, created_at
     FROM inventory_submissions WHERE dealer_id = ? ORDER BY created_at DESC`
  ).bind(dealer.id).all();
  return json({ submissions: results });
}

// Manual entry path: no listing URL to scrape, so every field is dealer-typed.
// Photos are attached in a follow-up call to dealerUploadSubmissionPhoto —
// the frontend enforces at least one photo is selected before it ever calls
// this endpoint, since the row has to exist first to attach photos to it.
async function submitVehicleManual(request, env, params, dealer) {
  const body = await request.json().catch(() => ({}));
  const year  = body.year != null ? +body.year : null;
  const make  = (body.make || '').trim();
  const model = (body.model || '').trim();
  const category = body.category;

  if (!year || !make || !model) return json({ error: 'Year, make, and model are required.' }, 400);
  if (!category) return json({ error: 'Category is required.' }, 400);

  const result = await env.DB.prepare(`
    INSERT INTO inventory_submissions (
      dealer_id, year, make, model, trim, mileage, asking_price, vin, exterior_color, engine, transmission,
      category, description, listing_url, status, submission_method, visibility
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 'manual', ?)
  `).bind(
    dealer.id, year, make, model, (body.trim || '').trim() || null,
    body.mileage != null && body.mileage !== '' ? +body.mileage : null,
    body.price != null && body.price !== '' ? +body.price : null,
    (body.vin || '').trim() || null, (body.exterior_color || '').trim() || null,
    (body.engine || '').trim() || null, (body.transmission || '').trim() || null,
    category, (body.description || '').trim() || null, (body.listing_url || '').trim() || null,
    dealer.default_submission_visibility || 'highlights'
  ).run();

  return json({ success: true, id: result.meta.last_row_id });
}

// Multi-photo upload for a dealer's own submission — used by the manual
// entry flow (which requires at least one photo) and available generally
// for a dealer to add photos to any of their submissions. Each call stores
// under a unique R2 key so, unlike adminUploadSubmissionPhoto's single fixed
// key, repeated uploads accumulate instead of overwriting each other.
async function dealerUploadSubmissionPhoto(request, env, params, dealer) {
  const submission = await env.DB.prepare('SELECT * FROM inventory_submissions WHERE id = ? AND dealer_id = ?').bind(+params.id, dealer.id).first();
  if (!submission) return json({ error: 'Submission not found.' }, 404);

  const formData = await request.formData().catch(() => null);
  const file = formData?.get('photo');
  if (!file || typeof file === 'string') return json({ error: 'No photo file provided.' }, 400);

  const filename = `${Date.now()}-${randomHex(6)}`;
  const key = `submissions/${params.id}/${filename}`;
  await env.PHOTOS.put(key, file.stream(), { httpMetadata: { contentType: file.type || 'image/jpeg' } });

  const photoUrl = `https://theexactmatch.com/submissions/photos/${params.id}/${filename}`;
  let photos = [];
  try { photos = JSON.parse(submission.image_urls || '[]'); } catch { photos = []; }
  photos.push(photoUrl);

  await env.DB.prepare('UPDATE inventory_submissions SET photo_url = COALESCE(photo_url, ?), image_urls = ? WHERE id = ?')
    .bind(photoUrl, JSON.stringify(photos), +params.id).run();

  return json({ success: true, photo_url: photoUrl });
}

async function serveSubmissionPhotoMulti(env, params, method) {
  const key = `submissions/${params.id}/${params.filename}`;
  const object = method === 'HEAD' ? await env.PHOTOS.head(key) : await env.PHOTOS.get(key);
  if (!object) return new Response(method === 'HEAD' ? null : 'Not found', { status: 404 });
  return new Response(method === 'HEAD' ? null : object.body, {
    headers: { 'Content-Type': object.httpMetadata?.contentType || 'image/jpeg', 'Cache-Control': 'public, max-age=86400' },
  });
}

// My Submissions tab: a dealer editing their own listing (price, mileage,
// condition fields, etc.) or marking it sold. Deliberately excludes
// year/make/model/write_up/status transitions other than 'sold' — those stay
// admin-only (adminUpdateSubmission) so a dealer can't self-approve/publish
// or drift the AI-generated write-up out of sync with the vehicle identity.
const DEALER_SUBMISSION_EDITABLE_FIELDS = [
  'trim', 'mileage', 'asking_price', 'vin', 'exterior_color', 'engine', 'transmission', 'description',
];

async function dealerUpdateSubmission(request, env, params, dealer) {
  const submission = await env.DB.prepare('SELECT id FROM inventory_submissions WHERE id = ? AND dealer_id = ?').bind(+params.id, dealer.id).first();
  if (!submission) return json({ error: 'Submission not found.' }, 404);

  const body = await request.json().catch(() => ({}));
  const sets = [];
  const values = [];
  for (const field of DEALER_SUBMISSION_EDITABLE_FIELDS) {
    if (field in body) { sets.push(`${field} = ?`); values.push(body[field]); }
  }
  if ('status' in body) {
    if (body.status !== 'sold') return json({ error: 'You can mark a submission as sold, but other status changes require admin review.' }, 400);
    sets.push('status = ?', `sold_at = datetime('now')`);
    values.push('sold');
  }
  if (!sets.length) return json({ error: 'No editable fields provided.' }, 400);

  values.push(submission.id);
  await env.DB.prepare(`UPDATE inventory_submissions SET ${sets.join(', ')} WHERE id = ?`).bind(...values).run();
  return json({ success: true });
}

// ── Network Inventory (Max Motors wholesale flow) ──────────────────
// Mirrors dealerLeads/expressInterest/dealerInterestedLeads (sell_my_car_leads
// above), just against inventory_submissions + submission_interest instead —
// a dealer's own submissions are excluded since browsing "network inventory"
// means what *other* dealers/admin have made available, not your own listing.
async function networkInventory(request, env, params, dealer) {
  const { results } = await env.DB.prepare(
    `SELECT inventory_submissions.id, inventory_submissions.year, inventory_submissions.make, inventory_submissions.model,
            inventory_submissions.trim, inventory_submissions.mileage, inventory_submissions.asking_price AS price,
            inventory_submissions.exterior_color, inventory_submissions.engine, inventory_submissions.transmission,
            inventory_submissions.category, inventory_submissions.description, inventory_submissions.listing_url,
            inventory_submissions.photo_url, inventory_submissions.image_urls, inventory_submissions.created_at,
            dealers.dealership_name as source_dealership_name,
            EXISTS(SELECT 1 FROM submission_interest WHERE submission_id = inventory_submissions.id AND dealer_id = ?) as i_expressed_interest
     FROM inventory_submissions JOIN dealers ON dealers.id = inventory_submissions.dealer_id
     WHERE (inventory_submissions.visibility = 'network'
            OR (inventory_submissions.visibility = 'selected'
                AND EXISTS(SELECT 1 FROM submission_dealer_access
                           WHERE submission_id = inventory_submissions.id
                           AND dealer_id = ?)))
       AND inventory_submissions.dealer_id != ?
     ORDER BY inventory_submissions.created_at DESC`
  ).bind(dealer.id, dealer.id, dealer.id).all();

  return json({ submissions: results.map(s => ({ ...s, i_expressed_interest: !!s.i_expressed_interest })) });
}

async function networkInventoryExpressInterest(request, env, params, dealer) {
  const submissionId = +params.id;
  const submission = await env.DB.prepare(`
    SELECT id FROM inventory_submissions
    WHERE id = ?
      AND (visibility = 'network'
           OR (visibility = 'selected'
               AND EXISTS(SELECT 1 FROM submission_dealer_access WHERE submission_id = inventory_submissions.id AND dealer_id = ?)))
  `).bind(submissionId, dealer.id).first();
  if (!submission) return json({ error: 'Listing not found.' }, 404);

  const body = await request.json().catch(() => ({}));
  const offerAmount = body.offer_amount != null && body.offer_amount !== '' ? +body.offer_amount : null;
  const message = (body.message || '').trim() || null;

  await env.DB.prepare(`
    INSERT INTO submission_interest (submission_id, dealer_id, offer_amount, message, updated_at)
    VALUES (?, ?, ?, ?, datetime('now'))
    ON CONFLICT(submission_id, dealer_id) DO UPDATE SET
      offer_amount = excluded.offer_amount, message = excluded.message, updated_at = datetime('now')
  `).bind(submissionId, dealer.id, offerAmount, message).run();

  return json({ success: true });
}

async function networkInventoryInterested(request, env, params, dealer) {
  const { results } = await env.DB.prepare(
    `SELECT inventory_submissions.id, inventory_submissions.year, inventory_submissions.make, inventory_submissions.model,
            inventory_submissions.trim, inventory_submissions.mileage, inventory_submissions.asking_price AS price,
            inventory_submissions.photo_url, inventory_submissions.listing_url,
            dealers.dealership_name as source_dealership_name,
            submission_interest.offer_amount, submission_interest.message, submission_interest.updated_at as interest_updated_at
     FROM submission_interest
     JOIN inventory_submissions ON inventory_submissions.id = submission_interest.submission_id
     JOIN dealers ON dealers.id = inventory_submissions.dealer_id
     WHERE submission_interest.dealer_id = ?
     ORDER BY submission_interest.updated_at DESC`
  ).bind(dealer.id).all();

  return json({ submissions: results.map(s => ({ ...s, i_expressed_interest: true })) });
}

// ── Admin actions ─────────────────────────────────────────────────
async function adminSubmissions(request, env) {
  const { results } = await env.DB.prepare(
    `SELECT inventory_submissions.id, inventory_submissions.year, inventory_submissions.make, inventory_submissions.model,
            inventory_submissions.trim, inventory_submissions.mileage, inventory_submissions.asking_price AS price,
            inventory_submissions.vin, inventory_submissions.exterior_color, inventory_submissions.engine,
            inventory_submissions.transmission, inventory_submissions.category, inventory_submissions.description,
            inventory_submissions.write_up, inventory_submissions.listing_url, inventory_submissions.photo_url,
            inventory_submissions.image_urls, inventory_submissions.status, inventory_submissions.visibility, inventory_submissions.created_at,
            dealers.name as dealer_name, dealers.dealership_name,
            (SELECT COUNT(*) FROM submission_interest WHERE submission_id = inventory_submissions.id) as interest_count,
            (SELECT GROUP_CONCAT(dealer_id) FROM submission_dealer_access WHERE submission_id = inventory_submissions.id) as selected_dealer_ids
     FROM inventory_submissions JOIN dealers ON dealers.id = inventory_submissions.dealer_id
     ORDER BY inventory_submissions.created_at DESC`
  ).all();
  return json({ submissions: results });
}

const SUBMISSION_EDITABLE_FIELDS = [
  'year', 'make', 'model', 'trim', 'mileage', 'asking_price', 'vin', 'exterior_color',
  'engine', 'transmission', 'category', 'description', 'write_up', 'listing_url',
];

async function adminUpdateSubmission(request, env, params) {
  const body = await request.json().catch(() => ({}));

  const sets = [];
  const values = [];
  for (const field of SUBMISSION_EDITABLE_FIELDS) {
    if (field in body) { sets.push(`${field} = ?`); values.push(body[field]); }
  }
  if ('status' in body) {
    if (!VALID_SUB_STATUSES.includes(body.status)) return json({ error: 'Invalid status.' }, 400);
    sets.push('status = ?'); values.push(body.status);
  }
  if ('visibility' in body) {
    if (!VALID_SUBMISSION_VISIBILITY.includes(body.visibility)) return json({ error: 'Invalid visibility.' }, 400);
    if (body.visibility === 'selected') {
      const dealerIds = Array.isArray(body.dealer_ids) ? body.dealer_ids.map(id => +id).filter(Boolean) : [];
      if (!dealerIds.length) return json({ error: 'Select at least one dealer.' }, 400);
      body._selectedDealerIds = dealerIds;
    }
    sets.push('visibility = ?'); values.push(body.visibility);
  }
  if (!sets.length) return json({ error: 'No editable fields provided.' }, 400);

  const id = +params.id;
  values.push(id);
  await env.DB.prepare(`UPDATE inventory_submissions SET ${sets.join(', ')} WHERE id = ?`).bind(...values).run();

  if (body._selectedDealerIds) {
    await env.DB.prepare('DELETE FROM submission_dealer_access WHERE submission_id = ?').bind(id).run();
    await env.DB.batch(body._selectedDealerIds.map(dealerId =>
      env.DB.prepare('INSERT INTO submission_dealer_access (submission_id, dealer_id) VALUES (?, ?)').bind(id, dealerId)
    ));
  }

  return json({ success: true });
}

async function adminDeleteSubmission(request, env, params) {
  await env.DB.prepare('DELETE FROM inventory_submissions WHERE id = ?').bind(+params.id).run();
  return json({ success: true });
}

// Admin-originated inventory item — the reverse of a dealer submitting to
// Jeff (e.g. a wholesale find Jeff wants to push out to Max or the network).
// Same required fields as submitVehicleManual, but dealer_id is the admin's
// own row (inventory_submissions.dealer_id is NOT NULL, and "submitted by
// TheExactMatch" reads correctly here) and visibility defaults to 'network'
// since the point of this route is pushing something out, not filing it away.
async function adminCreateSubmission(request, env, params, dealer) {
  const body = await request.json().catch(() => ({}));
  const year  = body.year != null ? +body.year : null;
  const make  = (body.make || '').trim();
  const model = (body.model || '').trim();
  const category = body.category;

  if (!year || !make || !model) return json({ error: 'Year, make, and model are required.' }, 400);
  if (!category) return json({ error: 'Category is required.' }, 400);

  const visibility = body.visibility || 'network';
  if (!VALID_SUBMISSION_VISIBILITY.includes(visibility)) return json({ error: 'Invalid visibility.' }, 400);

  let dealerIds = [];
  if (visibility === 'selected') {
    dealerIds = Array.isArray(body.dealer_ids) ? body.dealer_ids.map(id => +id).filter(Boolean) : [];
    if (!dealerIds.length) return json({ error: 'Select at least one dealer.' }, 400);
  }

  const result = await env.DB.prepare(`
    INSERT INTO inventory_submissions (
      dealer_id, year, make, model, trim, mileage, asking_price, vin, exterior_color, engine, transmission,
      category, description, listing_url, status, submission_method, visibility
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 'manual', ?)
  `).bind(
    dealer.id, year, make, model, (body.trim || '').trim() || null,
    body.mileage != null && body.mileage !== '' ? +body.mileage : null,
    body.price != null && body.price !== '' ? +body.price : null,
    (body.vin || '').trim() || null, (body.exterior_color || '').trim() || null,
    (body.engine || '').trim() || null, (body.transmission || '').trim() || null,
    category, (body.description || '').trim() || null, (body.listing_url || '').trim() || null,
    visibility
  ).run();

  const submissionId = result.meta.last_row_id;
  if (dealerIds.length) {
    await env.DB.batch(dealerIds.map(dealerId =>
      env.DB.prepare('INSERT INTO submission_dealer_access (submission_id, dealer_id) VALUES (?, ?)').bind(submissionId, dealerId)
    ));
  }

  return json({ success: true, id: submissionId });
}

// Same fetch + schema.org/OG/Claude-fallback pipeline as adminScrapeListingUrl
// (Find My Car), applied to a newsletter submission that's missing (or has
// a wrong) listing URL — lets admin backfill one on an existing submission
// instead of only being able to set it at dealer-submit time.
async function adminScrapeSubmissionListing(request, env, params) {
  const submission = await env.DB.prepare('SELECT * FROM inventory_submissions WHERE id = ?').bind(+params.id).first();
  if (!submission) return json({ error: 'Submission not found.' }, 404);

  const body = await request.json().catch(() => ({}));
  const url = (body.url || '').trim();
  if (!/^https?:\/\//i.test(url)) return json({ error: 'Please paste a full listing URL.' }, 400);

  let html;
  try {
    const res = await fetch(url, { headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchBot/1.0)' } });
    if (!res.ok) return json({ error: `Could not fetch that page (HTTP ${res.status}). Fill in the fields below manually.` });
    html = await res.text();
  } catch {
    return json({ error: 'Could not fetch that page. Fill in the fields below manually.' });
  }

  const structuredData = extractJsonLdVehicle(html);
  const ogData = extractOgTags(html);
  const photos = extractAllListingPhotos(structuredData, ogData, html, url);
  const structuredFields = extractStructuredVehicleFields(structuredData);
  const extracted = await extractListingWithClaude(env, html, structuredFields, ogData);
  const genericSpecs = extractGenericSpecLabelValues(cleanHtmlText(html));

  const hasAnyData = extracted.found_confidence !== 'none' || Object.values(structuredFields).some(v => v != null);
  if (!hasAnyData) return json({ error: "That page doesn't look like a vehicle listing. Fill in the fields below manually." });

  const merged = {
    year: structuredFields.year ?? extracted.year ?? submission.year,
    make: structuredFields.make || extracted.make || submission.make,
    model: structuredFields.model || extracted.model || submission.model,
    trim: extracted.trim || submission.trim,
    price: structuredFields.price ?? extracted.price ?? submission.asking_price,
    mileage: structuredFields.mileage ?? extracted.mileage ?? submission.mileage,
    vin: structuredFields.vin || genericSpecs.vin || extracted.vin || submission.vin,
    exterior_color: structuredFields.color || genericSpecs.exterior_color || extracted.color || submission.exterior_color,
    engine: structuredFields.engine || genericSpecs.engine || extracted.engine || submission.engine,
    transmission: structuredFields.transmission || genericSpecs.transmission || extracted.transmission || submission.transmission,
    photo_url: photos[0] || submission.photo_url,
    image_urls: JSON.stringify(photos.length ? photos : JSON.parse(submission.image_urls || '[]')),
  };

  const writeUp = await generateSubmissionWriteUp(env, { ...merged, category: submission.category }) || submission.write_up;

  await env.DB.prepare(`
    UPDATE inventory_submissions SET year=?, make=?, model=?, trim=?, asking_price=?, mileage=?, vin=?, exterior_color=?,
      engine=?, transmission=?, photo_url=?, image_urls=?, listing_url=?, write_up=? WHERE id=?
  `).bind(merged.year, merged.make, merged.model, merged.trim, merged.price, merged.mileage, merged.vin, merged.exterior_color,
    merged.engine, merged.transmission, merged.photo_url, merged.image_urls, url, writeUp, submission.id).run();

  return json({ success: true, confidence: extracted.found_confidence });
}

// Manual fallback for when extraction can't find any photo on the listing
// page (no schema.org image, no og:image) — same R2-backed pattern as
// adminUploadReportVehiclePhoto for Find My Car.
async function adminUploadSubmissionPhoto(request, env, params) {
  const submission = await env.DB.prepare('SELECT * FROM inventory_submissions WHERE id = ?').bind(+params.id).first();
  if (!submission) return json({ error: 'Submission not found.' }, 404);

  const formData = await request.formData().catch(() => null);
  const file = formData?.get('photo');
  if (!file || typeof file === 'string') return json({ error: 'No photo file provided.' }, 400);

  const key = `submissions/${params.id}`;
  await env.PHOTOS.put(key, file.stream(), { httpMetadata: { contentType: file.type || 'image/jpeg' } });

  const photoUrl = `https://theexactmatch.com/submissions/photos/${params.id}`;
  let photos = [];
  try { photos = JSON.parse(submission.image_urls || '[]'); } catch { photos = []; }
  if (!photos.includes(photoUrl)) photos.unshift(photoUrl);

  await env.DB.prepare('UPDATE inventory_submissions SET photo_url = ?, image_urls = ? WHERE id = ?')
    .bind(photoUrl, JSON.stringify(photos), +params.id).run();

  return json({ success: true, photo_url: photoUrl });
}

async function serveSubmissionPhoto(env, params, method) {
  const key = `submissions/${params.id}`;
  const object = method === 'HEAD' ? await env.PHOTOS.head(key) : await env.PHOTOS.get(key);
  if (!object) return new Response(method === 'HEAD' ? null : 'Not found', { status: 404 });
  return new Response(method === 'HEAD' ? null : object.body, {
    headers: { 'Content-Type': object.httpMetadata?.contentType || 'image/jpeg', 'Cache-Control': 'public, max-age=86400' },
  });
}

async function adminLeads(request, env) {
  const { results } = await env.DB.prepare(`
    SELECT sell_my_car_leads.*,
      COUNT(lead_interest.dealer_id) as interest_count,
      GROUP_CONCAT(dealers.dealership_name) as interested_dealers,
      vehicle_valuations.status as valuation_status,
      vehicle_valuations.vin as valuation_vin,
      vehicle_valuations.final_retail_value, vehicle_valuations.final_cash_value, vehicle_valuations.final_trade_in_value, vehicle_valuations.final_private_sale_value,
      vehicle_valuations.photo_confirmed, vehicle_valuations.low_confidence, vehicle_valuations.manually_adjusted,
      (SELECT url FROM valuation_photos WHERE valuation_id = vehicle_valuations.id AND slot = 'front_34' LIMIT 1) as front_photo_url
    FROM sell_my_car_leads
    LEFT JOIN lead_interest ON lead_interest.lead_id = sell_my_car_leads.id
    LEFT JOIN dealers ON dealers.id = lead_interest.dealer_id
    LEFT JOIN vehicle_valuations ON vehicle_valuations.lead_id = sell_my_car_leads.id
    GROUP BY sell_my_car_leads.id
    ORDER BY sell_my_car_leads.created_at DESC
  `).all();
  return json({ leads: results.map(l => ({ ...l, photo_confirmed: !!l.photo_confirmed, low_confidence: !!l.low_confidence, manually_adjusted: !!l.manually_adjusted })) });
}

async function deleteSellCarLead(env, leadId) {
  const valuation = await env.DB.prepare('SELECT id, token FROM vehicle_valuations WHERE lead_id = ?').bind(leadId).first();
  if (valuation) {
    const { results: photos } = await env.DB.prepare('SELECT slot, url FROM valuation_photos WHERE valuation_id = ?').bind(valuation.id).all();
    for (const photo of photos) {
      const filename = photo.url.split('/').pop();
      await env.PHOTOS.delete(`sell/${valuation.token}/${photo.slot}/${filename}`).catch(() => {});
    }
    await env.DB.prepare('DELETE FROM valuation_photos WHERE valuation_id = ?').bind(valuation.id).run();
    await env.DB.prepare('DELETE FROM vehicle_valuations WHERE id = ?').bind(valuation.id).run();
  }
  await env.DB.prepare('DELETE FROM lead_interest WHERE lead_id = ?').bind(leadId).run();
  await env.DB.prepare('DELETE FROM sell_my_car_leads WHERE id = ?').bind(leadId).run();
}

async function adminDeleteLead(request, env, params) {
  await deleteSellCarLead(env, +params.id);
  return json({ success: true });
}

async function adminGetLeadValuation(request, env, params) {
  const valuation = await env.DB.prepare(`
    SELECT vehicle_valuations.*,
      sell_my_car_leads.first_name, sell_my_car_leads.last_name, sell_my_car_leads.email, sell_my_car_leads.phone,
      sell_my_car_leads.zip, sell_my_car_leads.year AS lead_year, sell_my_car_leads.make AS lead_make,
      sell_my_car_leads.model AS lead_model, sell_my_car_leads.trim AS lead_trim,
      sell_my_car_leads.exterior_color, sell_my_car_leads.title_status AS lead_title_status
    FROM vehicle_valuations
    JOIN sell_my_car_leads ON sell_my_car_leads.id = vehicle_valuations.lead_id
    WHERE vehicle_valuations.lead_id = ?
  `).bind(+params.id).first();
  if (!valuation) return json({ error: 'No valuation found for this lead yet.' }, 404);
  const photos = await fetchPhotosBySlot(env, valuation.id);
  return json({
    valuation: { ...valuation, photo_confirmed: !!valuation.photo_confirmed, low_confidence: !!valuation.low_confidence, manually_adjusted: !!valuation.manually_adjusted },
    photos,
  });
}

// Priority order (lowest number = furthest along) used to pick which deal
// status to surface when a buyer has interest routed to more than one
// partner-sourced vehicle — shows the most active one, not just the first.
const DEAL_STATUS_PRIORITY_SQL = `CASE partner_leads.status
  WHEN 'won_delivered' THEN 1 WHEN 'won_delivery_pending' THEN 2 WHEN 'negotiations' THEN 3
  WHEN 'test_drive_scheduled' THEN 4 WHEN 'video_sent' THEN 5 WHEN 'still_shopping' THEN 6
  WHEN 'verified' THEN 7 WHEN 'pending_verification' THEN 8 WHEN 'interested' THEN 9
  WHEN 'lost' THEN 10 ELSE 11 END`;

async function adminFindLeads(request, env) {
  const { results } = await env.DB.prepare(`
    SELECT find_car_leads.*,
      find_car_reports.report_code, find_car_reports.status AS report_status,
      (SELECT COUNT(*) FROM report_vehicles WHERE report_vehicles.report_id = find_car_reports.id AND report_vehicles.interested = 1) AS interested_count,
      (SELECT partner_leads.status FROM report_vehicles JOIN partner_leads ON partner_leads.report_vehicle_id = report_vehicles.id
         WHERE report_vehicles.report_id = find_car_reports.id ORDER BY ${DEAL_STATUS_PRIORITY_SQL} LIMIT 1) AS deal_status,
      (SELECT partner_leads.id FROM report_vehicles JOIN partner_leads ON partner_leads.report_vehicle_id = report_vehicles.id
         WHERE report_vehicles.report_id = find_car_reports.id ORDER BY ${DEAL_STATUS_PRIORITY_SQL} LIMIT 1) AS deal_partner_lead_id
    FROM find_car_leads
    LEFT JOIN find_car_reports ON find_car_reports.find_lead_id = find_car_leads.id
    ORDER BY find_car_leads.created_at DESC
  `).all();
  return json({ leads: results });
}

// Admin-only manual entry point for Find My Car: same find_car_leads insert
// and generateReportForLead pipeline the customer-facing form/queue consumer
// uses (submitFindCarLead below), so the resulting report is indistinguishable
// downstream — just tagged source='admin_manual' so it can be told apart from
// organic form submissions in reporting. Deliberately skips the public form's
// side effects (client confirmation email, CRM lead-created/log-touch hooks,
// demand_signals logging): those assume a stranger who just filled out a web
// form, not a lead the admin is already handling personally.
//
// Runs generateReportForLead inline (like adminRegenerateReport does) rather
// than via the queue submitFindCarLead uses, so the admin gets the report
// code back in this response instead of having to poll the dashboard.
async function adminCreateFindCarLead(request, env, params, dealer) {
  const body        = await request.json().catch(() => ({}));
  const first_name  = (body.first_name || '').trim();
  const last_name   = (body.last_name || '').trim();
  const email       = (body.email || '').trim().toLowerCase();
  const phone       = (body.phone || '').trim();

  if (!first_name || !last_name || !email) return json({ error: 'Name and email are required.' }, 400);
  if (!EMAIL_RE.test(email)) return json({ error: 'Invalid email address.' }, 400);

  const maxMileage = parseInt(body.max_mileage, 10);
  if (!Number.isFinite(maxMileage) || maxMileage <= 0) return json({ error: 'Maximum mileage is required.' }, 400);

  const undecided = !!body.undecided;
  const preferred_make  = undecided ? null : (body.preferred_make || '').trim() || null;
  const preferred_model = undecided ? null : (body.preferred_model || '').trim() || null;
  const yearMinParsed = parseInt(body.year_min, 10);
  const yearMaxParsed = parseInt(body.year_max, 10);
  const year_min = !undecided && Number.isFinite(yearMinParsed) ? yearMinParsed : null;
  const year_max = !undecided && Number.isFinite(yearMaxParsed) ? yearMaxParsed : null;

  const result = await env.DB.prepare(`
    INSERT INTO find_car_leads (
      first_name, last_name, email, phone, zip, vehicle_type, size_preference, condition,
      budget_min, budget_max, max_mileage, timeline, payment_method, credit_range, desired_monthly_min, desired_monthly_max, down_payment,
      priorities, current_vehicle, current_like, current_change,
      trade_in, specific_needs, considering, anything_else,
      preferred_make, preferred_model, year_min, year_max, undecided, source
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'admin_manual')
  `).bind(
    first_name, last_name, email, phone,
    (body.zip || '').trim(), body.vehicle_type || '', body.size_preference || '', body.condition || '',
    (body.budget_min || '').toString().trim(), (body.budget_max || '').toString().trim(), maxMileage, body.timeline || '',
    body.payment_method || '', body.credit_range || '',
    (body.desired_monthly_min || '').toString().trim(), (body.desired_monthly_max || '').toString().trim(), (body.down_payment || '').toString().trim(),
    body.priorities || '',
    (body.current_vehicle || '').trim(), (body.current_like || '').trim(), (body.current_change || '').trim(),
    body.trade_in || '', (body.specific_needs || '').trim(), (undecided ? '' : (body.considering || '')).trim(), (body.anything_else || '').trim(),
    preferred_make, preferred_model, year_min, year_max, undecided ? 1 : 0
  ).run();

  const leadId = result.meta.last_row_id;

  await generateReportForLead(env, leadId);

  const report = await env.DB.prepare(
    'SELECT report_code, status FROM find_car_reports WHERE find_lead_id = ? ORDER BY id DESC LIMIT 1'
  ).bind(leadId).first();

  return json({ success: true, lead_id: leadId, report });
}

async function adminContactMessages(request, env) {
  const { results } = await env.DB.prepare(`
    SELECT contact_messages.*,
      EXISTS(SELECT 1 FROM admin_seen_items WHERE section = 'messages' AND item_id = contact_messages.id) as seen
    FROM contact_messages ORDER BY created_at DESC
  `).all();
  return json({ messages: results.map(m => ({ ...m, seen: !!m.seen })) });
}

// ── Public marketing-site form submissions ───────────────────────
// Color preference columns (migrate-find-car-colors.sql), added on first use
// so a deploy never waits on someone running the migration by hand. A
// "duplicate column" error just means they already exist.
let findCarColorColumnsReady = null;
function ensureFindCarColorColumns(env) {
  if (!findCarColorColumnsReady) {
    findCarColorColumnsReady = (async () => {
      for (const col of ['exterior_color_pref', 'interior_color_pref', 'heard_about', 'utm_source', 'utm_medium', 'utm_campaign']) {
        try {
          await env.DB.prepare(`ALTER TABLE find_car_leads ADD COLUMN ${col} TEXT`).run();
        } catch (err) {
          if (!/duplicate column/i.test(String(err?.message || err))) throw err;
        }
      }
    })().catch(err => { findCarColorColumnsReady = null; throw err; });
  }
  return findCarColorColumnsReady;
}

async function submitFindCarLead(request, env, params, dealer, token, ctx) {
  const body        = await request.json().catch(() => ({}));
  const first_name  = (body.first_name || '').trim();
  const last_name   = (body.last_name || '').trim();
  const email       = (body.email || '').trim().toLowerCase();
  const phone       = (body.phone || '').trim();

  if (!first_name || !last_name || !email) return json({ error: 'Name and email are required.' }, 400);
  if (!EMAIL_RE.test(email)) return json({ error: 'Invalid email address.' }, 400);

  // Required unless the buyer wants a new car (the "I know what I want"
  // path doesn't ask mileage for New). The column is nullable and the report
  // pipeline already treats a missing cap as "not specified".
  const isNewCar = /^new$/i.test(String(body.condition || '').trim());
  const parsedMileage = parseInt(body.max_mileage, 10);
  const maxMileage = Number.isFinite(parsedMileage) && parsedMileage > 0 ? parsedMileage : null;
  if (maxMileage === null && !isNewCar) return json({ error: 'Maximum mileage is required.' }, 400);

  const undecided = !!body.undecided;
  // Structured fields are meaningless once the client's told us they don't
  // know what they want yet — ignore anything the client left over from
  // before toggling to "not sure" rather than trust the client to have
  // cleared them.
  const preferred_make  = undecided ? null : (body.preferred_make || '').trim() || null;
  const preferred_model = undecided ? null : (body.preferred_model || '').trim() || null;
  const yearMinParsed = parseInt(body.year_min, 10);
  const yearMaxParsed = parseInt(body.year_max, 10);
  const year_min = !undecided && Number.isFinite(yearMinParsed) ? yearMinParsed : null;
  const year_max = !undecided && Number.isFinite(yearMaxParsed) ? yearMaxParsed : null;

  // Optional, and only the dropdown's own values; anything else is "no preference".
  const exteriorColorPref = cleanColorPref(body.exterior_color_pref, 'exterior');
  const interiorColorPref = cleanColorPref(body.interior_color_pref, 'interior');
  // Attribution: only the dropdown's own values count; UTM tags are
  // trimmed and capped so a crafted URL cannot stuff the lead record.
  const HEARD_ABOUT_OPTIONS = ['Google search', 'Instagram', 'Facebook', 'YouTube', 'TikTok', 'Friend or family', 'Dealer', 'Other'];
  const heardAbout = HEARD_ABOUT_OPTIONS.includes(String(body.heard_about || '').trim()) ? String(body.heard_about).trim() : '';
  const utm = (v) => String(v || '').trim().slice(0, 200);
  await ensureFindCarColorColumns(env);

  const result = await env.DB.prepare(`
    INSERT INTO find_car_leads (
      first_name, last_name, email, phone, zip, vehicle_type, size_preference, condition,
      budget_min, budget_max, max_mileage, timeline, payment_method, credit_range, desired_monthly_min, desired_monthly_max, down_payment,
      priorities, current_vehicle, current_like, current_change,
      trade_in, specific_needs, considering, anything_else,
      preferred_make, preferred_model, year_min, year_max, undecided, preferred_contact_method,
      exterior_color_pref, interior_color_pref, heard_about, utm_source, utm_medium, utm_campaign
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).bind(
    first_name, last_name, email, phone,
    (body.zip || '').trim(), body.vehicle_type || '', body.size_preference || '', body.condition || '',
    (body.budget_min || '').toString().trim(), (body.budget_max || '').toString().trim(), maxMileage, body.timeline || '',
    body.payment_method || '', body.credit_range || '',
    (body.desired_monthly_min || '').toString().trim(), (body.desired_monthly_max || '').toString().trim(), (body.down_payment || '').toString().trim(),
    body.priorities || '',
    (body.current_vehicle || '').trim(), (body.current_like || '').trim(), (body.current_change || '').trim(),
    body.trade_in || '', (body.specific_needs || '').trim(), (undecided ? '' : (body.considering || '')).trim(), (body.anything_else || '').trim(),
    preferred_make, preferred_model, year_min, year_max, undecided ? 1 : 0, (body.preferred_contact_method || '').trim(),
    exteriorColorPref, interiorColorPref, heardAbout, utm(body.utm_source), utm(body.utm_medium), utm(body.utm_campaign)
  ).run();

  const leadId = result.meta.last_row_id;
  if (ctx) {
    // The Tape Phase 2 hook: log every real client request so demand-side
    // scoring (segments/models clients are actually asking for) has data to
    // work with once it's activated — no scoring change yet, just collection.
    if (preferred_make) {
      const demandTaxonomy = taxonomyLookup(preferred_make, preferred_model);
      ctx.waitUntil(env.DB.prepare(`
        INSERT INTO demand_signals (source, brand, model, body_style, size, tier, electrified)
        VALUES ('find_my_car', ?, ?, ?, ?, ?, 'none')
      `).bind(preferred_make, preferred_model, demandTaxonomy?.body_style ?? null, demandTaxonomy?.size ?? null, demandTaxonomy?.tier ?? null).run()
        .catch(err => console.error('demand_signals insert failed', leadId, err)));
    }

    ctx.waitUntil(sendClientConfirmationEmail(env, { first_name, email }).catch(err => console.error('confirmation email failed', leadId, err)));
    ctx.waitUntil(sendAdminLeadAlert(env,
      `New Find My Car lead: ${first_name} ${last_name}`,
      brandedEmailHtml(`<p><strong>${escapeHtml(first_name)} ${escapeHtml(last_name)}</strong> just submitted Find My Car (lead ${leadId}).</p>
      <p>Email: ${escapeHtml(email)}<br/>Phone: ${escapeHtml(phone || 'not given')}<br/>
      Looking for: ${escapeHtml([body.size_preference, body.vehicle_type, preferred_make, preferred_model].filter(Boolean).join(' ') || 'help me decide')}<br/>
      Budget: $${escapeHtml(String(body.budget_min || '?'))} to $${escapeHtml(String(body.budget_max || '?'))} · Timeline: ${escapeHtml(body.timeline || 'not given')}${undecided ? '<br/><strong>Help-me-decide path: manual consult, report shell will be empty until sourced.</strong>' : ''}</p>
      <p><a href="https://crm.theexactmatch.com">Open CRM</a> · <a href="https://theexactmatch.com/Dealerportal.html">Open portal</a></p>`))
      .catch(err => console.error('admin lead alert failed', leadId, err)));
    // The report pipeline (Claude + Auto.dev, multiple round trips) can run
    // long enough to hit the hard 30s ctx.waitUntil() ceiling for HTTP-triggered
    // Workers, which silently kills the job with no trace. Queue consumers get
    // their own execution budget instead, so hand it off rather than run it inline.
    ctx.waitUntil(enqueueJob(env, { type: 'find_car_report', leadId }));

    // Sequential, not two parallel waitUntil calls — the touch-log call needs the
    // deal to already exist, and parallel calls have no ordering guarantee, which
    // let this 404 silently and drop the confirmation-email log entry.
    ctx.waitUntil((async () => {
      try {
        await notifyCrm(env, '/api/hooks/lead-created', {
          funnel_type: 'find_my_car', source_lead_id: leadId,
          first_name, last_name, email, phone,
          current_vehicle: (body.current_vehicle || '').trim() || null,
          vehicle_description: [body.vehicle_type, body.size_preference].filter(Boolean).join(' · ') || null,
          budget_min: body.budget_min || null, budget_max: body.budget_max || null, credit_range: body.credit_range || null,
          trade_in: body.trade_in && !/^no$/i.test(String(body.trade_in).trim()) ? 1 : 0,
          preferred_contact_method: (body.preferred_contact_method || '').trim() || null,
        });
        await notifyCrm(env, '/api/hooks/log-touch', {
          funnel_type: 'find_my_car', source_lead_id: leadId, type: 'confirmation_email',
        });
      } catch (err) {
        console.error('CRM hook failed', leadId, err);
      }
    })());
  }

  return json({ success: true });
}

// ── Automated report pipeline ────────────────────────────────────
function escapeHtml(str) {
  return String(str ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function brandedEmailHtml(innerHtml) {
  return `
  <div style="background:#F5F0E8;padding:2rem 0;font-family:Georgia,serif;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #DDD8CC;border-radius:4px;overflow:hidden;">
      <tr>
        <td style="background:#0C1C33;padding:1.75rem 2rem;text-align:center;">
          <span style="font-family:Georgia,serif;font-size:1.3rem;color:#ffffff;letter-spacing:.02em;">The<span style="color:#C09A5B;">Exact</span>Match</span>
        </td>
      </tr>
      <tr>
        <td style="padding:2rem;font-family:Helvetica,Arial,sans-serif;font-size:.95rem;line-height:1.7;color:#0C1C33;">
          ${innerHtml}
        </td>
      </tr>
      <tr>
        <td style="background:#EDE7D9;padding:1.25rem 2rem;text-align:center;font-family:Helvetica,Arial,sans-serif;font-size:.72rem;color:#4A5568;">
          TheExactMatch.com &middot; (512) 650-9328
        </td>
      </tr>
    </table>
  </div>`;
}

function sendClientConfirmationEmail(env, lead) {
  const html = brandedEmailHtml(`
    <p>Hey ${escapeHtml(lead.first_name)},</p>
    <p>We got your request and we're already working on finding your options. You'll hear from us within the hour.</p>
    <p>In the meantime, feel free to reply to this email with any questions.</p>
    <p>— Jeff</p>
  `);
  return sendBrevoEmail(env, {
    to: lead.email,
    subject: "We've got your request — options coming your way",
    html,
  });
}

async function sendBrevoEmail(env, { to, subject, html }) {
  try {
    const res = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'api-key': env.BREVO_API_KEY },
      body: JSON.stringify({
        sender: { email: 'theexactmatch@gmail.com', name: 'TheExactMatch' },
        to: [{ email: to }],
        subject,
        htmlContent: html,
      }),
    });
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      console.error('Brevo email rejected', res.status, body);
      await env.DB.prepare(`INSERT INTO admin_audit_log (event, detail) VALUES ('brevo_email_failed', ?)`)
        .bind(`to=${to} subject=${subject} status=${res.status} ${body.slice(0, 300)}`).run().catch(() => {});
      return { ok: false, status: res.status, error: body.slice(0, 300) };
    }
    return { ok: true };
  } catch (err) {
    console.error('Brevo email failed', err);
    await env.DB.prepare(`INSERT INTO admin_audit_log (event, detail) VALUES ('brevo_email_failed', ?)`)
      .bind(`to=${to} subject=${subject} error=${String(err && err.message || err).slice(0, 300)}`).run().catch(() => {});
    return { ok: false, error: String(err && err.message || err) };
  }
}

// Admin lead alerts: retry once, failure is audit-logged by sendBrevoEmail
// and the CRM lead sync re-alerts hourly until Brevo accepts. A lead must
// never depend on a single fire-and-forget email again (Dec 29, 2026).
async function sendAdminLeadAlert(env, subjectOrOpts, htmlArg) {
  const subject = typeof subjectOrOpts === 'object' ? subjectOrOpts.subject : subjectOrOpts;
  const html = typeof subjectOrOpts === 'object' ? subjectOrOpts.html : htmlArg;
  let res = await sendBrevoEmail(env, { to: 'theexactmatch@gmail.com', subject, html });
  if (!res.ok) res = await sendBrevoEmail(env, { to: 'theexactmatch@gmail.com', subject, html });
  return res;
}

async function sendBrevoTemplateEmail(env, { to, templateId, params }) {
  try {
    const res = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'api-key': env.BREVO_API_KEY },
      body: JSON.stringify({
        to: [{ email: to }],
        templateId,
        params,
      }),
    });
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      console.error('Brevo template email rejected', res.status, body);
    }
  } catch (err) {
    console.error('Brevo template email failed', err);
  }
}

// Shared with the DLQ consumer below — same alert for "never made it into
// the queue" as for "went through the queue and exhausted its retries",
// since either way a job silently vanished and a human needs to know.
function sendJobFailureAlert(env, body, reason) {
  return sendBrevoEmail(env, {
    to: 'theexactmatch@gmail.com',
    subject: '⚠️ Background job permanently failed',
    html: brandedEmailHtml(`
      <p>${escapeHtml(reason)}</p>
      <p><strong>Type:</strong> ${escapeHtml(body?.type || 'unknown')}<br/>
      <strong>Lead ID:</strong> ${escapeHtml(body?.leadId ?? 'unknown')}</p>
      <p>Check the Cloudflare dashboard's Workers Logs for theexactmatch-dealer-api around this time for the actual error, then re-trigger manually if needed.</p>
    `),
  });
}

// Enqueuing itself can fail (a transient Cloudflare Queues error, not a bug
// in the job) — the same "silent, zero-trace" failure mode the dead-letter
// alert exists to catch, just one step earlier, before the message is even
// in the queue to retry or dead-letter. Confirmed live: two real leads
// (find_car_report jobs) vanished this way with no report and no alert.
// A couple of quick retries absorb the transient case; if it still won't
// enqueue, alert immediately instead of leaving it to a console.error
// nobody's watching.
async function enqueueJob(env, body, options) {
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      await env.JOB_QUEUE.send(body, options);
      return;
    } catch (err) {
      console.error(`enqueue attempt ${attempt} failed`, body, err);
      if (attempt === 3) {
        await sendJobFailureAlert(env, body, 'Failed to enqueue after 3 attempts — this job never started and will not retry on its own.')
          .catch(alertErr => console.error('enqueue-failure alert email failed', body, alertErr));
        return;
      }
      await new Promise(resolve => setTimeout(resolve, attempt * 500));
    }
  }
}

// ── CRM notification hooks ─────────────────────────────────────────
// Fire-and-forget calls into the standalone CRM Worker so it can track leads
// and log milestone emails. Every call site wraps this in ctx.waitUntil(...).catch(...)
// (or a plain .catch() inside a queue consumer) — a CRM outage or bug here must
// never affect the live Find My Car / Sell My Car pipeline.
async function notifyCrm(env, path, body) {
  const res = await fetch(env.CRM_HOOK_URL + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Hook-Secret': env.CRM_HOOK_SECRET },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const errBody = await res.text().catch(() => '');
    throw new Error(`CRM hook ${path} returned ${res.status}: ${errBody}`);
  }
}

function clientDetailsBlock(lead) {
  return `- Vehicle type: ${lead.vehicle_type || 'not specified'}
- Size preference: ${lead.size_preference || 'not specified'}
- Condition: ${lead.condition || 'not specified'}
- Budget: $${lead.budget_min || '?'} to $${lead.budget_max || '?'}
- Maximum mileage: ${lead.max_mileage != null ? Number(lead.max_mileage).toLocaleString() + ' miles' : 'not specified'}
- Timeline: ${lead.timeline || 'not specified'}
- Payment method: ${lead.payment_method || 'not specified'}
${(lead.payment_method === 'Financing' || lead.payment_method === 'Leasing') ? `- Credit range: ${lead.credit_range || 'not specified'}
- Desired monthly payment: $${lead.desired_monthly_min || '?'} to $${lead.desired_monthly_max || '?'}
- Down payment available: $${lead.down_payment || 'not specified'}` : ''}
- Priorities: ${lead.priorities || 'not specified'}
- Current vehicle: ${lead.current_vehicle || 'none stated'}
- What they like about their current vehicle: ${lead.current_like || 'not specified'}
- What they want to change: ${lead.current_change || 'not specified'}
- Interested in a trade-in: ${lead.trade_in || 'not specified'}
- Specific needs/requirements: ${lead.specific_needs || 'none stated'}
- Preferred make: ${lead.preferred_make || 'not specified'}
- Preferred model: ${lead.preferred_model || 'not specified'}
- Preferred year range: ${(lead.year_min || lead.year_max) ? `${lead.year_min || 'any'}–${lead.year_max || 'any'}` : 'not specified'}
- Other makes/models also open to: ${lead.considering || 'none stated'}
- Color preference (nice-to-have only; never trade fit, price, or condition for it): exterior ${lead.exterior_color_pref || 'no preference'}, interior ${lead.interior_color_pref || 'no preference'}
- Anything else: ${lead.anything_else || 'none stated'}`;
}

// Shared with generateReportForLead, which needs the same "is Claude
// actually pinned to one exact vehicle" signal to decide whether pulling a
// partner inventory snapshot is worth the extra Auto.dev calls — skip it
// only when there's truly no picking freedom to use it.
function isPinnedToSingleVehicle(lead) {
  if ((lead.preferred_make || '').trim() && (lead.preferred_model || '').trim()) return true;
  if ((lead.preferred_make || '').trim()) return false; // brand-only still has model-picking freedom
  const extras = (lead.considering || '').trim();
  if (!extras) return false;
  return extras.split(',').map(s => s.trim()).filter(Boolean).length === 1;
}

// The "Any Other Makes or Models You're Also Open To?" field (lead.considering)
// has always accepted a comma-separated list per its own placeholder text
// ("e.g. Toyota RAV4, Honda CR-V" — two different vehicles, not one) — kept
// as a free-text secondary signal now that Preferred Make/Model/Year are
// their own structured fields, rather than the single overloaded field that
// used to have to carry both "the one thing they want" and "a shortlist"
// (see the shortlist bug from lead 54: "Mercedes, Honda, Audi" broke the old
// "all 3 picks MUST be this one exact make/model" instruction).
function buildVehiclePrompt(lead, partnerInventoryText) {
  const year = new Date().getFullYear();
  const make = (lead.preferred_make || '').trim();
  const model = (lead.preferred_model || '').trim();
  const yearRangeText = (lead.year_min || lead.year_max) ? `${lead.year_min || 'any'}–${lead.year_max || 'any'}` : '';
  const extras = (lead.considering || '').trim();
  const extraCandidates = extras ? extras.split(',').map(s => s.trim()).filter(Boolean) : [];
  const extrasNote = extraCandidates.length
    ? ` They also mentioned being open to: ${extraCandidates.map(c => `"${c}"`).join(', ')} — treat these as secondary options, not a requirement.`
    : '';

  const partnerBlock = (intro) => partnerInventoryText ? `

Our dealer partner network currently has this real, in-stock inventory (not exhaustive, just a sample):
${partnerInventoryText}

${intro}` : '';

  let vehicleInstruction;
  if (make && model) {
    vehicleInstruction = `The client told us the specific make/model they want: "${make} ${model}"${yearRangeText ? ` (year range: ${yearRangeText})` : ''}. All 3 recommendations MUST be that exact make and model — vary them by year, trim, or configuration only, and stay inside the year range if one was given. Do not substitute a different make/model, even a similar one, unless "${make} ${model}" isn't a real, buildable vehicle.${extrasNote}`;
  } else if (make) {
    vehicleInstruction = `The client told us they want a ${make}${yearRangeText ? ` (year range: ${yearRangeText})` : ''}, but hasn't picked a specific model. Recommend 3 different ${make} models/trims that best fit the rest of their answers.${extrasNote}${partnerBlock(`When more than one ${make} model would reasonably fit, prefer whichever is available from this partner inventory — that's the inventory we can actually route them to.`)}`;
  } else if (extraCandidates.length > 1) {
    vehicleInstruction = `The client named a shortlist of makes/models they're considering: ${extraCandidates.map(c => `"${c}"`).join(', ')}. Recommend 3 vehicles drawn from this shortlist — you don't need to cover every candidate, and recommending more than one configuration of the same candidate is fine if it's clearly the best overall fit. Don't substitute something outside this shortlist unless one of these isn't a real, buildable vehicle.${partnerBlock(`When more than one shortlisted candidate would reasonably fit the client's budget, priorities, and mileage cap, prefer whichever is available from this partner inventory — that's the inventory we can actually route them to.`)}`;
  } else if (extraCandidates.length === 1) {
    vehicleInstruction = `The client told us the specific make/model they want: "${extraCandidates[0]}". All 3 recommendations MUST be that exact make and model — vary them by year, trim, or configuration only. Do not substitute a different make/model, even a similar one, unless what they wrote isn't a real, buildable vehicle.`;
  } else {
    vehicleInstruction = `The client did not name a specific make/model, so use the rest of their answers (vehicle type, priorities, budget, etc.) to recommend the 3 best-fitting vehicles — these may span different makes/models.${partnerBlock(`Since the client has no specific make/model requirement, strongly prefer recommending vehicles from this list when they reasonably fit the client's budget, priorities, and mileage cap — that's the inventory we can actually route them to. Only recommend something outside this list if nothing in it is a reasonable fit for what they're looking for.`)}`;
  }

  return `A car-buying client filled out our "Find My Car" form. Based on their answers, recommend exactly 3 specific vehicles (year, make, model, trim) that best fit their needs. For each, write a short rationale addressed DIRECTLY to the client in second person — always "you"/"your", never "they"/"their"/"the client"/"the buyer". For example: "This fits your need for extra cargo space" — not "This fits their need for extra cargo space."

${vehicleInstruction}

Client details:
${clientDetailsBlock(lead)}

Recommend real vehicles (roughly ${year - 3}–${year} model years) that a dealer network would realistically have in stock, fitting their stated budget range. Overall vehicle price/value is still the primary constraint, but when paying via financing or leasing, use their credit range, desired monthly payment, and down payment to judge which specific trims and model years are realistic for them.

The client's maximum mileage is a hard constraint, not a preference: ${lead.max_mileage != null ? Number(lead.max_mileage).toLocaleString() + ' miles' : 'not specified'}. Do not recommend a year/trim/configuration where realistic, currently-available examples typically run higher mileage than this cap — for example, don't recommend an older model year or a rare/low-production trim if the used market for that specific vehicle tends to only turn up higher-mileage examples. Favor model years and trims where finding an example under this mileage cap, within their budget, is realistic.`;
}

// pickVehicles' rationale describes an imagined vehicle written before any
// real search happens — the eventual matched listing can differ in year,
// trim, price, and mileage from what Claude guessed. This regenerates the
// rationale against the actual matched listing so the paragraph a client
// reads always describes the real car in front of them, not the original
// guess. Called only for a real match (source === 'autodev'), never for
// sourcing_in_progress placeholders.
async function regenerateRationale(env, lead, vehicle) {
  const tool = {
    name: 'record_rationale',
    description: 'Write why this specific, real, currently-listed vehicle fits this buyer.',
    strict: true,
    input_schema: {
      type: 'object',
      properties: {
        rationale: { type: 'string', description: 'Why this fits your budget, priorities, and situation, written in second person, directly addressing the client as "you"/"your". No em dashes — use periods or commas instead.' },
      },
      required: ['rationale'],
      additionalProperties: false,
    },
  };

  const prompt = `A car-buying client filled out our "Find My Car" form. We found this real, currently-listed vehicle for them. Write a short rationale (2-4 sentences) explaining why THIS SPECIFIC vehicle, with its real price and mileage, fits them. Written in second person, directly addressing the client as "you"/"your" — never "they"/"their"/"the client"/"the buyer". Do not use em dashes.

Client details:
${clientDetailsBlock(lead)}

The real vehicle we found for them:
- ${vehicle.year} ${vehicle.make} ${vehicle.model} ${vehicle.trim}
- Price: $${vehicle.price != null ? Number(vehicle.price).toLocaleString() : 'not listed'}
- Mileage: ${vehicle.mileage != null ? Number(vehicle.mileage).toLocaleString() + ' miles' : 'not listed'}
- Dealer: ${vehicle.dealer_name || 'unknown'}${vehicle.dealer_city ? `, ${vehicle.dealer_city}` : ''}${vehicle.dealer_state ? `, ${vehicle.dealer_state}` : ''}`;

  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({
      model: 'claude-sonnet-4-6', max_tokens: 1024,
      tools: [tool], tool_choice: { type: 'tool', name: 'record_rationale' },
      messages: [{ role: 'user', content: prompt }],
    }),
  });
  if (!res.ok) return null;
  const data = await res.json();
  if (data.stop_reason === 'refusal') return null;
  const toolUse = (data.content || []).find(b => b.type === 'tool_use');
  return toolUse ? toolUse.input.rationale : null;
}

async function pickVehicles(env, lead, partnerInventoryText) {
  const tool = {
    name: 'record_recommendations',
    description: 'Record exactly 3 recommended vehicles for this buyer.',
    strict: true,
    input_schema: {
      type: 'object',
      properties: {
        vehicles: {
          type: 'array',
          description: 'Exactly 3 vehicle recommendations, no more and no fewer.',
          items: {
            type: 'object',
            properties: {
              year: { type: 'integer' },
              make: { type: 'string' },
              model: { type: 'string' },
              trim: { type: 'string' },
              rationale: { type: 'string', description: 'Why this fits your budget, priorities, and situation — written in second person, directly addressing the client as "you"/"your"' },
            },
            required: ['year', 'make', 'model', 'trim', 'rationale'],
            additionalProperties: false,
          },
        },
      },
      required: ['vehicles'],
      additionalProperties: false,
    },
  };

  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-api-key': env.ANTHROPIC_API_KEY,
      'anthropic-version': '2023-06-01',
    },
    body: JSON.stringify({
      model: 'claude-sonnet-4-6',
      max_tokens: 2048,
      tools: [tool],
      tool_choice: { type: 'tool', name: 'record_recommendations' },
      messages: [{ role: 'user', content: buildVehiclePrompt(lead, partnerInventoryText) }],
    }),
  });

  if (!res.ok) throw new Error(`Claude API error (recommendations): HTTP ${res.status}`);
  const data = await res.json();
  if (data.stop_reason === 'refusal') throw new Error('Claude declined the recommendation request');
  const toolUse = (data.content || []).find(b => b.type === 'tool_use');
  if (!toolUse) throw new Error('Claude did not return a tool_use block: ' + JSON.stringify(data));
  const vehicles = toolUse.input.vehicles || [];
  if (vehicles.length !== 3) throw new Error(`Expected 3 vehicles, got ${vehicles.length}: ` + JSON.stringify(vehicles));
  return vehicles;
}

// ── Find My Car: Auto.dev vehicle listings + photos ──────────────
// Replaces Marketcheck for sourcing real inventory (below). Sell My Car's
// separate valuation pipeline (VIN decode + comps, further down this file)
// still uses Marketcheck independently — not part of this migration.
const AUTODEV_BASE_URL = 'https://api.auto.dev';

// NOTE: listings calls deliberately do NOT use ?select=. retailListing.dealerId
// — required for safe partner-dealer matching — silently returns null under
// ?select= no matter the field path (confirmed live, several variants tried).
// Full nested objects cost more payload but that's not what the free tier
// meters; call count is, and this doesn't add any calls.

// Shared wrapper for every Auto.dev call: Bearer auth, one retry after a 1s
// wait on 429 (free tier is 5 req/s), and a row in autodev_api_log so
// monthly usage can be tracked against the 1,000-call/month free tier.
async function autodevFetch(env, path, params, { leadId } = {}) {
  const url = new URL(AUTODEV_BASE_URL + path);
  for (const [k, v] of Object.entries(params || {})) {
    if (v != null && v !== '') url.searchParams.set(k, String(v));
  }

  const doFetch = () => fetch(url.toString(), {
    headers: { 'Authorization': `Bearer ${env.AUTODEV_API_KEY}`, 'Content-Type': 'application/json' },
  });

  let res = await doFetch();
  if (res.status === 429) {
    await new Promise(r => setTimeout(r, 1000));
    res = await doFetch();
  }

  const data = await res.json().catch(() => null);
  const resultCount = Array.isArray(data?.data) ? data.data.length
    : Array.isArray(data?.data?.retail) ? data.data.retail.length
    : null;

  try {
    await env.DB.prepare(
      `INSERT INTO autodev_api_log (endpoint, params, status_code, result_count, lead_id) VALUES (?, ?, ?, ?, ?)`
    ).bind(path, JSON.stringify(params || {}), res.status, resultCount, leadId ?? null).run();
  } catch (err) {
    console.error('autodev_api_log insert failed', err);
  }

  return { ok: res.ok, status: res.status, data };
}

// Auto.dev returns [lng, lat] (GeoJSON order). [0, 0] means the listing's
// location never resolved — treat it as unknown distance, not "at the
// equator/prime meridian".
function autodevListingDistance(clientCentroid, location) {
  if (!clientCentroid || !Array.isArray(location) || location.length !== 2) return null;
  const [lng, lat] = location;
  if (lat === 0 && lng === 0) return null;
  return haversineMiles(clientCentroid, [lat, lng]);
}

// Some Auto.dev listings (confirmed live — regional/superstore dealers like
// EchoPark and Avis Car Sales especially) carry a synthetic "#1234..."
// fragment in retailListing.vdp instead of a real link.
function isValidVdpUrl(url) {
  if (!url) return false;
  return /^https?:\/\//i.test(url);
}

// Maps one full (non-select) listing object to the shape the rest of the
// pipeline expects. Field names verified against a live Auto.dev response,
// not assumed from docs alone.
function mapAutodevListing(raw, distanceMiles) {
  const v = raw.vehicle || {};
  const r = raw.retailListing || {};
  return {
    vin: v.vin || raw.vin || null,
    year: v.year ?? null,
    make: v.make || null,
    model: v.model || null,
    trim: v.trim || null,
    drivetrain: v.drivetrain || null,
    transmission: v.transmission || null,
    engine: v.engine || null,
    exterior_color: v.exteriorColor || null,
    interior_color: v.interiorColor || null,
    price: r.price ?? null,
    mileage: r.miles ?? null,
    dealer_name: r.dealer || null,
    autodev_dealer_id: r.dealerId || null,
    dealer_city: r.city || null,
    dealer_state: r.state || null,
    vdp_url: r.vdp || null,
    primary_image: r.primaryImage || null,
    photo_count: r.photoCount ?? null,
    distance_miles: distanceMiles,
  };
}

// Caps how many partner-dealer-scoped supplementary searches fire per
// searchAutodevListings call, so partner count growth can't blow up the
// per-report call budget. Raised from 3 now that the network has grown
// past 3 distinct dealerships (Texas markets beyond Houston/Austin) —
// at 3, the tail of the partner list (by dealer id) was silently never
// searched at all for any pick, regardless of dedup below.
const MAX_PARTNER_INVENTORY_SEARCHES = 6;

// Auto.dev has no exact dealerId filter (confirmed: 400 "Invalid parameter"
// on retailListing.dealerId) — only a dealer NAME filter, and that name
// isn't unique (confirmed live: two unrelated dealers both named "Audi
// North Austin", one of them selling unrelated used inventory). So this
// searches by name, then discards anything whose returned dealerId doesn't
// match the one captured for this partner via the admin lookup route,
// rather than trusting the name match alone.
async function searchAutodevPartnerInventory(env, dealer, { make, model, yearMin, yearMax, priceMax, maxMileage, used, zip, leadId, clientCentroid }) {
  const params = {
    'retailListing.dealer': dealer.dealership_name,
    'vehicle.make': make || undefined,
    'vehicle.model': model || undefined,
    'vehicle.year': (yearMin && yearMax) ? `${yearMin}-${yearMax}` : undefined,
    'retailListing.price': priceMax ? `0-${Math.round(Number(priceMax))}` : undefined,
    'retailListing.miles': maxMileage ? `0-${Math.round(Number(maxMileage))}` : undefined,
    'retailListing.used': used === true ? 'true' : (used === false ? 'false' : undefined),
    zip: zip || undefined,
    limit: 20,
  };
  const { ok, data } = await autodevFetch(env, '/listings', params, { leadId });
  if (!ok || !Array.isArray(data?.data)) return [];
  return data.data
    .map(raw => mapAutodevListing(raw, autodevListingDistance(clientCentroid, raw.location)))
    .filter(l => l.autodev_dealer_id === dealer.autodev_dealer_id && isValidVdpUrl(l.vdp_url));
}

// Single call at 100mi; if empty, exactly one fallback call at 300mi — no
// radius ladder, no pool-size threshold. Sorted by distance from the
// client's zip in-Worker, since Auto.dev doesn't support distance sort
// server-side (confirmed in docs).
async function searchAutodevListings(env, { make, model, trim, zip, yearMin, yearMax, priceMax, maxMileage, used, leadId, partnerDealers, colorPrefs }) {
  const clientCentroid = zipCentroid(zip);

  const baseParams = {
    'vehicle.make': make || undefined,
    'vehicle.model': model || undefined,
    'vehicle.year': (yearMin && yearMax) ? `${yearMin}-${yearMax}` : undefined,
    'retailListing.price': priceMax ? `0-${Math.round(Number(priceMax))}` : undefined,
    // max_mileage is a hard constraint the customer set explicitly (unlike
    // radius, which the fallback ladder below is allowed to widen) — filtered
    // server-side so we never spend an API call pulling listings we'd throw away.
    'retailListing.miles': maxMileage ? `0-${Math.round(Number(maxMileage))}` : undefined,
    'retailListing.used': used === true ? 'true' : (used === false ? 'false' : undefined),
    zip: zip || undefined,
    limit: 50,
  };

  async function callAt(distance) {
    const { ok, status, data } = await autodevFetch(env, '/listings', { ...baseParams, distance }, { leadId });
    return { ok, status, listings: (ok && Array.isArray(data?.data)) ? data.data : [] };
  }

  let radius = 100;
  let result = await callAt(radius);
  let usedFallback = false;
  if (result.ok && result.listings.length === 0) {
    radius = 300;
    result = await callAt(radius);
    usedFallback = true;
  }

  // A meaningful share of Auto.dev listings (regional/superstore dealers in
  // particular — EchoPark, Avis Car Sales) carry a synthetic "#1234..."
  // fragment in retailListing.vdp instead of a real URL. A candidate we can't
  // link the client to isn't usable inventory, so it's filtered out here
  // rather than surfaced with a dead link.
  let mapped = result.listings
    .map(raw => mapAutodevListing(raw, autodevListingDistance(clientCentroid, raw.location)))
    .filter(l => isValidVdpUrl(l.vdp_url));
  if (trim) {
    const trimFiltered = mapped.filter(l => trimMatches(l.trim, trim, l.model, model));
    if (trimFiltered.length) mapped = trimFiltered;
  }

  // Dedicated per-partner-dealer search, merged in before the general sort
  // so partner inventory is guaranteed to be considered even if it wouldn't
  // otherwise surface in the general 100/300mi pool (e.g. a partner dealer
  // just outside the general search's candidate cutoff). Capped and
  // deduped by VIN against what the general search already found.
  if (partnerDealers?.length) {
    const existingVins = new Set(mapped.map(l => l.vin).filter(Boolean));
    // partnerDealers can contain two rows for one physical dealership (e.g.
    // Audi North Austin's shared-rep exception, ids 5/6, same
    // autodev_dealer_id) — intentional for partitionByPartnerDealer's
    // alternation logic below, but a plain slice() here would burn 2 of the
    // cap's slots on one real dealer's inventory. Dedupe by dealer id just
    // for deciding which dealers actually get searched.
    const seenDealerIds = new Set();
    const dealersToSearch = partnerDealers.filter(d => {
      if (seenDealerIds.has(d.autodev_dealer_id)) return false;
      seenDealerIds.add(d.autodev_dealer_id);
      return true;
    }).slice(0, MAX_PARTNER_INVENTORY_SEARCHES);
    const partnerBatches = await Promise.all(
      dealersToSearch.map(d =>
        searchAutodevPartnerInventory(env, d, { make, model, yearMin, yearMax, priceMax, maxMileage, used, zip, leadId, clientCentroid })
      )
    );
    for (const batch of partnerBatches) {
      for (const l of batch) {
        if (l.vin && existingVins.has(l.vin)) continue;
        if (l.vin) existingVins.add(l.vin);
        mapped.push(l);
      }
    }
  }

  // A color match counts as a few miles closer (colors.js), so it only
  // breaks near-ties. Nothing is filtered out, and the partner-dealer
  // partition below still runs after this.
  const effectiveMiles = (l) => l.distance_miles - colorBonusMiles(l, colorPrefs);
  mapped.sort((a, b) => {
    if (a.distance_miles == null && b.distance_miles == null) return 0;
    if (a.distance_miles == null) return 1;
    if (b.distance_miles == null) return -1;
    return effectiveMiles(a) - effectiveMiles(b);
  });

  // Partner dealers rank first (exact dealerId match), distance-sorted
  // within each group since the partition preserves whatever order it
  // received.
  if (partnerDealers?.length) mapped = await partitionByPartnerDealer(env, mapped, partnerDealers);

  return { listings: mapped, radius, usedFallback, ok: result.ok, status: result.status };
}

// Called only for the 3 finalist vehicles, never the full candidate pools.
// Sequential with a ~250ms stagger after the first call (not Promise.all) so
// a single report generation, combined with its listings calls, stays well
// under the 5 req/s free-tier limit. Never fails the pipeline — an empty
// photo array just flags the vehicle for Jeff to source images manually.
async function fetchAutodevPhotos(env, vin, { leadId, staggerMs = 0 } = {}) {
  if (!vin) return { photos: [], photosMissing: true };
  if (staggerMs > 0) await new Promise(r => setTimeout(r, staggerMs));

  const { ok, data } = await autodevFetch(env, `/photos/${encodeURIComponent(vin)}`, {}, { leadId });
  const retail = ok ? (data?.data?.retail || []) : [];
  return { photos: retail, photosMissing: retail.length === 0 };
}

async function fetchFinalistPhotos(env, finalists, leadId) {
  const out = [];
  for (let i = 0; i < finalists.length; i++) {
    out.push(await fetchAutodevPhotos(env, finalists[i]?.vin, { leadId, staggerMs: i === 0 ? 0 : 250 }));
  }
  return out;
}

// Single-VIN re-pull (GET https://api.auto.dev/listings/{vin}, confirmed
// against current docs.auto.dev) — used by the partner verification handoff
// to help confirm a specific matched listing is still available. Envelope
// is a single object (`{data: {...}}`), not an array, so autodevFetch's
// generic result-count logic just logs null for this call — that's fine,
// it doesn't affect the log's usefulness for tracking free-tier usage.
async function getAutodevListingByVin(env, vin, { leadId } = {}) {
  if (!vin) return null;
  const { ok, data } = await autodevFetch(env, `/listings/${encodeURIComponent(vin)}`, {}, { leadId });
  if (!ok || !data?.data) return null;
  return mapAutodevListing(data.data, null);
}

// TEMPORARY admin-only route to run a real end-to-end Auto.dev search +
// finalist-photo call and inspect the raw response mapping before the new
// pipeline is wired into generateReportForLead. Remove once the migration
// is confirmed and shipped.
async function debugAutodevTest(request, env) {
  const url = new URL(request.url);
  const make = url.searchParams.get('make') || 'Mazda';
  const model = url.searchParams.get('model') || 'CX-5';
  const zip = url.searchParams.get('zip') || '77002';
  const yearMin = url.searchParams.get('yearMin') ? +url.searchParams.get('yearMin') : undefined;
  const yearMax = url.searchParams.get('yearMax') ? +url.searchParams.get('yearMax') : undefined;
  const priceMax = url.searchParams.get('priceMax') ? +url.searchParams.get('priceMax') : undefined;
  const maxMileage = url.searchParams.get('maxMileage') ? +url.searchParams.get('maxMileage') : undefined;
  const used = url.searchParams.get('used') === 'false' ? false : true;
  const finalistCount = Math.min(3, +(url.searchParams.get('finalists') || 3));

  const search = await searchAutodevListings(env, { make, model, zip, yearMin, yearMax, priceMax, maxMileage, used, leadId: null });

  const finalists = search.listings.filter(l => l.vin).slice(0, finalistCount);
  const photos = await fetchFinalistPhotos(env, finalists, null);

  return json({
    query: { make, model, zip, yearMin, yearMax, priceMax, maxMileage, used },
    client_zip_centroid: zipCentroid(zip),
    radius_used: search.radius,
    used_300mi_fallback: search.usedFallback,
    total_candidates_returned: search.listings.length,
    top_10_by_distance: search.listings.slice(0, 10),
    finalists: finalists.map((f, i) => ({ ...f, photos: photos[i].photos, photos_missing: photos[i].photosMissing })),
  });
}

// 200mi/300mi both 422 on our Marketcheck plan (radius cap is plan-dependent —
// confirmed via search_log: 100mi returns 200 OK with 0 results, 200mi+ is
// rejected outright). Keep this at or below whatever the account's plan allows.
const MARKETCHECK_RADII = [25, 50, 100];

const MARKETCHECK_MAKE_ALIASES = {
  'mercedes-amg': 'Mercedes-Benz',
  'mercedes amg': 'Mercedes-Benz',
  'amg': 'Mercedes-Benz',
  'mercedes': 'Mercedes-Benz',
  'chevy': 'Chevrolet',
};

function normalizeMakeForMarketcheck(make) {
  const key = (make || '').toLowerCase().trim();
  return MARKETCHECK_MAKE_ALIASES[key] || make;
}

// Claude recommends vehicles by their manufacturer marketing name, but
// Marketcheck's own model taxonomy sometimes drops generation/performance
// prefixes (verified live against the API — e.g. "718 Cayman" returns 0
// results while "Cayman" returns real inventory). Only entries confirmed
// against live Marketcheck data belong here.
const MARKETCHECK_MODEL_ALIASES = {
  'gr supra': 'Supra',
  '718 cayman': 'Cayman',
  '718 boxster': 'Boxster',
  'tt rs': 'TT',
};

function normalizeModelForMarketcheck(model) {
  const key = (model || '').toLowerCase().trim();
  return MARKETCHECK_MODEL_ALIASES[key] || model;
}

function normalizeForMatch(s) {
  return (s || '').toLowerCase().replace(/[^a-z0-9]/g, '');
}

function trimMatches(listingTrim, recommendedTrim, listingModel, recommendedModel) {
  const lt = normalizeForMatch(listingTrim);
  const rt = normalizeForMatch(recommendedTrim);
  const lm = normalizeForMatch(listingModel);
  const rm = normalizeForMatch(recommendedModel);
  if (rt) return lt === rt || lt.includes(rt) || rt.includes(lt);
  return lm === rm;
}

// Only dealers with a captured Auto.dev dealerId (set once by an admin via
// the autodev-lookup route) are usable for matching. Auto.dev's dealer NAME
// is not unique — confirmed live, two unrelated dealers both named "Audi
// North Austin" — so name/website matching risks crediting the wrong lot's
// inventory to a partner. Exact dealerId is the only safe signal.
//
// Dealers ARE partners — one table, one account. `dealership_type` is only
// populated once a dealer has actually gone through the partner application
// (Section 4/6 of the spec) — every dealer who signed up the old invite way
// still has it NULL. That single column is what distinguishes "just an
// inventory-boosted dealer" (unconditional boost, no brand gate, no buyer-lead
// pipeline — exactly today's behavior, untouched) from "a vetted
// partner" (brand-gated for new cars, rating-eligible, and the one whose
// match can trigger the whole verification lifecycle below).
async function loadActivePartnerDealers(env) {
  const { results } = await env.DB.prepare(
    `SELECT id, dealership_name, autodev_dealer_id, dealership_type, brands_new, used_scope, rating, rating_lead_count
     FROM dealers WHERE role != 'admin' AND status = 'active' AND autodev_dealer_id IS NOT NULL AND autodev_dealer_id != ''`
  ).all();
  return results.map(d => ({ ...d, brands_new: safeJsonParse(d.brands_new, []) }));
}

// One-time, per-report snapshot of what active partner dealers actually
// have in stock right now (no make/model filter) — feeds pickVehicles so
// Claude's recommendations are grounded in real partner inventory instead
// of a blind guess whenever the client didn't name a specific make/model.
// Without this, Claude has zero visibility into what partners carry, so a
// "flexible" buyer's picks land on partner inventory only by coincidence
// (see buildVehiclePrompt). Runs once per report, not once per pick, so
// the existing MAX_PARTNER_INVENTORY_SEARCHES cap (which bounds per-pick
// per-search calls) doesn't apply here — capped separately below.
const MAX_PARTNER_SNAPSHOT_DEALERS = 6;

async function fetchPartnerInventorySnapshot(env, activeDealers, lead) {
  const seenDealerIds = new Set();
  const dealers = activeDealers
    .filter(d => {
      // Audi North Austin (dealer rows 5/6) shares one autodev_dealer_id —
      // same dedupe concern partitionByPartnerDealer handles elsewhere.
      if (seenDealerIds.has(d.autodev_dealer_id)) return false;
      seenDealerIds.add(d.autodev_dealer_id);
      return true;
    })
    .slice(0, MAX_PARTNER_SNAPSHOT_DEALERS);

  const used = leadUsedFilter(lead.condition);
  const batches = await Promise.all(dealers.map(async d => {
    const { ok, data } = await autodevFetch(env, '/listings', {
      'retailListing.dealer': d.dealership_name,
      'retailListing.price': lead.budget_max ? `0-${Math.round(Number(lead.budget_max))}` : undefined,
      'retailListing.miles': lead.max_mileage ? `0-${Math.round(Number(lead.max_mileage))}` : undefined,
      'retailListing.used': used === true ? 'true' : (used === false ? 'false' : undefined),
      zip: lead.zip || undefined,
      distance: lead.zip ? 300 : undefined,
      limit: 30,
    }, { leadId: lead.id });
    if (!ok || !Array.isArray(data?.data)) return { dealer: d.dealership_name, vehicles: [] };

    const dedupe = new Set();
    const vehicles = [];
    for (const raw of data.data) {
      if (raw.retailListing?.dealerId !== d.autodev_dealer_id) continue; // name-collision guard, same as searchAutodevPartnerInventory
      const v = raw.vehicle || {};
      if (!v.year || !v.make || !v.model) continue;
      const key = `${v.year} ${v.make} ${v.model}${v.trim ? ' ' + v.trim : ''}`;
      if (dedupe.has(key)) continue;
      dedupe.add(key);
      vehicles.push(key);
      if (vehicles.length >= 6) break;
    }
    return { dealer: d.dealership_name, vehicles };
  }));

  const lines = batches.filter(b => b.vehicles.length).map(b => `${b.dealer}: ${b.vehicles.join(', ')}`);
  return lines.length ? lines.join('\n') : null;
}

// New-car buyer requests can only be fulfilled/monetized by a same-brand
// franchise partner; used-car requests are open to any vetted partner
// regardless of brand (used_scope is informational only, per spec Section 7).
// A dealer who never completed the partner application (dealership_type
// NULL) skips the brand gate entirely — same unconditional boost as before
// the partner network existed. Rating only counts once a partner is past its
// grace window (Section 11) — before that, and for non-partner dealers, it's
// left off the merged entry entirely so partitionByPartnerDealer treats it
// as neutral.
function partnersEligibleForPick(activeDealers, pick, lead, cfg) {
  const isUsed = leadUsedFilter(lead.condition); // false = new only, true = used only, undefined = either
  return activeDealers
    .filter(d => {
      if (!d.dealership_type) return true; // legacy dealer — unconditional boost, unchanged
      if (isUsed === false) {
        if (d.dealership_type !== 'franchise_new_used') return false;
        return (d.brands_new || []).some(b => (b || '').trim().toLowerCase() === (pick.make || '').trim().toLowerCase());
      }
      return true;
    })
    .map(d => ({
      dealership_name: d.dealership_name,
      autodev_dealer_id: d.autodev_dealer_id,
      id: d.id,
      // Only a completed partner application can trigger the buyer-lead
      // pipeline (verification emails only go to completed applications).
      _isReferralPartner: !!d.dealership_type,
      _rating: (d.dealership_type && d.rating_lead_count >= cfg.rating_grace_lead_count) ? d.rating : undefined,
    }));
}

// Splits listings into ones sold by a registered dealer (exact
// autodev_dealer_id match only) vs. everything else. Matched listings are
// returned first so they're prioritized without a second Auto.dev query.
//
// Fit dominates: within the matched bucket, listings stay grouped into
// distance tiers (width = dealers.ratingTierMiles, set by the caller from
// partner_config's matching_rating_tiebreak_threshold). Only within a tier —
// i.e. only among comparably-fitting cars — does a higher rating win. A
// listing with no rating (a non-partner dealer, or a partner still in its
// grace window) sorts as if rating were neutral (10), so it's never bumped
// by this. Rating must never surface a worse-fitting car over a clearly
// better one (spec Section 7) — that's exactly what the tiering guarantees,
// since tier membership is decided before rating ever applies.
// Pedro Romero (id 5) and Christien Ross (id 6) are two reps at the same
// dealership (Audi North Austin) — same autodev_dealer_id — so without this
// they'd silently collide in the byId Map below (last one in wins) and one
// of them would never get a lead. Alternates between just these two ids by
// whichever has fewer matched listings so far, starting with Pedro. This is
// a one-off exception for these two specific dealers, not a general
// multi-rep-per-dealership feature.
const SHARED_DEALER_EXCEPTION_IDS = [5, 6];

async function resolveSharedDealerTurn(env) {
  const { results } = await env.DB.prepare(
    `SELECT matched_partner_id, COUNT(*) as n FROM report_vehicles WHERE matched_partner_id IN (?, ?) GROUP BY matched_partner_id`
  ).bind(...SHARED_DEALER_EXCEPTION_IDS).all();
  const counts = { [SHARED_DEALER_EXCEPTION_IDS[0]]: 0, [SHARED_DEALER_EXCEPTION_IDS[1]]: 0 };
  for (const r of results) counts[r.matched_partner_id] = r.n;
  return counts[SHARED_DEALER_EXCEPTION_IDS[0]] <= counts[SHARED_DEALER_EXCEPTION_IDS[1]]
    ? SHARED_DEALER_EXCEPTION_IDS[0] : SHARED_DEALER_EXCEPTION_IDS[1];
}

async function partitionByPartnerDealer(env, listings, dealers) {
  const sharedDealers = dealers.filter(d => SHARED_DEALER_EXCEPTION_IDS.includes(d.id));
  const sharedWinnerId = sharedDealers.length === 2 ? await resolveSharedDealerTurn(env) : null;

  const byId = new Map();
  for (const d of dealers) {
    if (!d.autodev_dealer_id) continue;
    if (sharedWinnerId != null && SHARED_DEALER_EXCEPTION_IDS.includes(d.id) && d.id !== sharedWinnerId) continue;
    byId.set(d.autodev_dealer_id, d);
  }

  const partner = [];
  const other = [];
  for (const l of listings) {
    const match = l.autodev_dealer_id && byId.get(l.autodev_dealer_id);
    if (match) {
      partner.push({
        ...l,
        partner_dealer_id: match.id,
        matched_partner_id: match._isReferralPartner ? match.id : null,
      });
    } else other.push(l);
  }
  if (!partner.length) return listings;

  const tierMiles = dealers.ratingTierMiles || 10;
  partner.sort((a, b) => {
    const da = a.distance_miles ?? Infinity;
    const db = b.distance_miles ?? Infinity;
    const tierA = Math.floor(da / tierMiles);
    const tierB = Math.floor(db / tierMiles);
    if (tierA !== tierB) return da - db;
    const ra = byId.get(a.autodev_dealer_id)?._rating ?? 10;
    const rb = byId.get(b.autodev_dealer_id)?._rating ?? 10;
    if (ra !== rb) return rb - ra;
    return da - db;
  });

  return [...partner, ...other];
}

async function verifyListingLive(vdpUrl) {
  if (!vdpUrl) return 'unverified';
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);
    // Auto.dev's real links are frequently CloudFront-fronted aggregators
    // (autolist.com, vast.com) that 403 a request with no/non-browser
    // User-Agent — confirmed live. A realistic UA is required for this
    // check to mean anything against that traffic.
    const res = await fetch(vdpUrl, {
      method: 'HEAD', redirect: 'follow', signal: controller.signal,
      headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36' },
    });
    clearTimeout(timeout);
    return res.ok ? 'verified' : 'unverified';
  } catch {
    return 'unverified';
  }
}

function extractJsonLdVehicle(html) {
  const blocks = [...html.matchAll(/<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)];
  for (const b of blocks) {
    try {
      const data = JSON.parse(b[1]);
      const items = Array.isArray(data) ? data : (data['@graph'] || [data]);
      for (const item of items) {
        const type = item['@type'];
        if (type === 'Vehicle' || type === 'Car' || (Array.isArray(type) && type.includes('Vehicle'))) return item;
      }
    } catch {}
  }
  return null;
}

function extractOgTags(html) {
  const get = (prop) => {
    const m = html.match(new RegExp(`<meta[^>]+property=["']og:${prop}["'][^>]+content=["']([^"']*)["']`, 'i'))
      || html.match(new RegExp(`<meta[^>]+content=["']([^"']*)["'][^>]+property=["']og:${prop}["']`, 'i'));
    return m ? m[1] : null;
  };
  return { title: get('title'), image: get('image') };
}

function extractPhotosFromPage(structuredData, ogData) {
  let photos = [];
  if (structuredData?.image) photos = Array.isArray(structuredData.image) ? structuredData.image : [structuredData.image];
  if (!photos.length && ogData?.image) photos = [ogData.image];
  return photos.filter(Boolean);
}

// schema.org Vehicle markup gives exact, machine-readable values — pull these
// directly instead of asking Claude to re-derive them from a truncated JSON
// dump (the "description" field alone commonly runs several thousand
// characters of marketing bullet points and was pushing price/image past any
// reasonable prompt slice).
function extractStructuredVehicleFields(structuredData) {
  if (!structuredData) return {};
  const offers = Array.isArray(structuredData.offers) ? structuredData.offers[0] : structuredData.offers;
  const engine = structuredData.vehicleEngine;
  const year = parseInt(structuredData.vehicleModelDate || structuredData.productionDate, 10);
  const price = offers?.price != null ? Math.round(Number(offers.price)) : null;
  const mileage = structuredData.mileageFromOdometer?.value != null ? Math.round(Number(structuredData.mileageFromOdometer.value)) : null;
  const seller = offers?.seller || structuredData.seller;
  const sellerAddress = seller?.address;
  return {
    year: Number.isFinite(year) ? year : null,
    make: structuredData.manufacturer?.name || structuredData.brand?.name || null,
    model: structuredData.model || null,
    price: Number.isFinite(price) ? price : null,
    mileage: Number.isFinite(mileage) ? mileage : null,
    color: structuredData.color || null,
    engine: typeof engine === 'string' ? engine : (engine?.name || null),
    transmission: structuredData.vehicleTransmission || null,
    drivetrain: structuredData.driveWheelConfiguration || null,
    vin: structuredData.vehicleIdentificationNumber || null,
    dealer_name: seller?.name || null,
    dealer_city: sellerAddress?.addressLocality || null,
    dealer_state: sellerAddress?.addressRegion || null,
  };
}

function cleanHtmlText(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, '').replace(/<style[\s\S]*?<\/style>/gi, '')
    .replace(/<!--[\s\S]*?-->/g, '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}

// Fallback for dealer sites with no og:image/schema.org photos at all (common
// on small WordPress/Bricks-builder dealer sites) — scans every <img> tag's
// srcset for its widest variant, dedupes same photo at different resolutions
// (WordPress suffixes each size as "-300x200.jpg" etc.), and filters out
// branding assets (logos/icons/favicons) by filename keyword.
const GENERIC_IMAGE_EXCLUDE_RE = /logo|icon|favicon|sprite|avatar|badge|placeholder|watermark|spinner|loading|banner-ad/i;

function extractGenericImageGallery(html, baseUrl) {
  const imgTags = [...html.matchAll(/<img\b[^>]*>/gi)].map(m => m[0]);
  const candidates = new Map();

  for (const tag of imgTags) {
    const srcsetMatch = tag.match(/\bsrcset=["']([^"']+)["']/i);
    const srcMatch = tag.match(/\bsrc=["']([^"']+)["']/i);
    let bestUrl = null, bestWidth = 0;

    if (srcsetMatch) {
      for (const part of srcsetMatch[1].split(',')) {
        const [url, descriptor] = part.trim().split(/\s+/);
        const w = parseInt((descriptor || '').replace('w', ''), 10) || 0;
        if (url && w >= bestWidth) { bestWidth = w; bestUrl = url; }
      }
    }
    if (!bestUrl && srcMatch) bestUrl = srcMatch[1];
    if (!bestUrl) continue;

    let absolute;
    try { absolute = new URL(bestUrl, baseUrl).toString(); } catch { continue; }
    if (GENERIC_IMAGE_EXCLUDE_RE.test(absolute)) continue;
    if (!/\.(jpe?g|png|webp)(\?|$)/i.test(absolute)) continue;

    const key = absolute.replace(/-\d+x\d+(?=\.\w+(\?|$))/, '').split('?')[0];
    const existing = candidates.get(key);
    if (!existing || bestWidth > existing.width) candidates.set(key, { url: absolute, width: bestWidth });
  }

  // 40 comfortably covers a real listing's full gallery (dealer sites
  // typically run 15-30 photos) while still bounding a pathological page
  // that stuffs hundreds of unrelated <img> tags into the DOM.
  return [...candidates.values()].sort((a, b) => b.width - a.width).map(c => c.url).slice(0, 40);
}

// Structured data (JSON-LD/og:image) is reliable but is usually just the one
// hero shot, not the full gallery — so the <img>-tag gallery scan runs
// unconditionally here too, rather than only as a last resort when
// structured data comes back completely empty. Merged and deduped (by
// filename, ignoring query string and WordPress-style "-300x200" size
// suffixes) so admin gets every distinct photo the page has, not just the
// first one, while still leading with the structured-data photo when there
// is one (it's the listing's own choice of primary/cover image).
function extractAllListingPhotos(structuredData, ogData, html, baseUrl) {
  const structuredPhotos = extractPhotosFromPage(structuredData, ogData);
  const galleryPhotos = extractGenericImageGallery(html, baseUrl);
  const seen = new Set();
  const merged = [];
  for (const url of [...structuredPhotos, ...galleryPhotos]) {
    const key = url.split('?')[0].replace(/-\d+x\d+(?=\.\w+$)/, '');
    if (seen.has(key)) continue;
    seen.add(key);
    merged.push(url);
  }
  return merged;
}

// Fallback for fields Claude sometimes skips despite them being present in
// the page text (seen on a real dealer's site: "Transmission DCT ... Engine
// Size 3.5L ... Exterior Color Rhapsody Blue ... VIN ..." went unfilled).
// Dealer spec tables collapse to flattened "Label Value Label Value ..."
// text once tags are stripped, so bounding each label's value at wherever
// the next known label starts is a deterministic way to pull it out.
const GENERIC_SPEC_LABELS = [
  { field: 'transmission', pattern: /Transmission/i },
  { field: 'drivetrain', pattern: /Drive\s*Type|Drivetrain/i },
  { field: 'engine', pattern: /Engine(?:\s*Size)?/i },
  { field: 'exterior_color', pattern: /Exterior\s*Color/i },
  { field: 'interior_color', pattern: /Interior\s*Color/i },
  { field: 'vin', pattern: /\bVIN\b/i },
  { field: 'mileage', pattern: /Mileage/i },
  { field: 'fuel_type', pattern: /Fuel\s*Type/i },
  { field: 'cylinders', pattern: /Cylinders/i },
  { field: 'doors', pattern: /\bDoors\b/i },
  { field: 'stock_number', pattern: /Stock\s*#?/i },
];

function extractGenericSpecLabelValues(cleanedText) {
  const matches = [];
  for (const { field, pattern } of GENERIC_SPEC_LABELS) {
    const m = cleanedText.match(pattern);
    if (m && m.index != null) matches.push({ field, start: m.index, end: m.index + m[0].length });
  }
  matches.sort((a, b) => a.start - b.start);

  const result = {};
  for (let i = 0; i < matches.length; i++) {
    const cur = matches[i];
    const nextStart = i + 1 < matches.length ? matches[i + 1].start : Math.min(cur.end + 80, cleanedText.length);
    const value = cleanedText.slice(cur.end, nextStart).trim().replace(/^[:\-]\s*/, '');
    if (value) result[cur.field] = value;
  }

  // VIN has no reliable "next label" to bound it when it's the last spec
  // field on the page (bleeds into the listing description otherwise) — a
  // VIN has a fixed, checkable shape, so match that directly instead.
  if (result.vin) {
    const vinMatch = result.vin.match(/[A-HJ-NPR-Z0-9]{17}/i);
    result.vin = vinMatch ? vinMatch[0] : null;
    if (!result.vin) delete result.vin;
  }

  return result;
}

async function extractListingWithClaude(env, html, structuredFields, ogData) {
  const cleaned = cleanHtmlText(html).slice(0, 12000);

  const tool = {
    name: 'record_listing_data',
    description: 'Record vehicle listing details extracted from a dealer webpage.',
    strict: true,
    input_schema: {
      type: 'object',
      properties: {
        year: { type: 'integer' }, make: { type: 'string' }, model: { type: 'string' },
        trim: { type: 'string', description: 'The trim/edition name only, e.g. "Premium", "S", "Limited" — usually the last word(s) of the page title after year/make/model. Empty string if truly not stated anywhere.' },
        price: { type: 'integer' }, mileage: { type: 'integer' }, color: { type: 'string' },
        engine: { type: 'string' }, transmission: { type: 'string' }, drivetrain: { type: 'string' },
        vin: { type: 'string', description: '17-character VIN if shown anywhere on the page. Empty string if not stated.' },
        dealer_name: { type: 'string', description: 'The dealership or seller name, if shown on the page. Empty string if not stated.' },
        dealer_city: { type: 'string', description: "The dealer's city, if shown. Empty string if not stated." },
        dealer_state: { type: 'string', description: "The dealer's two-letter state code, if shown. Empty string if not stated." },
        found_confidence: { type: 'string', enum: ['high', 'low', 'none'], description: 'none if this page does not look like a vehicle listing at all' },
      },
      // year/make/model are required (not just optional-but-hoped-for):
      // observed in production against a real listing whose page title
      // plainly read "2020 Ford GT Carbon Series" — Claude intermittently
      // returned only {trim, found_confidence: "high"} and silently
      // dropped year/make/model, apparently reasoning they were already
      // "covered" by the title context. Forcing them required stops that.
      required: ['year', 'make', 'model', 'found_confidence', 'trim'],
      additionalProperties: false,
    },
  };

  const knownFields = Object.fromEntries(Object.entries(structuredFields || {}).filter(([, v]) => v != null && v !== ''));
  const hasKnownFields = Object.keys(knownFields).length > 0;

  const prompt = `Extract vehicle listing details from this dealer webpage content.
${hasKnownFields ? `\nThese fields were already reliably extracted from the page's own structured data — repeat them back as-is, do not second-guess or omit them: ${JSON.stringify(knownFields)}` : ''}
${ogData?.title ? `\nPage title: ${ogData.title}` : ''}

Fill in any fields not already listed above (especially trim, which usually only appears in the page title or text, e.g. "Premium" in "2024 Toyota GR86 Premium") using the page text below. Only omit a field if it's genuinely not determinable from the title or page text.

Page text content:
${cleaned}`;

  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({ model: 'claude-sonnet-4-6', max_tokens: 1024, tools: [tool], tool_choice: { type: 'tool', name: 'record_listing_data' }, messages: [{ role: 'user', content: prompt }] }),
  });
  if (!res.ok) return { found_confidence: 'none' };
  const data = await res.json();
  if (data.stop_reason === 'refusal') return { found_confidence: 'none' };
  const toolUse = (data.content || []).find(b => b.type === 'tool_use');
  return toolUse ? toolUse.input : { found_confidence: 'none' };
}

// Auto-generated marketing copy for a newsletter submission — same role as
// Find My Car's per-vehicle rationale: descriptive copy generated FROM the
// extracted spec data, never a source of spec values itself. Stored
// separately from the dealer's own optional typed notes.
async function generateSubmissionWriteUp(env, vehicle) {
  const details = [
    `${vehicle.year || ''} ${vehicle.make || ''} ${vehicle.model || ''} ${vehicle.trim || ''}`.replace(/\s+/g, ' ').trim(),
    vehicle.price ? `Price: $${Number(vehicle.price).toLocaleString()}` : null,
    vehicle.mileage != null ? `Mileage: ${Number(vehicle.mileage).toLocaleString()} miles` : null,
    vehicle.exterior_color ? `Color: ${vehicle.exterior_color}` : null,
    vehicle.engine ? `Engine: ${vehicle.engine}` : null,
    vehicle.transmission ? `Transmission: ${vehicle.transmission}` : null,
    vehicle.category ? `Category: ${vehicle.category}` : null,
  ].filter(Boolean).join('\n');

  const tool = {
    name: 'record_write_up',
    description: 'Record a short marketing write-up for a newsletter vehicle listing.',
    strict: true,
    input_schema: {
      type: 'object',
      properties: {
        write_up: { type: 'string', description: '2-3 sentence engaging write-up for a car-buyer newsletter audience, using only the facts given. No preamble — just the write-up text.' },
      },
      required: ['write_up'],
      additionalProperties: false,
    },
  };

  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({
      model: 'claude-haiku-4-5', max_tokens: 300,
      tools: [tool], tool_choice: { type: 'tool', name: 'record_write_up' },
      messages: [{ role: 'user', content: `Write a short, engaging marketing write-up for this vehicle for a "Weekly Finds" car-buyer newsletter. Only use the facts given below — do not invent details.\n\n${details}` }],
    }),
  });
  if (!res.ok) return null;
  const data = await res.json();
  if (data.stop_reason === 'refusal') return null;
  const toolUse = (data.content || []).find(b => b.type === 'tool_use');
  return toolUse?.input?.write_up || null;
}

async function adminScrapeListingUrl(request, env, params) {
  const report = await env.DB.prepare('SELECT id FROM find_car_reports WHERE report_code = ?').bind(params.code).first();
  if (!report) return json({ error: 'Report not found.' }, 404);
  const existing = await env.DB.prepare('SELECT * FROM report_vehicles WHERE report_id = ? AND position = ?').bind(report.id, +params.position).first();
  if (!existing) return json({ error: 'Vehicle not found.' }, 404);

  const body = await request.json().catch(() => ({}));
  const url = (body.url || '').trim();
  if (!/^https?:\/\//i.test(url)) return json({ error: 'Please paste a full listing URL.' }, 400);

  let html;
  try {
    const res = await fetch(url, { headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchBot/1.0)' } });
    if (!res.ok) return json({ error: `Could not fetch that page (HTTP ${res.status}). Fill in the fields below manually.` });
    html = await res.text();
  } catch {
    return json({ error: 'Could not fetch that page. Fill in the fields below manually.' });
  }

  const structuredData = extractJsonLdVehicle(html);
  const ogData = extractOgTags(html);
  const photos = extractAllListingPhotos(structuredData, ogData, html, url);
  const structuredFields = extractStructuredVehicleFields(structuredData);
  const extracted = await extractListingWithClaude(env, html, structuredFields, ogData);
  const genericSpecs = extractGenericSpecLabelValues(cleanHtmlText(html));

  const hasAnyData = extracted.found_confidence !== 'none' || Object.values(structuredFields).some(v => v != null);
  if (!hasAnyData) {
    return json({ error: "That page doesn't look like a vehicle listing. Fill in the fields below manually." });
  }

  const merged = {
    year: structuredFields.year ?? extracted.year ?? existing.year,
    make: structuredFields.make || extracted.make || existing.make,
    model: structuredFields.model || extracted.model || existing.model,
    trim: extracted.trim || existing.trim,
    price: structuredFields.price ?? extracted.price ?? existing.price,
    mileage: structuredFields.mileage ?? extracted.mileage ?? existing.mileage,
    exterior_color: structuredFields.color || genericSpecs.exterior_color || extracted.color || existing.exterior_color,
    engine: structuredFields.engine || genericSpecs.engine || extracted.engine || existing.engine,
    transmission: structuredFields.transmission || genericSpecs.transmission || extracted.transmission || existing.transmission,
    drivetrain: structuredFields.drivetrain || genericSpecs.drivetrain || extracted.drivetrain || existing.drivetrain,
    vin: structuredFields.vin || genericSpecs.vin || extracted.vin || existing.vin,
    dealer_name: structuredFields.dealer_name || extracted.dealer_name || existing.dealer_name,
    dealer_city: structuredFields.dealer_city || extracted.dealer_city || existing.dealer_city,
    dealer_state: structuredFields.dealer_state || extracted.dealer_state || existing.dealer_state,
    photo_url: photos[0] || existing.photo_url,
    photo_urls: JSON.stringify(photos.length ? photos : JSON.parse(existing.photo_urls || '[]')),
  };

  await env.DB.prepare(`
    UPDATE report_vehicles SET year=?, make=?, model=?, trim=?, price=?, mileage=?, exterior_color=?,
      engine=?, transmission=?, drivetrain=?, vin=?, dealer_name=?, dealer_city=?, dealer_state=?, photo_url=?, photo_urls=?, vdp_url=? WHERE id=?
  `).bind(merged.year, merged.make, merged.model, merged.trim, merged.price, merged.mileage, merged.exterior_color,
    merged.engine, merged.transmission, merged.drivetrain, merged.vin, merged.dealer_name, merged.dealer_city, merged.dealer_state,
    merged.photo_url, merged.photo_urls, url, existing.id).run();

  return json({ success: true, confidence: extracted.found_confidence });
}

async function enrichVehicleSpecs(env, vehicle, known) {
  const tool = {
    name: 'record_vehicle_specs',
    description: 'Record detailed factory specs for this specific vehicle trim.',
    strict: true,
    input_schema: {
      type: 'object',
      properties: {
        engine: { type: 'string' },
        transmission: { type: 'string' },
        drivetrain: { type: 'string' },
        city_mpg: { type: 'integer' },
        highway_mpg: { type: 'integer' },
        exterior_color_options: { type: 'string', description: 'Comma-separated factory color choices for this trim' },
        safety_rating: { type: 'string', description: 'e.g. IIHS Top Safety Pick+, NHTSA 5-star overall' },
        cargo_space: { type: 'string', description: 'e.g. 39.2 cu ft behind 2nd row' },
        seating_capacity: { type: 'integer' },
        warranty: { type: 'string', description: 'e.g. 3-year/36,000-mile basic, 5-year/60,000-mile powertrain' },
        notable_features: { type: 'array', items: { type: 'string' }, description: 'Notable standard features on this trim' },
      },
      required: ['engine', 'transmission', 'drivetrain', 'city_mpg', 'highway_mpg', 'exterior_color_options', 'safety_rating', 'cargo_space', 'seating_capacity', 'warranty', 'notable_features'],
      additionalProperties: false,
    },
  };

  const prompt = `Provide accurate factory specs for a ${vehicle.year} ${vehicle.make} ${vehicle.model} ${vehicle.trim}.` +
    (known.engine ? ` Known engine: ${known.engine}.` : '') +
    (known.transmission ? ` Known transmission: ${known.transmission}.` : '') +
    (known.drivetrain ? ` Known drivetrain: ${known.drivetrain}.` : '') +
    ` If a field is already known, just repeat it back — otherwise fill it in from real specifications for this exact year/make/model/trim.`;

  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({
      model: 'claude-haiku-4-5', max_tokens: 1024,
      tools: [tool], tool_choice: { type: 'tool', name: 'record_vehicle_specs' },
      messages: [{ role: 'user', content: prompt }],
    }),
  });
  if (!res.ok) return {};
  const data = await res.json();
  if (data.stop_reason === 'refusal') return {};
  const toolUse = (data.content || []).find(b => b.type === 'tool_use');
  return toolUse ? toolUse.input : {};
}

// Fetches one listing URL and runs it through the exact JSON-LD/OG/Claude
// extraction pipeline adminScrapeListingUrl uses to fill one slot of an
// existing report — factored out so adminCreateReportFromLink can run it
// per-URL for up to REPORT_FROM_LINK_MAX_VEHICLES listings. Never throws on
// a bad/unparseable page; a failed fetch or empty extraction just comes back
// as an all-null entry with confidence: 'none', for the caller to still
// persist and let the admin fix up by hand or retry with a different URL.
async function scrapeListingIntoEntry(env, url) {
  let html = null;
  try {
    const res = await fetch(url, { headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchBot/1.0)' } });
    if (res.ok) html = await res.text();
  } catch {}

  if (!html) {
    return {
      year: null, make: null, model: null, trim: null, price: null, mileage: null,
      dealer_name: null, dealer_city: null, dealer_state: null, exterior_color: null,
      engine: null, transmission: null, drivetrain: null, vin: null,
      photo_url: null, photo_urls: '[]', confidence: 'none', fetched: false,
    };
  }

  const structuredData = extractJsonLdVehicle(html);
  const ogData = extractOgTags(html);
  const photos = extractAllListingPhotos(structuredData, ogData, html, url);
  const structuredFields = extractStructuredVehicleFields(structuredData);
  const extracted = await extractListingWithClaude(env, html, structuredFields, ogData);
  const genericSpecs = extractGenericSpecLabelValues(cleanHtmlText(html));

  return {
    year: structuredFields.year ?? extracted.year ?? null,
    make: structuredFields.make || extracted.make || null,
    model: structuredFields.model || extracted.model || null,
    trim: extracted.trim || null,
    price: structuredFields.price ?? extracted.price ?? null,
    mileage: structuredFields.mileage ?? extracted.mileage ?? null,
    dealer_name: structuredFields.dealer_name || extracted.dealer_name || null,
    dealer_city: structuredFields.dealer_city || extracted.dealer_city || null,
    dealer_state: structuredFields.dealer_state || extracted.dealer_state || null,
    exterior_color: structuredFields.color || genericSpecs.exterior_color || extracted.color || null,
    engine: structuredFields.engine || genericSpecs.engine || extracted.engine || null,
    transmission: structuredFields.transmission || genericSpecs.transmission || extracted.transmission || null,
    drivetrain: structuredFields.drivetrain || genericSpecs.drivetrain || extracted.drivetrain || null,
    vin: structuredFields.vin || genericSpecs.vin || extracted.vin || null,
    photo_url: photos[0] || null,
    photo_urls: JSON.stringify(photos),
    confidence: extracted.found_confidence || (Object.values(structuredFields).some(v => v != null) ? 'high' : 'none'),
    fetched: true,
  };
}

const REPORT_FROM_LINK_MAX_VEHICLES = 3;

// ── Admin: generate a report directly from up to 3 pasted listing URLs ──
// Same JSON-LD/OG/Claude-fallback extraction pipeline as adminScrapeListingUrl
// (which fills one slot of an EXISTING report, and is also what the "Fetch
// Listing" retry box in the report review panel calls per-position for a
// listing that came out wrong) — this creates the report and its
// report_vehicles rows from scratch instead, one row per URL given. Never
// hard-fails on a bad/unparseable page: whatever comes back (even nothing)
// still lands in a real report_vehicles row, so the admin ends up in the
// same per-vehicle edit panel used everywhere else in the Reports tab to fix
// gaps by hand or retry that position with a different link.
//
// find_car_reports.find_lead_id is NOT NULL, so a report always needs a lead
// row to hang off of — customer contact is optional here (can be attached
// after the fact via adminUpdateFindCarLeadContact), so a lead-less report
// gets a placeholder lead instead of a real one.
async function adminCreateReportFromLink(request, env, params, dealer) {
  const body = await request.json().catch(() => ({}));
  const urls = (Array.isArray(body.urls) ? body.urls : [body.url])
    .map(u => (u || '').trim())
    .filter(Boolean)
    .slice(0, REPORT_FROM_LINK_MAX_VEHICLES);
  if (!urls.length) return json({ error: 'Paste at least one listing URL.' }, 400);
  if (urls.some(u => !/^https?:\/\//i.test(u))) return json({ error: 'Every listing URL must be a full http(s) link.' }, 400);

  const first_name = (body.first_name || '').trim();
  const last_name  = (body.last_name || '').trim();
  const email      = (body.email || '').trim().toLowerCase();
  const phone      = (body.phone || '').trim();
  const hasContact = !!(first_name && last_name && email);
  if (hasContact && !EMAIL_RE.test(email)) return json({ error: 'Invalid email address.' }, 400);

  const leadResult = await env.DB.prepare(`
    INSERT INTO find_car_leads (first_name, last_name, email, phone, source) VALUES (?, ?, ?, ?, 'admin_manual')
  `).bind(
    hasContact ? first_name : 'Draft',
    hasContact ? last_name : 'Report',
    hasContact ? email : `draft-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@theexactmatch.internal`,
    hasContact ? phone : ''
  ).run();
  const leadId = leadResult.meta.last_row_id;
  const lead = await env.DB.prepare('SELECT * FROM find_car_leads WHERE id = ?').bind(leadId).first();

  // Each URL's fetch + extraction is independent — parallelize across
  // listings the same way generateReportForLead parallelizes its 3 picks.
  const entries = await Promise.all(urls.map(u => scrapeListingIntoEntry(env, u)));

  // Factory-spec enrichment and the rationale paragraph both need a real
  // year/make/model to work from — skip them on a failed/empty extraction
  // rather than send Claude "undefined undefined undefined".
  await Promise.all(entries.map(async (entry) => {
    const hasVehicleId = !!(entry.year && entry.make && entry.model);
    const [specs, rationale] = hasVehicleId
      ? await Promise.all([
          enrichVehicleSpecs(env, entry, { engine: entry.engine, transmission: entry.transmission, drivetrain: entry.drivetrain }),
          regenerateRationale(env, lead, entry),
        ])
      : [{}, null];

    entry.engine = entry.engine || specs.engine || null;
    entry.transmission = entry.transmission || specs.transmission || null;
    entry.drivetrain = entry.drivetrain || specs.drivetrain || null;
    entry.city_mpg = specs.city_mpg ?? null;
    entry.highway_mpg = specs.highway_mpg ?? null;
    entry.exterior_color_options = specs.exterior_color_options || null;
    entry.safety_rating = specs.safety_rating || null;
    entry.cargo_space = specs.cargo_space || null;
    entry.seating_capacity = specs.seating_capacity ?? null;
    entry.warranty = specs.warranty || null;
    entry.notable_features = JSON.stringify(specs.notable_features || []);
    entry.rationale = rationale;
    entry.hasVehicleId = hasVehicleId;
  }));

  const anyIncomplete = entries.some(e => !e.hasVehicleId);
  const reportResult = await env.DB.prepare(
    `INSERT INTO find_car_reports (report_code, find_lead_id, status, flagged_for_review) VALUES ('', ?, 'pending_approval', ?)`
  ).bind(leadId, anyIncomplete ? 1 : 0).run();
  const reportId = reportResult.meta.last_row_id;
  const reportCode = `TEM-${new Date().getFullYear()}-${String(reportId).padStart(4, '0')}`;
  await env.DB.prepare('UPDATE find_car_reports SET report_code = ? WHERE id = ?').bind(reportCode, reportId).run();

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    await env.DB.prepare(`
      INSERT INTO report_vehicles (
        report_id, position, year, make, model, trim, rationale, price, mileage, dealer_name, dealer_city, dealer_state, vdp_url, source, verified,
        engine, transmission, drivetrain, city_mpg, highway_mpg, exterior_color, exterior_color_options,
        safety_rating, cargo_space, seating_capacity, warranty, notable_features, photo_url, photo_urls, photos_missing, search_log, matched_partner_id, vin
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      reportId, i + 1, entry.year, entry.make, entry.model, entry.trim, entry.rationale,
      entry.price, entry.mileage, entry.dealer_name, entry.dealer_city, entry.dealer_state, urls[i], 'admin_link', entry.fetched ? 'verified' : 'unverified',
      entry.engine, entry.transmission, entry.drivetrain, entry.city_mpg, entry.highway_mpg, entry.exterior_color, entry.exterior_color_options,
      entry.safety_rating, entry.cargo_space, entry.seating_capacity, entry.warranty, entry.notable_features, entry.photo_url, entry.photo_urls,
      entry.photo_url ? 0 : 1, JSON.stringify({ source: 'admin_link', confidence: entry.confidence }), null, entry.vin
    ).run();
  }

  return json({
    success: true,
    lead_id: leadId,
    report: { report_code: reportCode, status: 'pending_approval' },
    vehicles: entries.map((e, i) => ({ position: i + 1, confidence: e.confidence })),
  });
}

// Lets the admin attach or correct a customer's contact info on a lead after
// the fact — mainly for adminCreateReportFromLink's placeholder leads (a
// report can be generated from a listing URL alone, with the real customer
// tied on afterward once known).
async function adminUpdateFindCarLeadContact(request, env, params) {
  const lead = await env.DB.prepare('SELECT id FROM find_car_leads WHERE id = ?').bind(+params.id).first();
  if (!lead) return json({ error: 'Lead not found.' }, 404);

  const body = await request.json().catch(() => ({}));
  const sets = [];
  const values = [];
  if ('first_name' in body) {
    const v = (body.first_name || '').trim();
    if (!v) return json({ error: 'First name is required.' }, 400);
    sets.push('first_name = ?'); values.push(v);
  }
  if ('last_name' in body) {
    const v = (body.last_name || '').trim();
    if (!v) return json({ error: 'Last name is required.' }, 400);
    sets.push('last_name = ?'); values.push(v);
  }
  if ('email' in body) {
    const v = (body.email || '').trim().toLowerCase();
    if (!v || !EMAIL_RE.test(v)) return json({ error: 'Invalid email address.' }, 400);
    sets.push('email = ?'); values.push(v);
  }
  if ('phone' in body) { sets.push('phone = ?'); values.push((body.phone || '').trim()); }
  if (!sets.length) return json({ error: 'No fields provided.' }, 400);

  values.push(+params.id);
  await env.DB.prepare(`UPDATE find_car_leads SET ${sets.join(', ')} WHERE id = ?`).bind(...values).run();
  return json({ success: true });
}

// Only filters on used/new when the lead's free-text condition field is
// unambiguous ("used", "new") — anything else (empty, "either", "doesn't
// matter", unrecognized phrasing) applies no filter, matching prior behavior
// exactly rather than risk over-filtering a real lead's search to zero results.
function leadUsedFilter(condition) {
  const c = (condition || '').toLowerCase();
  const hasNew = c.includes('new');
  const hasUsed = c.includes('used');
  if (hasNew && !hasUsed) return false;
  if (hasUsed && !hasNew) return true;
  return undefined;
}

// Fetches the candidate pool for one vehicle pick (already distance-ranked,
// partner dealers first, by searchAutodevListings). Doesn't pick a winner or
// verify anything — that happens after all 3 positions' pools are in hand,
// so positions can be deduped against each other instead of independently
// grabbing the same top listing.
async function fetchListingPool(env, pick, lead, partnerDealers, tag) {
  const t0 = Date.now();
  const searchResult = await searchAutodevListings(env, {
    make: pick.make, model: pick.model, trim: pick.trim, zip: lead.zip,
    yearMin: pick.year ? pick.year - 2 : undefined,
    yearMax: pick.year ? pick.year + 2 : undefined,
    priceMax: lead.budget_max, maxMileage: lead.max_mileage, used: leadUsedFilter(lead.condition),
    leadId: lead.id, partnerDealers,
    colorPrefs: { exterior: lead.exterior_color_pref || null, interior: lead.interior_color_pref || null },
  });
  console.log(`[timing] ${tag} primary search: ${Date.now() - t0}ms, pool_size=${searchResult.listings?.length || 0}`);
  return { searchResult };
}

function listingVin(l) {
  return l?.vin || null;
}

async function buildVehicleEntry(env, pick, winner, poolInfo, photos, lead, partnerDealers, tag) {
  const { searchResult } = poolInfo;

  // A winner without a source URL can't be shown to the client or verified
  // by admin against the original listing — route it to manual review
  // instead of silently presenting it as a confirmed match. (searchAutodevListings
  // already drops candidates with an unusable vdp_url, so this is really just
  // a defensive check at this point.)
  if (winner && winner.vdp_url) {
    const tVerify = Date.now();
    const verified = await verifyListingLive(winner.vdp_url);
    console.log(`[timing] ${tag} verify: ${Date.now() - tVerify}ms`);
    return {
      ...pick,
      // Claude's pick only ever picks the search target — once a specific
      // listing is matched, every spec value must come from that listing's
      // own record, never from Claude's original guess. (A matched listing
      // can legitimately be a different model year than the pick, since
      // searchAutodevListings queries year ± 2.)
      year: winner.year ?? pick.year,
      make: winner.make || pick.make,
      model: winner.model || pick.model,
      trim: winner.trim || pick.trim,
      price: winner.price ?? null,
      mileage: winner.mileage ?? null,
      dealer_name: winner.dealer_name || null,
      dealer_city: winner.dealer_city || null,
      dealer_state: winner.dealer_state || null,
      vdp_url: winner.vdp_url || null,
      source: 'autodev',
      verified,
      engine: winner.engine || null,
      transmission: winner.transmission || null,
      drivetrain: winner.drivetrain || null,
      city_mpg: null, highway_mpg: null, // not in Auto.dev's schema — filled by enrichVehicleSpecs
      exterior_color: winner.exterior_color || null,
      photo_url: photos?.photos?.[0] || null,
      photo_urls: JSON.stringify(photos?.photos || []),
      photos_missing: photos?.photosMissing ? 1 : 0,
      search_log: JSON.stringify({ radius: searchResult.radius, used_300mi_fallback: searchResult.usedFallback }),
      matched_partner_id: winner.matched_partner_id || null,
      vin: winner.vin || null,
    };
  }

  // Pool truly empty (not just "every candidate already claimed by another
  // position") with the customer's mileage cap active is exactly the case
  // Jeff needs to know about: the cap is a hard constraint he set explicitly,
  // so instead of silently dropping it we run one extra diagnostic search —
  // same make/model/trim/year/price/radius, mileage cap removed — purely to
  // tell him whether lifting the cap would actually surface something,
  // before flagging the report for his manual review.
  const poolWasEmpty = (searchResult.listings || []).length === 0;
  const mileageCapActive = poolWasEmpty && lead.max_mileage != null && lead.max_mileage !== '';

  let mileageRelief = null;
  if (mileageCapActive) {
    const tRelief = Date.now();
    const reliefResult = await searchAutodevListings(env, {
      make: pick.make, model: pick.model, trim: pick.trim, zip: lead.zip,
      yearMin: pick.year ? pick.year - 2 : undefined,
      yearMax: pick.year ? pick.year + 2 : undefined,
      priceMax: lead.budget_max, used: leadUsedFilter(lead.condition),
      leadId: lead.id, partnerDealers,
      // maxMileage intentionally omitted here — this call only exists to
      // learn whether the mileage cap itself is what's blocking a match.
    });
    console.log(`[timing] ${tag} mileage-relief check: ${Date.now() - tRelief}ms`);
    const best = reliefResult.listings?.[0] || null;
    mileageRelief = {
      would_match_without_cap: reliefResult.listings.length > 0,
      candidate_count: reliefResult.listings.length,
      nearest_mileage: best?.mileage ?? null,
      nearest_price: best?.price ?? null,
    };
  }

  // No unclaimed candidate for this position (pool empty, or every candidate
  // was already claimed by another position in this report) — franchise
  // fallback, same as before: a make-only search just to find the nearest
  // dealer to show the admin.
  const tFallback = Date.now();
  const franchiseResult = await searchAutodevListings(env, {
    make: pick.make, zip: lead.zip, used: leadUsedFilter(lead.condition), leadId: lead.id, partnerDealers,
  });
  console.log(`[timing] ${tag} franchise fallback: ${Date.now() - tFallback}ms`);
  const nearestDealer = franchiseResult.listings?.[0] || null;
  return {
    ...pick,
    price: null, mileage: null, vdp_url: null, photo_url: null, photo_urls: '[]', photos_missing: 1,
    dealer_name: nearestDealer?.dealer_name || null,
    dealer_city: nearestDealer?.dealer_city || null,
    dealer_state: nearestDealer?.dealer_state || null,
    engine: null, transmission: null, drivetrain: null,
    city_mpg: null, highway_mpg: null, exterior_color: null,
    source: 'sourcing_in_progress',
    verified: 'sourcing_in_progress',
    matched_partner_id: null,
    vin: null,
    search_log: JSON.stringify({
      radius: searchResult.radius, used_300mi_fallback: searchResult.usedFallback,
      franchise_radius: franchiseResult.radius, franchise_used_300mi_fallback: franchiseResult.usedFallback,
      ...(mileageCapActive ? {
        mileage_cap_empty: true,
        max_mileage: lead.max_mileage,
        constraints_tried: {
          make: pick.make, model: pick.model, trim: pick.trim,
          year_range: pick.year ? `${pick.year - 2}-${pick.year + 2}` : null,
          price_max: lead.budget_max,
          radii_tried: searchResult.usedFallback ? [100, 300] : [100],
        },
        mileage_relief: mileageRelief,
      } : {}),
    }),
  };
}

function createMarketcheckThrottle(maxConcurrent = 3) {
  let active = 0;
  const queue = [];

  function pump() {
    if (active >= maxConcurrent || queue.length === 0) return;
    active++;
    const { url, resolve, reject } = queue.shift();
    (async () => {
      try {
        let res = await fetch(url);
        if (res.status === 429) {
          await new Promise(r => setTimeout(r, 800));
          res = await fetch(url);
        }
        resolve(res);
      } catch (err) {
        reject(err);
      } finally {
        active--;
        pump();
      }
    })();
  }

  return function throttledFetch(url) {
    return new Promise((resolve, reject) => {
      queue.push({ url, resolve, reject });
      pump();
    });
  };
}

// A client who said they don't know what they want yet gets no automated
// picks at all — asking Claude to guess 3 specific vehicles from "not
// sure" is the exact case automation handles worst, and it's also the
// customer who benefits most from a real phone call. Skips
// pickVehicles/Auto.dev entirely and creates a 3-slot report shell in the
// same "needs manual sourcing" state the admin dashboard already has
// tooling for (paste a listing URL → Fetch Listing → Mark as Ready) — so
// building the report by hand after the call reuses existing UI rather
// than needing new manual-entry screens.
async function createManualConsultReport(env, lead) {
  const reportResult = await env.DB.prepare(
    `INSERT INTO find_car_reports (report_code, find_lead_id, status, flagged_for_review) VALUES ('', ?, 'pending_approval', 0)`
  ).bind(lead.id).run();
  const reportId = reportResult.meta.last_row_id;
  const reportCode = `TEM-${new Date().getFullYear()}-${String(reportId).padStart(4, '0')}`;
  await env.DB.prepare('UPDATE find_car_reports SET report_code = ? WHERE id = ?').bind(reportCode, reportId).run();

  for (let position = 1; position <= 3; position++) {
    await env.DB.prepare(
      `INSERT INTO report_vehicles (report_id, position, source) VALUES (?, ?, 'sourcing_in_progress')`
    ).bind(reportId, position).run();
  }

  await sendAdminLeadAlert(env, {
    subject: `📞 Needs a personal consult — ${lead.first_name} ${lead.last_name}`,
    html: brandedEmailHtml(`
      <p style="color:#0C1C33;border:1px solid rgba(192,154,91,.5);background:rgba(192,154,91,.1);border-radius:2px;padding:.75rem 1rem">
        <strong>${escapeHtml(lead.first_name)} ${escapeHtml(lead.last_name)}</strong> said they don't know what they're looking for yet — this one's a call, not an auto-generated report.
      </p>
      <p><strong>Phone:</strong> ${escapeHtml(lead.phone || 'not given')}<br/>
      <strong>Email:</strong> ${escapeHtml(lead.email)}<br/>
      <strong>ZIP:</strong> ${escapeHtml(lead.zip || 'not given')}</p>
      <p>What they already told us:</p>
      <ul style="padding-left:1.2rem">
        ${lead.vehicle_type ? `<li>Vehicle type: ${escapeHtml(lead.vehicle_type)}</li>` : ''}
        ${lead.condition ? `<li>Condition: ${escapeHtml(lead.condition)}</li>` : ''}
        ${(lead.budget_min || lead.budget_max) ? `<li>Budget: $${escapeHtml(lead.budget_min || '?')} – $${escapeHtml(lead.budget_max || '?')}</li>` : ''}
        ${lead.priorities ? `<li>Priorities: ${escapeHtml(lead.priorities)}</li>` : ''}
        ${lead.current_vehicle ? `<li>Current vehicle: ${escapeHtml(lead.current_vehicle)}</li>` : ''}
        ${lead.current_like ? `<li>Likes about it: ${escapeHtml(lead.current_like)}</li>` : ''}
        ${lead.current_change ? `<li>Wants to change: ${escapeHtml(lead.current_change)}</li>` : ''}
        ${lead.specific_needs ? `<li>Specific needs: ${escapeHtml(lead.specific_needs)}</li>` : ''}
        ${lead.anything_else ? `<li>Anything else: ${escapeHtml(lead.anything_else)}</li>` : ''}
      </ul>
      <p>A blank report (${reportCode}) is already sitting in the dashboard ready for you to fill in with whatever you land on together — paste a listing URL per option once you know what to search for.</p>
    `),
  });
}

async function generateReportForLead(env, leadId) {
  const t0 = Date.now();
  const lead = await env.DB.prepare('SELECT * FROM find_car_leads WHERE id = ?').bind(leadId).first();
  if (!lead) return;

  if (lead.undecided) {
    await createManualConsultReport(env, lead);
    return;
  }

  const activeDealers = await loadActivePartnerDealers(env);
  // Only worth the extra Auto.dev calls when Claude actually has picking
  // freedom to use them — if the client pinned down one specific vehicle,
  // buildVehiclePrompt's single-vehicle branch ignores this anyway. A
  // shortlist of several candidates (e.g. "Mercedes, Honda, Audi") still
  // benefits, same as a fully open answer.
  const partnerInventoryText = isPinnedToSingleVehicle(lead)
    ? null
    : await fetchPartnerInventorySnapshot(env, activeDealers, lead);
  const picks = await pickVehicles(env, lead, partnerInventoryText);
  console.log(`[timing] pickVehicles: ${Date.now() - t0}ms`);
  const partnerCfg = await getPartnerConfig(env);
  const tVehicles = Date.now();
  const tags = picks.map(pick => `${pick.year} ${pick.make} ${pick.model}`);

  // Per-position brand-gate (new-car requests only; see partnersEligibleForPick).
  // Threading a plain extra param through every call site down to
  // partitionByPartnerDealer would touch a lot of signatures for one number,
  // so the distance-tier width just rides along as a property on the array.
  const partnerDealersByPosition = picks.map(pick => {
    const eligible = partnersEligibleForPick(activeDealers, pick, lead, partnerCfg);
    eligible.ratingTierMiles = partnerCfg.matching_rating_tiebreak_threshold;
    return eligible;
  });

  // Phase A (parallel I/O): fetch each position's candidate pool.
  const pools = await Promise.all(picks.map((pick, i) => fetchListingPool(env, pick, lead, partnerDealersByPosition[i], tags[i])));

  // Phase B (sync, no I/O): claim distinct listings across positions so the
  // same live listing isn't recommended 3 times in one report. Pools are
  // already distance-ranked (partner dealers first, then closest), so this
  // just walks each position's ranked pool for the best VIN nobody else has
  // taken yet.
  const claimedVins = new Set();
  const winners = pools.map(({ searchResult }) => {
    const candidate = (searchResult.listings || []).find(l => {
      const vin = listingVin(l);
      return !vin || !claimedVins.has(vin);
    });
    const vin = candidate && listingVin(candidate);
    if (vin) claimedVins.add(vin);
    return candidate || null;
  });

  // Phase B.5 (sequential I/O, ~250ms staggered): fetch photos for these 3
  // finalists only — never the full candidate pools — per Auto.dev's 5 req/s
  // free-tier limit. Positions with no winner get {photos:[], photosMissing:true}
  // immediately, no API call.
  const tPhotos = Date.now();
  const photosByPosition = await fetchFinalistPhotos(env, winners, leadId);
  console.log(`[timing] finalist photos: ${Date.now() - tPhotos}ms`);

  // Phase C (parallel I/O): verify the winning listing is still live, build
  // each position's final entry (year/make/model/trim bound to the matched
  // listing, not the pick), then run spec enrichment AND rationale
  // regeneration against that same corrected vehicle in parallel, so both
  // the trim-level specs (safety rating, cargo space, etc.) and the
  // paragraph the client reads describe the actual matched car rather than
  // Claude's original guess.
  const vehicles = await Promise.all(picks.map(async (pick, i) => {
    const entry = await buildVehicleEntry(env, pick, winners[i], pools[i], photosByPosition[i], lead, partnerDealersByPosition[i], tags[i]);
    const tSpecs = Date.now();
    const [specs, freshRationale] = await Promise.all([
      enrichVehicleSpecs(env, entry, {}),
      entry.source === 'autodev' ? regenerateRationale(env, lead, entry) : Promise.resolve(null),
    ]);
    console.log(`[timing] ${tags[i]} enrichSpecs: ${Date.now() - tSpecs}ms`);
    entry.engine = entry.engine || specs.engine || null;
    entry.transmission = entry.transmission || specs.transmission || null;
    entry.drivetrain = entry.drivetrain || specs.drivetrain || null;
    entry.city_mpg = entry.city_mpg ?? specs.city_mpg ?? null;
    entry.highway_mpg = entry.highway_mpg ?? specs.highway_mpg ?? null;
    entry.exterior_color_options = specs.exterior_color_options || null;
    entry.safety_rating = specs.safety_rating || null;
    entry.cargo_space = specs.cargo_space || null;
    entry.seating_capacity = specs.seating_capacity ?? null;
    entry.warranty = specs.warranty || null;
    entry.notable_features = JSON.stringify(specs.notable_features || []);
    // Keep the original pick rationale on failure/refusal rather than
    // blanking it — an imperfect-but-plausible paragraph beats none.
    if (freshRationale) entry.rationale = freshRationale;
    return entry;
  }));
  console.log(`[timing] all vehicles processed: ${Date.now() - tVehicles}ms, cumulative: ${Date.now() - t0}ms`);

  // Any position where the mileage cap (combined with the rest of the
  // customer's criteria) came up empty even after the radius widening above —
  // never silently dropped, always surfaced for Jeff to decide on.
  const flaggedForReview = vehicles.some(v => {
    try { return !!JSON.parse(v.search_log || '{}').mileage_cap_empty; } catch { return false; }
  });

  const reportResult = await env.DB.prepare(
    `INSERT INTO find_car_reports (report_code, find_lead_id, status, flagged_for_review) VALUES ('', ?, 'pending_approval', ?)`
  ).bind(leadId, flaggedForReview ? 1 : 0).run();
  const reportId = reportResult.meta.last_row_id;
  const reportCode = `TEM-${new Date().getFullYear()}-${String(reportId).padStart(4, '0')}`;
  await env.DB.prepare('UPDATE find_car_reports SET report_code = ? WHERE id = ?').bind(reportCode, reportId).run();

  for (let i = 0; i < vehicles.length; i++) {
    const v = vehicles[i];
    await env.DB.prepare(`
      INSERT INTO report_vehicles (
        report_id, position, year, make, model, trim, rationale, price, mileage, dealer_name, dealer_city, dealer_state, vdp_url, source, verified,
        engine, transmission, drivetrain, city_mpg, highway_mpg, exterior_color, exterior_color_options,
        safety_rating, cargo_space, seating_capacity, warranty, notable_features, photo_url, photo_urls, photos_missing, search_log, matched_partner_id, vin
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      reportId, i + 1, v.year, v.make, v.model, v.trim, v.rationale,
      v.price, v.mileage, v.dealer_name, v.dealer_city, v.dealer_state, v.vdp_url, v.source, v.verified,
      v.engine, v.transmission, v.drivetrain, v.city_mpg, v.highway_mpg, v.exterior_color, v.exterior_color_options,
      v.safety_rating, v.cargo_space, v.seating_capacity, v.warranty, v.notable_features, v.photo_url, v.photo_urls, v.photos_missing ?? 0, v.search_log,
      v.matched_partner_id ?? null, v.vin ?? null
    ).run();
  }

  await sendAdminLeadAlert(env, {
    subject: flaggedForReview
      ? `⚠ Manual review needed — mileage cap (${lead.first_name} ${lead.last_name})`
      : 'New report ready for review',
    html: brandedEmailHtml(`
      ${flaggedForReview ? `
        <p style="color:#9B2335;border:1px solid rgba(155,35,53,.35);background:rgba(155,35,53,.06);border-radius:2px;padding:.75rem 1rem">
          <strong>⚠ At least one option couldn't be matched within this client's ${lead.max_mileage != null ? Number(lead.max_mileage).toLocaleString() : ''}-mile cap</strong>,
          even after widening the search radius. The mileage cap was NOT dropped or ignored — see details below and decide whether to reach out to the client about it.
        </p>
      ` : ''}
      <p>New Find My Car report ready for ${escapeHtml(lead.first_name)} ${escapeHtml(lead.last_name)}.</p>
      <p><strong>Verify these are still live before approving:</strong></p>
      <ul>
        ${vehicles.map(v => {
          let log = {};
          try { log = JSON.parse(v.search_log || '{}'); } catch {}
          const mileageNote = log.mileage_cap_empty ? `
            <br/><strong style="color:#9B2335">⚠ Mileage cap (${Number(log.max_mileage).toLocaleString()} mi) came up empty at ${(log.constraints_tried?.radii_tried || []).join('/')}mi.</strong>
            ${log.mileage_relief?.would_match_without_cap
              ? ` Without the cap, ${log.mileage_relief.candidate_count} listing(s) exist nearby (nearest: ${log.mileage_relief.nearest_mileage != null ? Number(log.mileage_relief.nearest_mileage).toLocaleString() + ' mi' : '?'} / $${log.mileage_relief.nearest_price != null ? Number(log.mileage_relief.nearest_price).toLocaleString() : '?'}) — worth asking the client if they'd flex on mileage.`
              : ` Even without the mileage cap, nothing matched this make/model/trim/budget nearby — not specifically a mileage issue.`}
          ` : '';
          return `
          <li style="margin-bottom:.5rem">
            ${escapeHtml(v.year)} ${escapeHtml(v.make)} ${escapeHtml(v.model)} ${escapeHtml(v.trim)} —
            ${v.source === 'sourcing_in_progress'
              ? `<strong style="color:#9B2335">⚠ Needs manual sourcing</strong>${v.dealer_name ? ` — nearest ${escapeHtml(v.make)} dealer: ${escapeHtml(v.dealer_name)}` : ''}`
              : (v.vdp_url
                  ? `<a href="${escapeHtml(v.vdp_url)}">View listing →</a> (${escapeHtml(v.verified)})`
                  : `no direct link — ${escapeHtml(v.source)}, dealer: ${escapeHtml(v.dealer_name || 'unknown')}`)}
            ${v.photos_missing && v.source !== 'sourcing_in_progress' ? `<br/><strong style="color:#9B2335">⚠ No photos found — please source manually</strong>` : ''}
            ${mileageNote}
          </li>
        `; }).join('')}
      </ul>
      <p><a href="https://theexactmatch.com/Dealerportal.html">Review &amp; approve in dashboard →</a></p>
    `),
  });
}

// ── Sell My Car valuation pipeline ────────────────────────────────
async function decodeVin(env, vin) {
  if (!vin || vin.length !== 17) return null;
  try {
    const url = new URL(`https://api.marketcheck.com/v2/decode/car/${encodeURIComponent(vin)}/specs`);
    url.searchParams.set('api_key', env.MARKETCHECK_API_KEY);
    const res = await fetch(url.toString());
    if (!res.ok) return null;
    const data = await res.json().catch(() => null);
    if (!data || data.is_valid === false) return null;
    return data;
  } catch {
    return null;
  }
}

function mileageTolerance(mileage) {
  if (mileage == null) return null;
  if (mileage < 10000) return 3000;
  if (mileage < 20000) return 5000;
  if (mileage < 50000) return 10000;
  if (mileage < 100000) return 15000;
  return 20000;
}

async function searchMarketcheckComps(env, { make, model, trim, zip, year, mileage, throttledFetch }) {
  if (!make) return { comps: [], log: [{ note: 'No make/model available to search comps.' }] };

  const yearMin = year ? Number(year) - 1 : null;
  const yearMax = year ? Number(year) + 1 : null;
  const mileageTol = mileageTolerance(mileage);
  const log = [];

  for (const radius of MARKETCHECK_RADII) {
    const url = new URL('https://api.marketcheck.com/v2/search/car/active');
    url.searchParams.set('zip', zip || '78701');
    url.searchParams.set('radius', String(radius));
    url.searchParams.set('make', make);
    if (model) url.searchParams.set('model', model);
    if (yearMin && yearMax) url.searchParams.set('year_range', `${yearMin}-${yearMax}`);
    url.searchParams.set('rows', '20');

    const loggedQuery = url.toString();
    const fetchUrl = new URL(loggedQuery);
    fetchUrl.searchParams.set('api_key', env.MARKETCHECK_API_KEY);

    let listings = [];
    let errorNote;
    try {
      const res = await throttledFetch(fetchUrl.toString());
      if (res.ok) {
        const data = await res.json().catch(() => ({}));
        listings = data.listings || [];
      } else {
        errorNote = `HTTP ${res.status}`;
      }
    } catch (err) {
      errorNote = String(err);
    }

    const matched = listings.filter(l => {
      const listingYear = l.build?.year || null;
      if (yearMin && yearMax && (!listingYear || listingYear < yearMin || listingYear > yearMax)) return false;
      if (trim && !trimMatches(l.build?.trim, trim, l.build?.model, model)) return false;
      if (mileageTol != null && (l.miles == null || Math.abs(l.miles - mileage) > mileageTol)) return false;
      return true;
    });

    log.push({ radius, query: loggedQuery, raw_count: listings.length, matched_count: matched.length, error: errorNote });

    if (matched.length) {
      if (mileage) matched.sort((a, b) => Math.abs((a.miles ?? mileage) - mileage) - Math.abs((b.miles ?? mileage) - mileage));
      return { comps: matched.slice(0, 15), log };
    }
  }

  return { comps: [], log };
}

// ── Valuation discount pipeline ──────────────────────────────────
// Numbers are computed here in code, not left to an LLM to "blend" — a
// clean-title comp baseline run through hard, sequential percentage
// discounts. Claude's only remaining job (generateValuationNarrative,
// below) is to explain the already-computed numbers, never to invent them.
//
// STARTING ESTIMATES, not a final formula — calibrate these against real
// instant-offer comparisons (Carvana/CarMax) over the next several cases.
// Source: salvage-title valuation research (SCA Auction, RevRoom, Edmunds)
// puts unrepaired salvage at 40-60% off clean comp, rebuilt/retitled at
// 20-40% off, flood typically the steepest. These starting points sit
// within (usually the lower-middle of) those ranges — recalibrate as real
// cases come in, and prefer nudging them AFTER seeing a few more
// comparisons over trusting them as precise today.
const TITLE_STATUS_DISCOUNTS = {
  clean: 0,
  salvage: 0.42,
  rebuilt: 0.25,
  flood: 0.48,
  lemon_law_buyback: 0.30,
  not_sure: 0.42, // treated at salvage-tier until admin confirms actual status
};

// Title statuses where the computed number should always be eyeballed,
// regardless of severity — not just flagged for LOW_CONFIDENCE.
const TITLE_STATUS_ALWAYS_REVIEW = new Set(['flood', 'lemon_law_buyback']);

const ACCIDENT_SEVERITY_DISCOUNTS = {
  none: 0,
  minor: 0.05,
  moderate: 0.14,
  major: 0.28,
};

const CONDITION_DISCOUNTS = {
  excellent: 0,
  good: 0.04,
  fair: 0.12,
  poor: 0.22,
};

const MECHANICAL_DISCOUNTS = {
  'running well': 0,
  'needs work': 0.08,
  'not running': 0.20,
};

// Dealer-facing margin steps, applied on top of the title/accident/condition/
// mechanical-adjusted number (NOT on the raw clean-title baseline) — this is
// what makes cash/trade-in "reflect the discount most aggressively," since
// they compound the full chain before this margin is even taken.
const DEALER_TRADE_IN_MARGIN = 0.12;   // retail-adjusted → trade-in
const DEALER_CASH_EXTRA_DISCOUNT = 0.04; // trade-in → cash/quick-sell

// Private-sale buyers for damaged/salvage cars are a different, smaller
// pool (rebuilders, exporters, budget buyers) rather than "normal"
// private-party demand discounted the same way — so title/accident
// discounts apply at reduced strength here, while condition/mechanical
// (which matter to any buyer) still apply in full.
const PRIVATE_SALE_TITLE_ACCIDENT_DAMPENING = 0.55; // fraction of the dealer-facing rate that still applies
const PRIVATE_SALE_FRICTION_DISCOUNT = 0.05; // typical self-listing haggle-down

// Blank input is handled by the caller (defaults to 'clean' only when
// title_status was never provided at all — see generateValuationForLead).
// Everything this function actually sees should map to a real status;
// anything unrecognized falls to 'not_sure', NEVER 'clean' — an unclear
// title status must stay a distinct, flagged state, not silently become
// the best-case assumption.
function normalizeTitleStatus(raw) {
  const key = (raw || '').toString().trim().toLowerCase().replace(/[\s/-]+/g, '_');
  if (TITLE_STATUS_DISCOUNTS[key] != null) return key;
  if (key.includes('salvage')) return 'salvage';
  if (key.includes('rebuilt') || key.includes('reconstructed')) return 'rebuilt';
  if (key.includes('flood')) return 'flood';
  if (key.includes('lemon')) return 'lemon_law_buyback';
  if (key.includes('clean')) return 'clean';
  return 'not_sure';
}

// Baseline retail comp value derived directly from the comps Marketcheck
// already returned (median price of matched listings) — no LLM guess
// involved. Falls back to null if there's nothing to compute from; caller
// is responsible for the no-comps fallback estimate.
function computeCompBaseline(comps) {
  const prices = (comps || []).map(c => c.price).filter(p => typeof p === 'number' && p > 0);
  if (!prices.length) return null;
  prices.sort((a, b) => a - b);
  const mid = Math.floor(prices.length / 2);
  return prices.length % 2 ? prices[mid] : Math.round((prices[mid - 1] + prices[mid]) / 2);
}

// Only used when there are no usable comps at all — a narrow fallback
// estimate of the clean-title baseline itself, never the discounted
// numbers. Keeps the pipeline working when Marketcheck has nothing for
// this spec/region, without letting an LLM anywhere near the discount math.
async function estimateBaselineFromKnowledge(env, vehicle, mileage) {
  const tool = {
    name: 'record_baseline',
    description: 'Record an estimated clean-title retail market value for this exact vehicle spec and mileage, with no comps available.',
    strict: true,
    input_schema: {
      type: 'object',
      properties: {
        baseline_value: { type: 'integer', description: 'Estimated clean-title retail market value in USD, for this exact year/make/model/trim at this mileage — no comps were available to ground this, so use general market knowledge.' },
      },
      required: ['baseline_value'],
      additionalProperties: false,
    },
  };

  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({
      model: 'claude-sonnet-4-6', max_tokens: 256,
      tools: [tool], tool_choice: { type: 'tool', name: 'record_baseline' },
      messages: [{ role: 'user', content: `No comparable active listings were found for this vehicle. Estimate a clean-title retail market value.\n\nVehicle: ${vehicle.year || '?'} ${vehicle.make || '?'} ${vehicle.model || '?'} ${vehicle.trim || ''}\nMileage: ${mileage != null ? Number(mileage).toLocaleString() + ' mi' : 'not provided'}` }],
    }),
  });
  if (!res.ok) return null;
  const data = await res.json();
  if (data.stop_reason === 'refusal') return null;
  const toolUse = (data.content || []).find(b => b.type === 'tool_use');
  return toolUse?.input?.baseline_value ?? null;
}

// The hard-discount pipeline itself — pure function, no I/O, fully
// deterministic given the same inputs. This is what replaced the old
// "ask Claude to blend everything" approach.
function computeValuationNumbers({ baseline, titleStatusKey, accidentSeverity, condition, mechanicalStatus }) {
  const titleDiscount = TITLE_STATUS_DISCOUNTS[titleStatusKey] ?? TITLE_STATUS_DISCOUNTS.not_sure;
  const accidentDiscount = ACCIDENT_SEVERITY_DISCOUNTS[(accidentSeverity || 'none').toLowerCase()] ?? 0;
  const conditionDiscount = CONDITION_DISCOUNTS[(condition || '').toLowerCase()] ?? 0;
  const mechanicalDiscount = MECHANICAL_DISCOUNTS[(mechanicalStatus || '').toLowerCase()] ?? 0;

  // Dealer-facing chain: title -> accident -> condition -> mechanical,
  // each compounding on the already-discounted number, per Fix C.
  const dealerAdjusted = baseline * (1 - titleDiscount) * (1 - accidentDiscount) * (1 - conditionDiscount) * (1 - mechanicalDiscount);
  const retailValue = Math.round(dealerAdjusted);
  const tradeInValue = Math.round(dealerAdjusted * (1 - DEALER_TRADE_IN_MARGIN));
  const cashValue = Math.round(tradeInValue * (1 - DEALER_CASH_EXTRA_DISCOUNT));

  // Private-sale chain: title/accident discounts dampened (different,
  // smaller buyer pool for damaged/salvage cars), condition/mechanical
  // apply in full since those matter to any buyer.
  const dampenedTitleDiscount = titleDiscount * PRIVATE_SALE_TITLE_ACCIDENT_DAMPENING;
  const dampenedAccidentDiscount = accidentDiscount * PRIVATE_SALE_TITLE_ACCIDENT_DAMPENING;
  const privateAdjusted = baseline * (1 - dampenedTitleDiscount) * (1 - dampenedAccidentDiscount) * (1 - conditionDiscount) * (1 - mechanicalDiscount);
  const privateSaleValue = Math.round(privateAdjusted * (1 - PRIVATE_SALE_FRICTION_DISCOUNT));

  const lowConfidence = titleStatusKey !== 'clean' || (accidentSeverity || '').toLowerCase() === 'major';
  const alwaysReview = TITLE_STATUS_ALWAYS_REVIEW.has(titleStatusKey);

  return {
    retailValue, cashValue, tradeInValue, privateSaleValue,
    lowConfidence: lowConfidence || alwaysReview,
    breakdown: {
      baseline, titleStatusKey, titleDiscount, accidentSeverity: accidentSeverity || 'none', accidentDiscount,
      condition: condition || null, conditionDiscount, mechanicalStatus: mechanicalStatus || null, mechanicalDiscount,
      dealerTradeInMargin: DEALER_TRADE_IN_MARGIN, dealerCashExtraDiscount: DEALER_CASH_EXTRA_DISCOUNT,
      privateSaleTitleAccidentDampening: PRIVATE_SALE_TITLE_ACCIDENT_DAMPENING, privateSaleFrictionDiscount: PRIVATE_SALE_FRICTION_DISCOUNT,
    },
  };
}

// Claude's only remaining job: explain numbers that are already final,
// never determine them. The prompt is deliberately explicit that the
// figures are fixed so a capable model doesn't "helpfully" adjust them.
function buildValuationNarrativePrompt({ vehicle, mileage, comps, selfReported, photoAssessment, values }) {
  const compsText = comps.length
    ? comps.map(c => `- ${c.build?.year || '?'} ${c.build?.make || ''} ${c.build?.model || ''} ${c.build?.trim || ''}, ${c.miles != null ? Number(c.miles).toLocaleString() + ' mi' : 'mileage unknown'}, listed at $${c.price != null ? Number(c.price).toLocaleString() : '?'} — ${c.dealer?.city || ''}${c.dealer?.state ? ', ' + c.dealer.state : ''}`).join('\n')
    : 'No comparable active retail listings were found for this spec/mileage/region — the baseline was estimated from general market knowledge instead.';

  const photoSection = photoAssessment ? `

Photo-confirmed condition assessment:
- Exterior: ${photoAssessment.exterior_score}/10 — ${photoAssessment.exterior_notes}
- Interior: ${photoAssessment.interior_score}/10 — ${photoAssessment.interior_notes}
- Tires: ${photoAssessment.tires_score}/10 — ${photoAssessment.tires_notes}
- Engine bay: ${photoAssessment.engine_bay_score}/10 — ${photoAssessment.engine_bay_notes}
${photoAssessment.mismatches?.length ? `- Mismatches vs. self-report: ${photoAssessment.mismatches.join('; ')}` : '- No mismatches vs. self-report noted.'}
` : '';

  return `A client is selling their vehicle through our "Sell My Car" service. The four values below are ALREADY FINAL — they were computed by our own pricing logic, not by you. Your only job is to write a short (2-3 sentence), plain-English reasoning for each one, grounded in the details below. Do not suggest different numbers or imply these figures might be wrong.

Vehicle: ${vehicle.year || '?'} ${vehicle.make || '?'} ${vehicle.model || '?'} ${vehicle.trim || ''}
Mileage: ${mileage != null ? Number(mileage).toLocaleString() + ' mi' : 'not provided'}

Self-reported condition:
- Title status: ${selfReported.title_status || 'not specified'}
- General condition: ${selfReported.general_condition || 'not specified'}
- Accident history: ${selfReported.accident_history}${selfReported.accident_notes ? ` — ${selfReported.accident_notes}` : ''}
- Mechanical status: ${selfReported.mechanical_status || 'not specified'}${selfReported.mechanical_notes ? ` — ${selfReported.mechanical_notes}` : ''}
${photoSection}
Comparable active retail listings:
${compsText}

Final values to explain:
- Cash/Quick Sell (dealer buys outright, no obligation): $${values.cashValue.toLocaleString()}
- Trade-In (applied toward another vehicle purchase): $${values.tradeInValue.toLocaleString()}
- Private Sale estimate (self-listing, e.g. Facebook Marketplace): $${values.privateSaleValue.toLocaleString()}
- Retail Comp Value (internal reference only, not shown to the client): $${values.retailValue.toLocaleString()}

Write reasoning for each of the four values above.`;
}

async function generateValuationNarrative(env, args) {
  const tool = {
    name: 'record_valuation_narrative',
    description: 'Record a short reasoning explanation for each already-computed valuation figure.',
    strict: true,
    input_schema: {
      type: 'object',
      properties: {
        cash_reasoning: { type: 'string' },
        trade_in_reasoning: { type: 'string' },
        private_sale_reasoning: { type: 'string' },
        retail_reasoning: { type: 'string' },
      },
      required: ['cash_reasoning', 'trade_in_reasoning', 'private_sale_reasoning', 'retail_reasoning'],
      additionalProperties: false,
    },
  };

  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({
      model: 'claude-sonnet-4-6',
      max_tokens: 1024,
      tools: [tool],
      tool_choice: { type: 'tool', name: 'record_valuation_narrative' },
      messages: [{ role: 'user', content: buildValuationNarrativePrompt(args) }],
    }),
  });

  if (!res.ok) throw new Error(`Claude API error (valuation narrative): HTTP ${res.status}`);
  const data = await res.json();
  if (data.stop_reason === 'refusal') throw new Error('Claude declined the valuation narrative request');
  const toolUse = (data.content || []).find(b => b.type === 'tool_use');
  if (!toolUse) throw new Error('Claude did not return a tool_use block: ' + JSON.stringify(data));
  return toolUse.input;
}

// hasQuickPhotos: whether the seller already attached photos at signup
// (Step 4 of the form, see index.html). Windshield/tire condition was
// dropped from that same form — real detail, but not worth the friction on
// the main flow — so this email is also where we ask for it, by reply
// rather than another structured field (this codebase has no SMS provider
// wired up yet, so "email/text" per the design brief is email-only for now).
function sendSellCarReceivedEmail(env, { first_name, email, token, hasQuickPhotos }) {
  const uploadUrl = `https://theexactmatch.com/sell/upload/${token}`;
  const photoAsk = hasQuickPhotos
    ? `<p>Thanks for the photos you already sent — a couple more specific angles would help us lock in the most accurate offer.</p>
       <p><a href="${uploadUrl}">Add the rest of your photos →</a></p>`
    : `<p>We got your vehicle info and we're already working on it. To get you an accurate offer, we just need a few photos.</p>
       <p><a href="${uploadUrl}">Upload photos of your vehicle →</a></p>`;
  const html = brandedEmailHtml(`
    <p>Hey ${escapeHtml(first_name)},</p>
    ${photoAsk}
    <p>One more thing that helps: what shape are your windshield and tires in? Just reply to this email — perfect, a few minor chips/wear, or needs replacing is plenty.</p>
    <p>It only takes a couple minutes, and it's the last step before we get you real numbers.</p>
    <p>— Jeff</p>
  `);
  return sendBrevoEmail(env, {
    to: email,
    subject: "We've got your vehicle info — a few photos and we're set",
    html,
  });
}

async function generateValuationForLead(env, leadId, input) {
  const t0 = Date.now();
  const lead = await env.DB.prepare('SELECT * FROM sell_my_car_leads WHERE id = ?').bind(leadId).first();
  if (!lead) return;

  const decoded = await decodeVin(env, input.vin);
  console.log(`[timing] valuation lead ${leadId} decode: ${Date.now() - t0}ms, decoded=${!!decoded}`);

  const vehicle = {
    year:  decoded?.year  || input.year  || null,
    make:  decoded?.make  || input.make  || null,
    model: decoded?.model || input.model || null,
    trim:  decoded?.trim  || input.trim  || null,
  };

  const throttledFetch = createMarketcheckThrottle();
  const tComps = Date.now();
  const { comps, log } = await searchMarketcheckComps(env, {
    make: normalizeMakeForMarketcheck(vehicle.make), model: normalizeModelForMarketcheck(vehicle.model), trim: vehicle.trim,
    zip: input.zip, year: vehicle.year, mileage: input.mileage, throttledFetch,
  });
  console.log(`[timing] valuation lead ${leadId} comps: ${Date.now() - tComps}ms, count=${comps.length}`);

  // 'not_sure' only if truly selected — a genuinely blank field defaults to
  // clean, per Fix A, but must not be confused with an explicit "not sure."
  const titleStatusKey = input.title_status ? normalizeTitleStatus(input.title_status) : 'clean';

  const selfReported = {
    title_status: input.title_status || 'Clean',
    general_condition: input.general_condition || null,
    accident_history: input.accident_history || 'none',
    accident_notes: input.accident_notes || null,
    mechanical_status: input.mechanical_status || null,
    mechanical_notes: input.mechanical_notes || null,
  };

  const tSynth = Date.now();
  let baseline = computeCompBaseline(comps);
  if (baseline == null) baseline = await estimateBaselineFromKnowledge(env, vehicle, input.mileage);
  if (baseline == null) throw new Error(`No comp baseline and no fallback estimate available for lead ${leadId}`);

  const values = computeValuationNumbers({
    baseline, titleStatusKey,
    accidentSeverity: selfReported.accident_history,
    condition: selfReported.general_condition,
    mechanicalStatus: selfReported.mechanical_status,
  });

  const narrative = await generateValuationNarrative(env, { vehicle, mileage: input.mileage, comps, selfReported, values });
  console.log(`[timing] valuation lead ${leadId} synthesis: ${Date.now() - tSynth}ms`);

  const token = randomHex(20);
  await env.DB.prepare(`
    INSERT INTO vehicle_valuations (
      lead_id, token, vin, decoded_year, decoded_make, decoded_model, decoded_trim, decoded_engine, decoded_drivetrain, decoded_body_type, decode_raw,
      mileage, title_status, accident_history, accident_notes, general_condition, mechanical_status, mechanical_notes,
      marketcheck_comps, marketcheck_log,
      final_retail_value, final_cash_value, final_trade_in_value, final_private_sale_value,
      valuation_reasoning, valuation_breakdown, low_confidence,
      status
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_photos')
  `).bind(
    leadId, token, input.vin || null,
    decoded?.year ?? null, decoded?.make || null, decoded?.model || null, decoded?.trim || null,
    decoded?.engine || null, decoded?.drivetrain || null, decoded?.body_type || null, decoded ? JSON.stringify(decoded) : null,
    input.mileage ?? null, selfReported.title_status, selfReported.accident_history, selfReported.accident_notes,
    selfReported.general_condition, selfReported.mechanical_status, selfReported.mechanical_notes,
    JSON.stringify(comps), JSON.stringify(log),
    values.retailValue, values.cashValue, values.tradeInValue, values.privateSaleValue,
    JSON.stringify({ retail: narrative.retail_reasoning, cash: narrative.cash_reasoning, trade_in: narrative.trade_in_reasoning, private_sale: narrative.private_sale_reasoning }),
    JSON.stringify(values.breakdown), values.lowConfidence ? 1 : 0
  ).run();

  await sendSellCarReceivedEmail(env, {
    first_name: lead.first_name, email: lead.email, token,
    hasQuickPhotos: parseJsonArray(lead.quick_photos).length > 0,
  });

  await notifyCrm(env, '/api/hooks/log-touch', {
    funnel_type: 'sell_my_car', source_lead_id: leadId, type: 'confirmation_email',
  }).catch(err => console.error('CRM log-touch hook failed', leadId, err));

  console.log(`[timing] valuation lead ${leadId} TOTAL: ${Date.now() - t0}ms`);
}

// ── Sell My Car photo upload + photo-confirmed re-valuation ──────
const SELL_PHOTO_SLOTS = [
  { key: 'front_34',       label: 'Front 3/4',                      multi: false },
  { key: 'rear_34',        label: 'Rear 3/4',                       multi: false },
  { key: 'driver_side',    label: 'Driver Side',                    multi: false },
  { key: 'passenger_side', label: 'Passenger Side',                 multi: false },
  { key: 'odometer',       label: 'Odometer',                       multi: false },
  { key: 'dashboard',      label: 'Dashboard / Instrument Cluster', multi: false },
  { key: 'front_seats',    label: 'Front Seats',                    multi: false },
  { key: 'rear_seats',     label: 'Rear Seats',                     multi: false },
  { key: 'tires',          label: 'All 4 Tires (Tread)',            multi: true, maxFiles: 4 },
  { key: 'engine_bay',     label: 'Engine Bay',                     multi: false },
  { key: 'vin_plate',      label: 'VIN Plate (Door Jamb/Dash)',     multi: false },
];
const SELL_PHOTO_ISSUE_SLOT = { key: 'issue', label: 'Flag an Issue (optional)', multi: true, maxFiles: 4 };
const SELL_PHOTO_ALL_SLOTS = [...SELL_PHOTO_SLOTS, SELL_PHOTO_ISSUE_SLOT];
const SELL_PHOTO_REQUIRED_KEYS = SELL_PHOTO_SLOTS.map(s => s.key);

function buildConditionAssessmentPrompt({ selfReported }) {
  return `A client submitted photos of their vehicle for a "Sell My Car" valuation. Review the photos (grouped and labeled by area above) and score the condition of each area. Then compare what you see to the client's self-reported condition and flag any mismatches — for example, if they said "excellent" condition but the tires show heavy wear, or said no accidents but photos show visible collision damage or panel misalignment.

Client's self-reported condition:
- General condition: ${selfReported.general_condition || 'not specified'}
- Accident history: ${selfReported.accident_history}${selfReported.accident_notes ? ` — ${selfReported.accident_notes}` : ''}
- Mechanical status: ${selfReported.mechanical_status || 'not specified'}${selfReported.mechanical_notes ? ` — ${selfReported.mechanical_notes}` : ''}

Score each area 1-10 (10 = like-new) based only on what's visible in the photos.`;
}

async function assessConditionFromPhotos(env, { selfReported, photosBySlot }) {
  const tool = {
    name: 'record_condition_assessment',
    description: 'Record a per-area condition assessment from vehicle photos, and any mismatches against the self-reported condition.',
    strict: true,
    input_schema: {
      type: 'object',
      properties: {
        exterior_score: { type: 'integer', description: '1-10, based on body/paint photos' },
        exterior_notes: { type: 'string' },
        interior_score: { type: 'integer', description: '1-10, based on seat/dashboard photos' },
        interior_notes: { type: 'string' },
        tires_score: { type: 'integer', description: '1-10, based on tire tread photos' },
        tires_notes: { type: 'string' },
        engine_bay_score: { type: 'integer', description: '1-10, based on engine bay photo' },
        engine_bay_notes: { type: 'string' },
        mismatches: { type: 'array', items: { type: 'string' }, description: 'Each entry describes one mismatch between self-reported condition and what the photos show. Empty array if none.' },
        overall_assessment: { type: 'string', description: '2-3 sentence overall summary of condition based on photos' },
      },
      required: ['exterior_score', 'exterior_notes', 'interior_score', 'interior_notes', 'tires_score', 'tires_notes', 'engine_bay_score', 'engine_bay_notes', 'mismatches', 'overall_assessment'],
      additionalProperties: false,
    },
  };

  const content = [];
  for (const slotDef of SELL_PHOTO_ALL_SLOTS) {
    const urls = photosBySlot[slotDef.key] || [];
    if (!urls.length) continue;
    content.push({ type: 'text', text: `${slotDef.label}:` });
    for (const url of urls) content.push({ type: 'image', source: { type: 'url', url } });
  }
  content.push({ type: 'text', text: buildConditionAssessmentPrompt({ selfReported }) });

  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({
      model: 'claude-sonnet-4-6',
      max_tokens: 1536,
      tools: [tool],
      tool_choice: { type: 'tool', name: 'record_condition_assessment' },
      messages: [{ role: 'user', content }],
    }),
  });

  if (!res.ok) throw new Error(`Claude API error (condition assessment): HTTP ${res.status}`);
  const data = await res.json();
  if (data.stop_reason === 'refusal') throw new Error('Claude declined the condition assessment request');
  const toolUse = (data.content || []).find(b => b.type === 'tool_use');
  if (!toolUse) throw new Error('Claude did not return a tool_use block: ' + JSON.stringify(data));
  return toolUse.input;
}

function sendSellCarValueRangeEmail(env, { first_name, email, low, high, token }) {
  const reportUrl = `https://theexactmatch.com/sell/report/${token}`;
  const html = brandedEmailHtml(`
    <p>Hey ${escapeHtml(first_name)},</p>
    <p>Thanks for sending over the photos. Based on everything you've shared, here's your vehicle's value range:</p>
    <p style="font-family:Georgia,serif;font-size:1.4rem;color:#0C1C33;text-align:center;margin:1.5rem 0"><strong>$${Number(low).toLocaleString()} – $${Number(high).toLocaleString()}</strong></p>
    <p style="font-size:.8rem;color:#4A5568">Based on the information and photos you provided, subject to revision.</p>
    <p>We're now reaching out to our network of dealer and buyer partners to line up real offers on your vehicle. We'll be in touch as soon as we hear back.</p>
    <p><a href="${reportUrl}">View your full valuation report →</a></p>
    <p>— Jeff</p>
  `);
  return sendBrevoEmail(env, {
    to: email,
    subject: "Your vehicle's value — we're lining up offers now",
    html,
  });
}

async function processPhotoConfirmedValuation(env, token) {
  const t0 = Date.now();
  const valuation = await env.DB.prepare(`
    SELECT vehicle_valuations.*, sell_my_car_leads.first_name, sell_my_car_leads.email,
      sell_my_car_leads.year AS lead_year, sell_my_car_leads.make AS lead_make,
      sell_my_car_leads.model AS lead_model, sell_my_car_leads.trim AS lead_trim
    FROM vehicle_valuations
    JOIN sell_my_car_leads ON sell_my_car_leads.id = vehicle_valuations.lead_id
    WHERE vehicle_valuations.token = ?
  `).bind(token).first();
  if (!valuation) return;

  const photosBySlot = await fetchPhotosBySlot(env, valuation.id);

  const selfReported = {
    title_status: valuation.title_status || 'Clean',
    general_condition: valuation.general_condition,
    accident_history: valuation.accident_history,
    accident_notes: valuation.accident_notes,
    mechanical_status: valuation.mechanical_status,
    mechanical_notes: valuation.mechanical_notes,
  };

  const assessment = await assessConditionFromPhotos(env, { selfReported, photosBySlot });
  console.log(`[timing] photo valuation ${token} assessment: ${Date.now() - t0}ms`);

  let comps = [];
  try { comps = JSON.parse(valuation.marketcheck_comps || '[]'); } catch { comps = []; }

  const vehicle = {
    year:  valuation.decoded_year  || valuation.lead_year  || null,
    make:  valuation.decoded_make  || valuation.lead_make  || null,
    model: valuation.decoded_model || valuation.lead_model || null,
    trim:  valuation.decoded_trim  || valuation.lead_trim  || null,
  };

  const tSynth = Date.now();
  // Re-derive from the same stored comps rather than trusting the original
  // final_* numbers — keeps this path on the same code-computed pipeline
  // as the initial valuation instead of asking Claude to re-blend.
  // NOTE: photo-confirmed condition scores aren't folded into the discount
  // math yet (this path is currently dormant — see processPhotoConfirmedValuation
  // caller — while Anthropic's URL-based image fetch is down account-wide).
  // Worth revisiting once it's back in use: a photo-confirmed condition
  // meaningfully worse than self-reported should probably steepen the
  // condition discount, not just get a note in the narrative.
  let baseline = computeCompBaseline(comps);
  if (baseline == null) baseline = await estimateBaselineFromKnowledge(env, vehicle, valuation.mileage);
  if (baseline == null) throw new Error(`No comp baseline and no fallback estimate available for valuation ${valuation.id}`);

  const titleStatusKey = normalizeTitleStatus(selfReported.title_status);
  const values = computeValuationNumbers({
    baseline, titleStatusKey,
    accidentSeverity: selfReported.accident_history,
    condition: selfReported.general_condition,
    mechanicalStatus: selfReported.mechanical_status,
  });

  const narrative = await generateValuationNarrative(env, { vehicle, mileage: valuation.mileage, comps, selfReported, photoAssessment: assessment, values });
  console.log(`[timing] photo valuation ${token} synthesis: ${Date.now() - tSynth}ms`);

  await env.DB.prepare(`
    UPDATE vehicle_valuations SET
      ai_condition_score = ?, photo_confirmed = 1,
      final_retail_value = ?, final_cash_value = ?, final_trade_in_value = ?, final_private_sale_value = ?,
      valuation_reasoning = ?, valuation_breakdown = ?, low_confidence = ?,
      status = 'valued', customer_notified_at = datetime('now')
    WHERE id = ?
  `).bind(
    JSON.stringify(assessment),
    values.retailValue, values.cashValue, values.tradeInValue, values.privateSaleValue,
    JSON.stringify({ retail: narrative.retail_reasoning, cash: narrative.cash_reasoning, trade_in: narrative.trade_in_reasoning, private_sale: narrative.private_sale_reasoning }),
    JSON.stringify(values.breakdown), values.lowConfidence ? 1 : 0,
    valuation.id
  ).run();

  await sendSellCarValueRangeEmail(env, {
    first_name: valuation.first_name, email: valuation.email, token,
    low: Math.min(values.cashValue, values.tradeInValue, values.privateSaleValue),
    high: Math.max(values.cashValue, values.tradeInValue, values.privateSaleValue),
  });

  console.log(`[timing] photo valuation ${token} TOTAL: ${Date.now() - t0}ms`);
}

function sellNotFoundHtml() {
  return `<!DOCTYPE html><html><head><meta charset="UTF-8"/><title>Link Not Found — TheExactMatch</title>
<style>body{font-family:sans-serif;background:#F5F0E8;color:#0C1C33;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
.box{text-align:center;padding:3rem;max-width:480px}</style></head><body>
<div class="box"><h1>Link not found</h1><p>This upload link is invalid or has expired. Contact Jeff at (512) 650-9328 if you think this is a mistake.</p></div>
</body></html>`;
}

function sellUploadPageHtml(valuation, photosBySlot) {
  const vehicleLabel = [
    valuation.decoded_year || valuation.lead_year, valuation.decoded_make || valuation.lead_make,
    valuation.decoded_model || valuation.lead_model, valuation.decoded_trim || valuation.lead_trim,
  ].filter(Boolean).join(' ');

  const slotCard = (slot) => {
    const urls = photosBySlot[slot.key] || [];
    return `
    <div class="slot-card">
      <div class="slot-label">${escapeHtml(slot.label)}${slot.multi ? ` <span class="slot-hint">(up to ${slot.maxFiles})</span>` : ''}</div>
      <div class="slot-thumbs" id="thumbs-${slot.key}">${urls.map(u => `<img src="${escapeHtml(u)}" class="thumb"/>`).join('')}</div>
      <label class="slot-upload-btn">
        Choose Photo${slot.multi ? 's' : ''}
        <input type="file" accept="image/*" ${slot.multi ? 'multiple' : ''} onchange="uploadSlotPhoto('${valuation.token}','${slot.key}', this)"/>
      </label>
      <div class="slot-status" id="status-${slot.key}">${urls.length ? '✓ uploaded' : ''}</div>
    </div>`;
  };

  return `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>Upload Vehicle Photos — TheExactMatch</title>
<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:ital,wght@0,500;1,500&family=Jost:wght@300;400;500;600&display=swap" rel="stylesheet"/>
<style>
  *,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
  :root{--navy:#0C1C33;--navy2:#152a4a;--beige:#F5F0E8;--beige2:#EDE7D9;--gold:#C09A5B;--gold2:#D4B47A;--white:#fff;--gray:#4A5568;--border:#DDD8CC;--green:#1A4731}
  body{font-family:'Jost',sans-serif;background:var(--beige);color:var(--navy)}
  header{background:var(--navy);padding:3rem 2rem;text-align:center}
  .eyebrow{font-size:.68rem;font-weight:700;letter-spacing:.22em;text-transform:uppercase;color:var(--gold2);margin-bottom:.75rem}
  h1{font-family:'Playfair Display',serif;font-size:clamp(1.6rem,3vw,2.2rem);font-weight:500;color:var(--white)}
  h1 em{font-style:italic;color:var(--gold2)}
  .sub{color:rgba(255,255,255,.55);font-size:.9rem;margin-top:.75rem;font-weight:300}
  .wrap{max-width:900px;margin:0 auto;padding:3rem 2rem}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:1.25rem;margin-bottom:2rem}
  .slot-card{background:var(--white);border:1px solid var(--border);border-radius:4px;padding:1.25rem;display:flex;flex-direction:column;gap:.6rem}
  .slot-label{font-size:.85rem;font-weight:500;color:var(--navy)}
  .slot-hint{font-size:.7rem;color:var(--gray);font-weight:300}
  .slot-thumbs{display:flex;flex-wrap:wrap;gap:.4rem}
  .thumb{width:64px;height:64px;object-fit:cover;border-radius:3px;border:1px solid var(--border)}
  .slot-upload-btn{display:inline-block;padding:.55rem .9rem;background:var(--beige2);border:1px solid var(--border);border-radius:2px;font-size:.72rem;font-weight:600;letter-spacing:.03em;text-transform:uppercase;color:var(--navy);cursor:pointer;text-align:center}
  .slot-upload-btn input{display:none}
  .slot-status{font-size:.72rem;color:var(--green);font-weight:600;min-height:1em}
  .cta-wrap{text-align:center}
  .cta-btn{padding:1rem 2.5rem;background:var(--gold);color:var(--navy);border:none;border-radius:2px;font-family:'Jost',sans-serif;font-weight:700;font-size:.85rem;letter-spacing:.04em;cursor:pointer}
  .cta-btn:disabled{background:var(--border);color:var(--gray);cursor:not-allowed}
  .success-box{display:none;text-align:center;padding:3rem 2rem}
  .success-box h2{font-family:'Playfair Display',serif;font-size:1.5rem;margin-bottom:1rem}
  footer{text-align:center;padding:2rem;font-size:.72rem;color:var(--gray)}
</style>
</head>
<body>
<header>
  <div class="eyebrow">Sell My Car</div>
  <h1>Hi ${escapeHtml(valuation.first_name)}, let's see <em>your ${escapeHtml(vehicleLabel || 'vehicle')}.</em></h1>
  <div class="sub">A few photos and we'll have your value range ready. Questions? Text Jeff at (512) 650-9328.</div>
</header>
<div class="wrap">
  <div id="upload-wrap">
    <div class="grid">
      ${SELL_PHOTO_SLOTS.map(slotCard).join('')}
      ${slotCard(SELL_PHOTO_ISSUE_SLOT)}
    </div>
    <div class="cta-wrap">
      <button class="cta-btn" id="submit-photos-btn" disabled onclick="submitPhotos('${valuation.token}')">Submit Photos</button>
    </div>
  </div>
  <div class="success-box" id="upload-success">
    <h2>✦ Photos received.</h2>
    <p style="color:var(--gray)">Thanks! Jeff will review everything and follow up with your numbers shortly.</p>
  </div>
</div>
<footer>© ${new Date().getFullYear()} TheExactMatch.com</footer>
<script>
const REQUIRED_SLOTS = ${JSON.stringify(SELL_PHOTO_REQUIRED_KEYS)};
const API_BASE = 'https://theexactmatch-dealer-api.jeffakrong26.workers.dev/api/public/sell';

function checkAllUploaded() {
  const allDone = REQUIRED_SLOTS.every(key => document.querySelectorAll('#thumbs-' + key + ' img').length > 0);
  document.getElementById('submit-photos-btn').disabled = !allDone;
}

async function uploadSlotPhoto(token, slot, input) {
  const files = Array.from(input.files || []);
  if (!files.length) return;
  const statusEl = document.getElementById('status-' + slot);
  const thumbsEl = document.getElementById('thumbs-' + slot);
  statusEl.textContent = 'Uploading…'; statusEl.style.color = 'var(--gray)';

  for (const file of files) {
    const fd = new FormData();
    fd.append('photo', file);
    try {
      const res = await fetch(API_BASE + '/' + token + '/photo/' + slot, { method: 'POST', body: fd });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.url) {
        const img = document.createElement('img');
        img.src = data.url; img.className = 'thumb';
        thumbsEl.appendChild(img);
      } else {
        statusEl.textContent = data.error || 'Upload failed.'; statusEl.style.color = '#9B2335';
        return;
      }
    } catch (e) {
      statusEl.textContent = 'Upload failed. Try again.'; statusEl.style.color = '#9B2335';
      return;
    }
  }
  statusEl.textContent = '✓ uploaded'; statusEl.style.color = 'var(--green)';
  input.value = '';
  checkAllUploaded();
}

async function submitPhotos(token) {
  const btn = document.getElementById('submit-photos-btn');
  btn.disabled = true; btn.textContent = 'Submitting…';
  try {
    const res = await fetch(API_BASE + '/' + token + '/complete', { method: 'POST' });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      document.getElementById('upload-wrap').style.display = 'none';
      document.getElementById('upload-success').style.display = 'block';
    } else {
      btn.disabled = false; btn.textContent = 'Submit Photos';
      alert(data.error || 'Could not submit. Please try again.');
    }
  } catch (e) {
    btn.disabled = false; btn.textContent = 'Submit Photos';
    alert('Could not submit. Please try again.');
  }
}

checkAllUploaded();
</script>
</body></html>`;
}

async function renderSellUploadPage(request, env, params) {
  const valuation = await env.DB.prepare(`
    SELECT vehicle_valuations.*, sell_my_car_leads.first_name,
      sell_my_car_leads.year AS lead_year, sell_my_car_leads.make AS lead_make,
      sell_my_car_leads.model AS lead_model, sell_my_car_leads.trim AS lead_trim
    FROM vehicle_valuations
    JOIN sell_my_car_leads ON sell_my_car_leads.id = vehicle_valuations.lead_id
    WHERE vehicle_valuations.token = ?
  `).bind(params.token).first();

  if (!valuation) return htmlResponse(sellNotFoundHtml(), 404);

  const photosBySlot = await fetchPhotosBySlot(env, valuation.id);

  return htmlResponse(sellUploadPageHtml(valuation, photosBySlot));
}

async function serveSellPhoto(env, params, method) {
  const key = `sell/${params.token}/${params.slot}/${params.filename}`;
  const object = method === 'HEAD' ? await env.PHOTOS.head(key) : await env.PHOTOS.get(key);
  if (!object) return new Response(method === 'HEAD' ? null : 'Not found', { status: 404 });
  return new Response(method === 'HEAD' ? null : object.body, {
    headers: { 'Content-Type': object.httpMetadata?.contentType || 'image/jpeg', 'Cache-Control': 'public, max-age=86400' },
  });
}

async function storeValuationPhoto(env, valuation, slot, file) {
  const slotDef = SELL_PHOTO_ALL_SLOTS.find(s => s.key === slot);
  if (!slotDef) return { error: 'Unknown photo slot.' };

  const { results: existing } = await env.DB.prepare(
    'SELECT id, url FROM valuation_photos WHERE valuation_id = ? AND slot = ?'
  ).bind(valuation.id, slot).all();

  if (slotDef.multi) {
    if (existing.length >= slotDef.maxFiles) {
      return { error: `You can upload up to ${slotDef.maxFiles} photos for this.` };
    }
  } else if (existing.length) {
    for (const row of existing) {
      const oldFilename = row.url.split('/').pop();
      await env.PHOTOS.delete(`sell/${valuation.token}/${slot}/${oldFilename}`).catch(() => {});
    }
    await env.DB.prepare('DELETE FROM valuation_photos WHERE valuation_id = ? AND slot = ?').bind(valuation.id, slot).run();
  }

  const ext = (file.type || 'image/jpeg').split('/')[1]?.replace('jpeg', 'jpg') || 'jpg';
  const filename = `${randomHex(8)}.${ext}`;
  const key = `sell/${valuation.token}/${slot}/${filename}`;
  await env.PHOTOS.put(key, file.stream(), { httpMetadata: { contentType: file.type || 'image/jpeg' } });

  const url = `https://theexactmatch.com/sell/photos/${valuation.token}/${slot}/${filename}`;
  await env.DB.prepare('INSERT INTO valuation_photos (valuation_id, slot, url) VALUES (?, ?, ?)').bind(valuation.id, slot, url).run();

  return { url };
}

async function uploadSellPhoto(request, env, params) {
  const valuation = await env.DB.prepare('SELECT id, token FROM vehicle_valuations WHERE token = ?').bind(params.token).first();
  if (!valuation) return json({ error: 'Upload link not found.' }, 404);

  const formData = await request.formData().catch(() => null);
  const file = formData?.get('photo');
  if (!file || typeof file === 'string') return json({ error: 'No photo file provided.' }, 400);

  const result = await storeValuationPhoto(env, valuation, params.slot, file);
  if (result.error) return json({ error: result.error }, 400);
  return json({ success: true, url: result.url });
}

async function adminUploadValuationPhoto(request, env, params) {
  const valuation = await env.DB.prepare('SELECT id, token, status FROM vehicle_valuations WHERE lead_id = ?').bind(+params.id).first();
  if (!valuation) return json({ error: 'No valuation found for this lead yet. It may still be processing — try again shortly.' }, 404);

  const formData = await request.formData().catch(() => null);
  const file = formData?.get('photo');
  if (!file || typeof file === 'string') return json({ error: 'No photo file provided.' }, 400);

  const result = await storeValuationPhoto(env, valuation, params.slot, file);
  if (result.error) return json({ error: result.error }, 400);

  if (valuation.status === 'pending_photos') {
    await env.DB.prepare(`UPDATE vehicle_valuations SET status = 'photos_received', photos_uploaded_at = COALESCE(photos_uploaded_at, datetime('now')) WHERE id = ?`).bind(valuation.id).run();
  }

  return json({ success: true, url: result.url });
}

function parseEditedPrice(val, fallback) {
  if (val === undefined || val === null || val === '') return fallback;
  const n = Math.round(Number(val));
  return Number.isNaN(n) ? fallback : n;
}

// Shared by "Save Changes" (adminSaveValuationEdits) and "Send Value to
// Customer" (adminSendValuationEmail) — editing values persists and
// regenerates the narrative either way; only whether the customer gets
// (re-)notified differs. Editing a record that's already been sent just
// updates it in place — re-notification is a deliberate separate action,
// not something this triggers automatically (Fix E, point 4).
async function saveValuationEdits(env, params, body, dealer) {
  const valuation = await env.DB.prepare(`
    SELECT vehicle_valuations.*,
      sell_my_car_leads.first_name, sell_my_car_leads.email,
      sell_my_car_leads.year AS lead_year, sell_my_car_leads.make AS lead_make,
      sell_my_car_leads.model AS lead_model, sell_my_car_leads.trim AS lead_trim
    FROM vehicle_valuations
    JOIN sell_my_car_leads ON sell_my_car_leads.id = vehicle_valuations.lead_id
    WHERE vehicle_valuations.lead_id = ?
  `).bind(+params.id).first();
  if (!valuation) return { error: json({ error: 'No valuation found for this lead yet.' }, 404) };

  const cash     = parseEditedPrice(body.cash_value, valuation.final_cash_value);
  const tradeIn  = parseEditedPrice(body.trade_in_value, valuation.final_trade_in_value);
  const private_ = parseEditedPrice(body.private_sale_value, valuation.final_private_sale_value);
  const retail   = parseEditedPrice(body.retail_value, valuation.final_retail_value);
  if (cash == null || tradeIn == null || private_ == null || retail == null) {
    return { error: json({ error: 'Please enter values for all four prices.' }, 400) };
  }

  const valuesChanged = cash !== valuation.final_cash_value || tradeIn !== valuation.final_trade_in_value
    || private_ !== valuation.final_private_sale_value || retail !== valuation.final_retail_value;

  let existingReasoning = {};
  try { existingReasoning = JSON.parse(valuation.valuation_reasoning || '{}'); } catch { existingReasoning = {}; }

  // body.reasoning is the manual-wording fallback (Fix E, point 2) — if the
  // admin hand-edited the narrative text, use that verbatim and skip the
  // Claude call entirely. Otherwise, if the numbers changed, regenerate so
  // the written explanation stays consistent with what's actually shown.
  let reasoning = existingReasoning;
  if (body.reasoning && typeof body.reasoning === 'object') {
    reasoning = { ...existingReasoning, ...body.reasoning };
  } else if (valuesChanged) {
    const vehicle = {
      year: valuation.decoded_year || valuation.lead_year || null,
      make: valuation.decoded_make || valuation.lead_make || null,
      model: valuation.decoded_model || valuation.lead_model || null,
      trim: valuation.decoded_trim || valuation.lead_trim || null,
    };
    let comps = []; try { comps = JSON.parse(valuation.marketcheck_comps || '[]'); } catch { comps = []; }
    let photoAssessment = null; try { photoAssessment = valuation.ai_condition_score ? JSON.parse(valuation.ai_condition_score) : null; } catch { photoAssessment = null; }
    const selfReported = {
      title_status: valuation.title_status || 'Clean',
      general_condition: valuation.general_condition,
      accident_history: valuation.accident_history,
      accident_notes: valuation.accident_notes,
      mechanical_status: valuation.mechanical_status,
      mechanical_notes: valuation.mechanical_notes,
    };
    const narrative = await generateValuationNarrative(env, {
      vehicle, mileage: valuation.mileage, comps, selfReported, photoAssessment,
      values: { cashValue: cash, tradeInValue: tradeIn, privateSaleValue: private_, retailValue: retail },
    });
    reasoning = { retail: narrative.retail_reasoning, cash: narrative.cash_reasoning, trade_in: narrative.trade_in_reasoning, private_sale: narrative.private_sale_reasoning };
  }

  const manuallyAdjusted = valuesChanged || (body.reasoning && typeof body.reasoning === 'object');

  await env.DB.prepare(`
    UPDATE vehicle_valuations SET
      final_retail_value = ?, final_cash_value = ?, final_trade_in_value = ?, final_private_sale_value = ?,
      valuation_reasoning = ?
      ${manuallyAdjusted ? ', manually_adjusted = 1, manually_adjusted_at = datetime(\'now\'), manually_adjusted_by = ?' : ''}
    WHERE id = ?
  `).bind(
    ...(manuallyAdjusted
      ? [retail, cash, tradeIn, private_, JSON.stringify(reasoning), dealer?.name || dealer?.email || 'admin', valuation.id]
      : [retail, cash, tradeIn, private_, JSON.stringify(reasoning), valuation.id])
  ).run();

  return { valuation, cash, tradeIn, private_, retail, reasoning };
}

async function adminSaveValuationEdits(request, env, params, dealer) {
  const body = await request.json().catch(() => ({}));
  const result = await saveValuationEdits(env, params, body, dealer);
  if (result.error) return result.error;
  return json({ success: true, cash_value: result.cash, trade_in_value: result.tradeIn, private_sale_value: result.private_, retail_value: result.retail, reasoning: result.reasoning });
}

async function adminSendValuationEmail(request, env, params, dealer) {
  const body = await request.json().catch(() => ({}));
  const result = await saveValuationEdits(env, params, body, dealer);
  if (result.error) return result.error;
  const { valuation, cash, tradeIn, private_ } = result;

  await env.DB.prepare(`
    UPDATE vehicle_valuations SET status = 'valued', customer_notified_at = datetime('now') WHERE id = ?
  `).bind(valuation.id).run();

  await sendSellCarValueRangeEmail(env, {
    first_name: valuation.first_name, email: valuation.email, token: valuation.token,
    low: Math.min(cash, tradeIn, private_),
    high: Math.max(cash, tradeIn, private_),
  });

  return json({ success: true });
}

async function completeSellPhotos(request, env, params, dealer, sessionToken, ctx) {
  const valuation = await env.DB.prepare(`
    SELECT vehicle_valuations.id,
      sell_my_car_leads.first_name, sell_my_car_leads.last_name,
      sell_my_car_leads.year AS lead_year, sell_my_car_leads.make AS lead_make, sell_my_car_leads.model AS lead_model,
      vehicle_valuations.decoded_year, vehicle_valuations.decoded_make, vehicle_valuations.decoded_model
    FROM vehicle_valuations
    JOIN sell_my_car_leads ON sell_my_car_leads.id = vehicle_valuations.lead_id
    WHERE vehicle_valuations.token = ?
  `).bind(params.token).first();
  if (!valuation) return json({ error: 'Upload link not found.' }, 404);

  const { results: photoRows } = await env.DB.prepare(
    'SELECT DISTINCT slot FROM valuation_photos WHERE valuation_id = ?'
  ).bind(valuation.id).all();
  const uploadedSlots = new Set(photoRows.map(r => r.slot));
  const missing = SELL_PHOTO_REQUIRED_KEYS.filter(key => !uploadedSlots.has(key));
  if (missing.length) {
    const labels = missing.map(k => SELL_PHOTO_SLOTS.find(s => s.key === k).label);
    return json({ error: `Please upload a photo for: ${labels.join(', ')}.` }, 400);
  }

  await env.DB.prepare(`UPDATE vehicle_valuations SET status = 'photos_received', photos_uploaded_at = datetime('now') WHERE id = ?`).bind(valuation.id).run();

  // Automated Claude vision re-valuation (processPhotoConfirmedValuation) is paused for
  // now — Anthropic's URL-based image fetch is currently failing account-wide, unrelated
  // to Cloudflare. Notify admin to review the uploaded photos manually instead.
  if (ctx) {
    const vehicleLabel = `${valuation.decoded_year || valuation.lead_year || ''} ${valuation.decoded_make || valuation.lead_make || ''} ${valuation.decoded_model || valuation.lead_model || ''}`.trim();
    ctx.waitUntil(sendBrevoEmail(env, {
      to: 'theexactmatch@gmail.com',
      subject: '📸 Photos received — ready for review',
      html: brandedEmailHtml(`
        <p><strong>${escapeHtml(valuation.first_name)} ${escapeHtml(valuation.last_name)}</strong> uploaded all their photos for the ${escapeHtml(vehicleLabel)}.</p>
        <p><a href="https://theexactmatch.com/Dealerportal.html">Review photos &amp; confirm values →</a></p>
      `),
    }).catch(err => console.error('photos-received admin email failed', params.token, err)));
  }

  return json({ success: true });
}

// ── Hosted seller report ──────────────────────────────────────────
function sellReportPendingHtml(valuation) {
  const message = valuation.status === 'pending_photos'
    ? `<p>We're still waiting on your photos. <a href="https://theexactmatch.com/sell/upload/${escapeHtml(valuation.token)}">Upload them here →</a></p>`
    : `<p>Got your photos! Jeff is reviewing everything now and will follow up with your numbers shortly.</p>`;

  return `<!DOCTYPE html><html><head><meta charset="UTF-8"/><title>Valuation In Progress — TheExactMatch</title>
<style>body{font-family:sans-serif;background:#F5F0E8;color:#0C1C33;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
.box{text-align:center;padding:3rem;max-width:480px}.box a{color:#C09A5B}</style></head><body>
<div class="box"><h1>Almost there</h1>${message}<p style="margin-top:1rem;font-size:.85rem;color:#4A5568">Questions? Text Jeff at (512) 650-9328.</p></div>
</body></html>`;
}

function sellReportPageHtml(valuation, photosBySlot) {
  const vehicleLabel = [
    valuation.decoded_year || valuation.lead_year, valuation.decoded_make || valuation.lead_make,
    valuation.decoded_model || valuation.lead_model, valuation.decoded_trim || valuation.lead_trim,
  ].filter(Boolean).join(' ');

  let comps = [];        try { comps = JSON.parse(valuation.marketcheck_comps || '[]'); } catch { comps = []; }
  let reasoning = {};     try { reasoning = JSON.parse(valuation.valuation_reasoning || '{}'); } catch { reasoning = {}; }

  const specRows = [
    valuation.vin && ['VIN', valuation.vin],
    valuation.mileage && ['Mileage', `${Number(valuation.mileage).toLocaleString()} mi`],
    (valuation.decoded_engine) && ['Engine', valuation.decoded_engine],
    (valuation.decoded_drivetrain) && ['Drivetrain', valuation.decoded_drivetrain],
    (valuation.decoded_body_type) && ['Body Type', valuation.decoded_body_type],
    valuation.title_status && ['Title Status', valuation.title_status],
    valuation.general_condition && ['Self-Reported Condition', valuation.general_condition],
    valuation.accident_history && ['Accident History', `${valuation.accident_history}${valuation.accident_notes ? ' — ' + valuation.accident_notes : ''}`],
    valuation.mechanical_status && ['Mechanical Status', `${valuation.mechanical_status}${valuation.mechanical_notes ? ' — ' + valuation.mechanical_notes : ''}`],
  ].filter(Boolean);

  const valueCard = (label, value, reason) => `
    <div class="value-card">
      <div class="value-label">${escapeHtml(label)}</div>
      <div class="value-amount">${value != null ? '$' + Number(value).toLocaleString() : '—'}</div>
      <div class="value-reasoning">${escapeHtml(reason || '')}</div>
    </div>`;

  const compsHtml = comps.length
    ? comps.map(c => `
      <div class="comp-row">
        <span>${escapeHtml(`${c.build?.year || ''} ${c.build?.make || ''} ${c.build?.model || ''} ${c.build?.trim || ''}`.trim())}</span>
        <span>${c.miles != null ? Number(c.miles).toLocaleString() + ' mi' : '—'}</span>
        <span>${c.price != null ? '$' + Number(c.price).toLocaleString() : '—'}</span>
        <span>${escapeHtml(c.dealer?.name || '')}${c.dealer?.city ? escapeHtml(` (${c.dealer.city}${c.dealer.state ? ', ' + c.dealer.state : ''})`) : ''}</span>
      </div>`).join('')
    : `<div class="comp-row"><span>No comparable active listings were found for this spec/mileage/region.</span></div>`;

  const slotLabel = (key) => (SELL_PHOTO_ALL_SLOTS.find(s => s.key === key) || {}).label || key;
  const photoKeys = Object.keys(photosBySlot).filter(k => photosBySlot[k]?.length);
  const photosHtml = photoKeys.length
    ? photoKeys.map(key => photosBySlot[key].map(url => `
        <div class="photo-tile">
          <img src="${escapeHtml(url)}" alt="${escapeHtml(slotLabel(key))}"/>
          <div class="photo-tile-label">${escapeHtml(slotLabel(key))}</div>
        </div>`).join('')).join('')
    : '';

  return `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>Your Vehicle Valuation — TheExactMatch</title>
<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:ital,wght@0,500;1,500&family=Jost:wght@300;400;500;600&display=swap" rel="stylesheet"/>
<style>
  *,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
  :root{--navy:#0C1C33;--navy2:#152a4a;--beige:#F5F0E8;--beige2:#EDE7D9;--gold:#C09A5B;--gold2:#D4B47A;--white:#fff;--gray:#4A5568;--border:#DDD8CC;--green:#1A4731}
  body{font-family:'Jost',sans-serif;background:var(--beige);color:var(--navy)}
  header{background:var(--navy);padding:3rem 2rem;text-align:center}
  .eyebrow{font-size:.68rem;font-weight:700;letter-spacing:.22em;text-transform:uppercase;color:var(--gold2);margin-bottom:.75rem}
  h1{font-family:'Playfair Display',serif;font-size:clamp(1.6rem,3vw,2.2rem);font-weight:500;color:var(--white)}
  h1 em{font-style:italic;color:var(--gold2)}
  .sub{color:rgba(255,255,255,.55);font-size:.9rem;margin-top:.75rem;font-weight:300}
  .wrap{max-width:1000px;margin:0 auto;padding:3rem 2rem;display:flex;flex-direction:column;gap:2.5rem}
  .card{background:var(--white);border:1px solid var(--border);border-radius:4px;padding:1.75rem}
  .section-title{font-size:.68rem;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--gold);margin-bottom:1rem}
  .spec-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:.75rem}
  .spec-row{display:flex;flex-direction:column;gap:.2rem}
  .spec-label{font-size:.68rem;color:var(--gray);text-transform:uppercase;letter-spacing:.05em}
  .spec-value{font-size:.9rem;color:var(--navy);font-weight:500}
  .value-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:1.25rem}
  .value-card{background:var(--beige);border:1px solid var(--border);border-radius:4px;padding:1.5rem;display:flex;flex-direction:column;gap:.6rem}
  .value-label{font-size:.7rem;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--gold)}
  .value-amount{font-family:'Playfair Display',serif;font-size:1.9rem;color:var(--navy)}
  .value-reasoning{font-size:.82rem;color:var(--gray);line-height:1.6}
  .footnote{font-size:.75rem;color:var(--gray);font-style:italic}
  .comp-row{display:grid;grid-template-columns:2fr 1fr 1fr 1.5fr;gap:1rem;font-size:.82rem;padding:.6rem 0;border-bottom:1px solid var(--border)}
  .comp-row:last-child{border-bottom:none}
  .photo-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:1rem}
  .photo-tile img{width:100%;height:130px;object-fit:cover;border-radius:3px;border:1px solid var(--border);display:block}
  .photo-tile-label{font-size:.7rem;color:var(--gray);margin-top:.4rem;text-align:center}
  .cta-wrap{text-align:center}
  .cta-btn{padding:1rem 2.5rem;background:var(--gold);color:var(--navy);border:none;border-radius:2px;font-family:'Jost',sans-serif;font-weight:700;font-size:.85rem;letter-spacing:.04em;cursor:pointer}
  .cta-btn:disabled{background:var(--green);color:var(--white);cursor:default}
  footer{text-align:center;padding:2rem;font-size:.72rem;color:var(--gray)}
</style>
</head>
<body>
<header>
  <div class="eyebrow">Your Vehicle Valuation</div>
  <h1>Hi ${escapeHtml(valuation.first_name)}, here's <em>your ${escapeHtml(vehicleLabel || 'vehicle')}.</em></h1>
  <div class="sub">Questions? Text Jeff at (512) 650-9328.</div>
</header>
<div class="wrap">
  <div class="card">
    <div class="section-title">Vehicle Summary</div>
    <div class="spec-grid">
      ${specRows.map(([label, value]) => `<div class="spec-row"><span class="spec-label">${escapeHtml(label)}</span><span class="spec-value">${escapeHtml(value)}</span></div>`).join('')}
    </div>
  </div>

  <div>
    <div class="value-grid">
      ${valueCard('Cash / Quick Sell', valuation.final_cash_value, reasoning.cash)}
      ${valueCard('Trade-In Value', valuation.final_trade_in_value, reasoning.trade_in)}
      ${valueCard('Private Sale (Est.)', valuation.final_private_sale_value, reasoning.private_sale)}
    </div>
    <p class="footnote" style="margin-top:1rem">Cash/Quick Sell and Trade-In reflect real dealer-partner offers. Private Sale is an estimate for listing it yourself (e.g. Facebook Marketplace) — not a guarantee, and it takes your own time and effort to realize. All figures are based on self-reported and photo-confirmed information, subject to revision.</p>
  </div>

  <div class="card">
    <div class="section-title">Comparable Listings</div>
    ${compsHtml}
  </div>

  ${photoKeys.length ? `
  <div class="card">
    <div class="section-title">Condition Photos</div>
    <div class="photo-grid">${photosHtml}</div>
  </div>` : ''}

  <div class="cta-wrap">
    <button class="cta-btn" id="ready-btn" ${valuation.ready_to_sell ? 'disabled' : ''} onclick="markReadyToSell('${valuation.token}')">
      ${valuation.ready_to_sell ? "✓ Jeff's on it — expect to hear from him soon" : "Ready to Sell? Let's Talk"}
    </button>
  </div>
</div>
<footer>© ${new Date().getFullYear()} TheExactMatch.com</footer>
<script>
async function markReadyToSell(token) {
  const btn = document.getElementById('ready-btn');
  if (btn.disabled) return;
  btn.disabled = true;
  btn.textContent = 'Sending…';
  try {
    const res = await fetch('https://theexactmatch-dealer-api.jeffakrong26.workers.dev/api/public/sell/' + token + '/ready', { method: 'POST' });
    if (res.ok) { btn.textContent = "✓ Jeff's on it — expect to hear from him soon"; }
    else { btn.disabled = false; btn.textContent = "Ready to Sell? Let's Talk"; }
  } catch (e) { btn.disabled = false; btn.textContent = "Ready to Sell? Let's Talk"; }
}
</script>
</body></html>`;
}

async function renderSellReportPage(request, env, params) {
  const valuation = await env.DB.prepare(`
    SELECT vehicle_valuations.*, sell_my_car_leads.first_name,
      sell_my_car_leads.year AS lead_year, sell_my_car_leads.make AS lead_make,
      sell_my_car_leads.model AS lead_model, sell_my_car_leads.trim AS lead_trim
    FROM vehicle_valuations
    JOIN sell_my_car_leads ON sell_my_car_leads.id = vehicle_valuations.lead_id
    WHERE vehicle_valuations.token = ?
  `).bind(params.token).first();

  if (!valuation) return htmlResponse(sellNotFoundHtml(), 404);
  if (valuation.status !== 'valued') return htmlResponse(sellReportPendingHtml(valuation));

  const photosBySlot = await fetchPhotosBySlot(env, valuation.id);

  return htmlResponse(sellReportPageHtml(valuation, photosBySlot));
}

async function publicMarkReadyToSell(request, env, params) {
  const valuation = await env.DB.prepare(`
    SELECT vehicle_valuations.id, vehicle_valuations.ready_to_sell,
      vehicle_valuations.final_retail_value, vehicle_valuations.final_cash_value, vehicle_valuations.final_trade_in_value, vehicle_valuations.final_private_sale_value,
      vehicle_valuations.low_confidence,
      sell_my_car_leads.first_name, sell_my_car_leads.last_name, sell_my_car_leads.email, sell_my_car_leads.phone,
      sell_my_car_leads.year AS lead_year, sell_my_car_leads.make AS lead_make, sell_my_car_leads.model AS lead_model,
      vehicle_valuations.decoded_year, vehicle_valuations.decoded_make, vehicle_valuations.decoded_model
    FROM vehicle_valuations
    JOIN sell_my_car_leads ON sell_my_car_leads.id = vehicle_valuations.lead_id
    WHERE vehicle_valuations.token = ?
  `).bind(params.token).first();
  if (!valuation) return json({ error: 'Valuation not found.' }, 404);

  if (!valuation.ready_to_sell) {
    await env.DB.prepare(`UPDATE vehicle_valuations SET ready_to_sell = 1, ready_to_sell_at = datetime('now') WHERE id = ?`).bind(valuation.id).run();

    const vehicleLabel = `${valuation.decoded_year || valuation.lead_year || ''} ${valuation.decoded_make || valuation.lead_make || ''} ${valuation.decoded_model || valuation.lead_model || ''}`.trim();

    await sendBrevoEmail(env, {
      to: 'theexactmatch@gmail.com',
      subject: '🚗 Seller ready to move forward',
      html: brandedEmailHtml(`
        <p><strong>${escapeHtml(valuation.first_name)} ${escapeHtml(valuation.last_name)}</strong> is ready to sell their ${escapeHtml(vehicleLabel)}.</p>
        ${valuation.low_confidence ? `<p style="color:#9B2335"><strong>⚠ Low confidence — eyeball this one before proceeding.</strong></p>` : ''}
        <p><strong>Values:</strong> Retail ${valuation.final_retail_value ? '$' + Number(valuation.final_retail_value).toLocaleString() : '—'} ·
          Cash ${valuation.final_cash_value ? '$' + Number(valuation.final_cash_value).toLocaleString() : '—'} ·
          Trade-In ${valuation.final_trade_in_value ? '$' + Number(valuation.final_trade_in_value).toLocaleString() : '—'} ·
          Private-Sale ${valuation.final_private_sale_value ? '$' + Number(valuation.final_private_sale_value).toLocaleString() : '—'}</p>
        <p><strong>Contact:</strong><br/>
        Email: <a href="mailto:${escapeHtml(valuation.email)}">${escapeHtml(valuation.email)}</a><br/>
        Phone: ${valuation.phone ? escapeHtml(valuation.phone) : 'not provided'}</p>
        <p><a href="https://theexactmatch.com/Dealerportal.html">View in dashboard →</a></p>
      `),
    });
  }

  return json({ success: true });
}

async function submitSellCarLead(request, env, params, dealer, token, ctx) {
  const body       = await request.json().catch(() => ({}));
  const first_name = (body.first_name || '').trim();
  const last_name  = (body.last_name || '').trim();
  const email      = (body.email || '').trim().toLowerCase();
  const phone      = (body.phone || '').trim();

  if (!first_name || !last_name || !email) return json({ error: 'Name and email are required.' }, 400);
  if (!EMAIL_RE.test(email)) return json({ error: 'Invalid email address.' }, 400);

  // Required — a value this significant to the valuation can't be left to
  // whatever gets parsed out of the free-text accident description. A
  // truly blank submission defaults to Clean; "Not Sure" is a distinct,
  // deliberately-selected value and must NOT be coerced to Clean.
  const title_status = (body.title_status || '').trim() || 'Clean';

  const year    = parseInt(String(body.year || '').replace(/[^0-9]/g, ''), 10) || null;
  const mileage = parseInt(String(body.mileage || '').replace(/[^0-9]/g, ''), 10) || null;
  const zip     = (body.zip || '').trim();
  const make    = (body.make || '').trim();
  const model   = (body.model || '').trim();
  const trim    = (body.trim || '').trim();
  const vin     = (body.vin || '').trim().toUpperCase() || null;
  const accident_history  = (body.accident_history || '').trim().toLowerCase() || 'none';
  const accident_notes    = (body.accident_notes || '').trim();
  const mechanical_status = (body.mechanical_status || '').trim();
  const mechanical_notes  = (body.mechanical_notes || '').trim();

  // Windshield/tire condition moved out of the main form (low-signal on
  // whether a dealer bids, high friction) — both columns stay, just filled
  // in later from the seller's reply to sendSellCarReceivedEmail rather
  // than collected here. photo_token is generated for every lead so the
  // optional quick-photos upload below (and its public serving route) never
  // has to key off the sequential id.
  const photo_token = randomHex(16);

  const result = await env.DB.prepare(`
    INSERT INTO sell_my_car_leads (
      first_name, last_name, email, phone, zip, year, make, model, trim, mileage, exterior_color, interior_color,
      title_status, remaining_balance, payoff_amount, condition, accidents, accidents_count, accidents_damage,
      mechanical_issues, mechanical_desc, warning_lights, windshield, tires, modifications, modifications_desc,
      keys, timeline, notes, photo_token
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).bind(
    first_name, last_name, email, phone, zip,
    year, make, model, trim,
    mileage, (body.exterior_color || '').trim(), (body.interior_color || '').trim(),
    title_status, body.remaining_balance || '', (body.payoff_amount || '').trim(), body.condition || '',
    body.accidents || '', (body.accidents_count || '').trim(), (body.accidents_damage || '').trim(),
    body.mechanical_issues || '', (body.mechanical_desc || '').trim(), body.warning_lights || '',
    '', '', body.modifications || '', (body.modifications_desc || '').trim(),
    body.keys || '', body.timeline || '', (body.notes || '').trim(),
    photo_token
  ).run();

  const leadId = result.meta.last_row_id;

  if (ctx) {
    // Same hard 30s ctx.waitUntil() ceiling risk as the Find My Car pipeline —
    // hand off to the queue instead of running the VIN decode + comps + Claude
    // valuation chain inline.
    const input = {
      vin, mileage, year, make, model, trim, zip,
      title_status,
      general_condition: body.condition || '',
      accident_history, accident_notes, mechanical_status, mechanical_notes,
    };
    ctx.waitUntil(enqueueJob(env, { type: 'sell_car_valuation', leadId, input }));

    if (make) {
      const demandTaxonomy = taxonomyLookup(make, model);
      ctx.waitUntil(env.DB.prepare(`
        INSERT INTO demand_signals (source, brand, model, body_style, size, tier, electrified)
        VALUES ('sell_my_car', ?, ?, ?, ?, ?, 'none')
      `).bind(make, model, demandTaxonomy?.body_style ?? null, demandTaxonomy?.size ?? null, demandTaxonomy?.tier ?? null).run()
        .catch(err => console.error('demand_signals insert failed', leadId, err)));
    }

    const currentVehicle = [year, make, model, trim].filter(Boolean).join(' ') || null;
    ctx.waitUntil(sendAdminLeadAlert(env,
      `New Sell My Car lead: ${first_name} ${last_name}`,
      brandedEmailHtml(`<p><strong>${escapeHtml(first_name)} ${escapeHtml(last_name)}</strong> wants to sell a ${escapeHtml(currentVehicle || 'vehicle')} (lead ${leadId}).</p>
      <p>Email: ${escapeHtml(email)}<br/>Phone: ${escapeHtml(phone || 'not given')}</p>
      <p><a href="https://crm.theexactmatch.com">Open CRM</a> · <a href="https://theexactmatch.com/Dealerportal.html">Open portal</a></p>`))
      .catch(err => console.error('admin sell lead alert failed', leadId, err)));
    ctx.waitUntil(notifyCrm(env, '/api/hooks/lead-created', {
      funnel_type: 'sell_my_car', source_lead_id: leadId,
      first_name, last_name, email, phone,
      current_vehicle: currentVehicle, vehicle_description: currentVehicle,
      trade_in: 0,
    }).catch(err => console.error('CRM lead-created hook failed', leadId, err)));
  }

  return json({ success: true, id: leadId, photo_token });
}

// ── Sell My Car: optional "quick photos" at signup ──────────────────
// Separate from the structured valuation_photos slot system (which still
// runs later via /sell/upload/:token) — this is just whatever 3-6 photos
// the seller happened to have handy, for a stronger first impression with
// dealers. Public and keyed by an unguessable per-lead token (not the
// sequential id) rather than requiring auth, same tradeoff the existing
// /sell/photos/:token/:slot/:filename route already makes for this category
// of data.
const QUICK_PHOTOS_MAX = 6;

async function uploadSellQuickPhotos(request, env, params) {
  const lead = await env.DB.prepare('SELECT id, quick_photos FROM sell_my_car_leads WHERE id = ? AND photo_token = ?')
    .bind(+params.id, params.token).first();
  if (!lead) return json({ error: 'Not found.' }, 404);

  const formData = await request.formData().catch(() => null);
  const files = formData?.getAll('photos').filter(f => typeof f !== 'string') || [];
  if (!files.length) return json({ error: 'No photo files provided.' }, 400);

  const existing = parseJsonArray(lead.quick_photos);
  const room = QUICK_PHOTOS_MAX - existing.length;
  if (room <= 0) return json({ error: `You can attach up to ${QUICK_PHOTOS_MAX} photos.` }, 400);

  const toUpload = files.slice(0, room);
  const urls = [];
  for (const file of toUpload) {
    const ext = (file.type || 'image/jpeg').split('/')[1]?.replace('jpeg', 'jpg') || 'jpg';
    const key = `sell-leads/${lead.id}/${randomHex(8)}.${ext}`;
    await env.PHOTOS.put(key, file.stream(), { httpMetadata: { contentType: file.type || 'image/jpeg' } });
    urls.push(`https://theexactmatch.com/sell/quick-photos/${params.token}/${key.split('/').pop()}`);
  }

  const updated = [...existing, ...urls];
  await env.DB.prepare('UPDATE sell_my_car_leads SET quick_photos = ? WHERE id = ?').bind(JSON.stringify(updated), lead.id).run();

  return json({ success: true, photos: updated });
}

async function serveSellQuickPhoto(env, params, method) {
  const lead = await env.DB.prepare('SELECT id FROM sell_my_car_leads WHERE photo_token = ?').bind(params.token).first();
  if (!lead) return new Response(method === 'HEAD' ? null : 'Not found', { status: 404 });
  const key = `sell-leads/${lead.id}/${params.filename}`;
  const object = method === 'HEAD' ? await env.PHOTOS.head(key) : await env.PHOTOS.get(key);
  if (!object) return new Response(method === 'HEAD' ? null : 'Not found', { status: 404 });
  return new Response(method === 'HEAD' ? null : object.body, {
    headers: { 'Content-Type': object.httpMetadata?.contentType || 'image/jpeg', 'Cache-Control': 'public, max-age=86400' },
  });
}

// ── Sell My Car: "Currently Sourcing Buyers For" preview block ──────
// No seller opt-in gate — admin decides what's published, same as any other
// admin-curated content on the site. The public read below still returns an
// explicit field allowlist (year/make/model/display_area only) so no
// seller-identifying data can leak even if new columns are added to
// sell_my_car_leads later.
async function adminUpdateSellLeadDetails(request, env, params) {
  const lead = await env.DB.prepare('SELECT id FROM sell_my_car_leads WHERE id = ?').bind(+params.id).first();
  if (!lead) return json({ error: 'Lead not found.' }, 404);
  const body = await request.json().catch(() => ({}));

  const sets = [];
  const values = [];

  if (body.windshield !== undefined) { sets.push('windshield = ?'); values.push(String(body.windshield).trim()); }
  if (body.tires !== undefined) { sets.push('tires = ?'); values.push(String(body.tires).trim()); }
  if (body.display_area !== undefined) { sets.push('display_area = ?'); values.push(String(body.display_area).trim()); }

  if (body.sourcing_status !== undefined) {
    const status = body.sourcing_status === 'published' ? 'published' : 'draft';
    sets.push('sourcing_status = ?'); values.push(status);
  }

  if (!sets.length) return json({ success: true });
  values.push(lead.id);
  await env.DB.prepare(`UPDATE sell_my_car_leads SET ${sets.join(', ')} WHERE id = ?`).bind(...values).run();
  return json({ success: true });
}

async function publicSourcingBuyers(request, env) {
  const { results } = await env.DB.prepare(
    "SELECT year, make, model, display_area FROM sell_my_car_leads WHERE sourcing_status = 'published' ORDER BY created_at DESC LIMIT 12"
  ).all();
  return json({ vehicles: results });
}

async function submitContactMessage(request, env, params, dealer, token, ctx) {
  const body       = await request.json().catch(() => ({}));
  const first_name = (body.first_name || '').trim();
  const last_name  = (body.last_name || '').trim();
  const email      = (body.email || '').trim().toLowerCase();
  const phone      = (body.phone || '').trim();
  const topic      = body.topic || '';
  const message    = (body.message || '').trim();

  if (!first_name || !last_name || !email || !message) return json({ error: 'Name, email, and message are required.' }, 400);
  if (!EMAIL_RE.test(email)) return json({ error: 'Invalid email address.' }, 400);

  await env.DB.prepare(
    `INSERT INTO contact_messages (first_name, last_name, email, phone, topic, message) VALUES (?, ?, ?, ?, ?, ?)`
  ).bind(first_name, last_name, email, phone, topic, message).run();

  // Notify the admin inbox the moment a message lands — contact messages
  // used to sit silently in D1 until someone opened the portal.
  if (ctx) ctx.waitUntil(notifyCrm(env, '/api/hooks/lead-created', {
    funnel_type: 'contact', first_name, last_name, email, phone,
  }).catch(err => console.error('CRM contact hook failed', err)));
  await sendAdminLeadAlert(env, {
    subject: `New website message from ${first_name} ${last_name}`,
    html: brandedEmailHtml(`
      <p><strong>From:</strong> ${escapeHtml(first_name)} ${escapeHtml(last_name)} &lt;${escapeHtml(email)}&gt;</p>
      ${phone ? `<p><strong>Phone:</strong> ${escapeHtml(phone)}</p>` : ''}
      ${topic ? `<p><strong>Topic:</strong> ${escapeHtml(topic)}</p>` : ''}
      <p><strong>Message:</strong></p>
      <p>${escapeHtml(message).replace(/\n/g, '<br>')}</p>
      <p><a href="https://theexactmatch.com/Dealerportal.html">Open the dealer portal</a> to reply or mark it read.</p>
    `),
  });

  return json({ success: true });
}

async function submitReferral(request, env, params, dealer, token, ctx) {
  const body = await request.json().catch(() => ({}));

  // Honeypot: browser autofill can fill this hidden field for real people,
  // and silently discarding lost a real referral (Dec 29, 2026). Never
  // discard: save it flagged for review and alert like any other lead.
  const honeypotFilled = !!String(body.company_website || '').trim();

  const first_name = (body.first_name || '').trim();
  const last_name  = (body.last_name || '').trim();
  const email      = (body.email || '').trim().toLowerCase();

  if (!first_name || !last_name || !email) return json({ error: 'First name, last name, and email are required.' }, 400);
  if (!EMAIL_RE.test(email)) return json({ error: 'Invalid email address.' }, 400);

  const toIntOrNull = v => { const n = parseInt(v, 10); return Number.isFinite(n) ? n : null; };

  const referralResult = await env.DB.prepare(`
    INSERT INTO referral_leads (
      first_name, last_name, email, phone, zip, referred_by,
      preferred_make, preferred_model, year_min, year_max, budget_min, budget_max,
      timeline, anything_else, status
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).bind(
    first_name, last_name, email,
    (body.phone || '').trim(), (body.zip || '').trim(), (body.referred_by || '').trim(),
    (body.preferred_make || '').trim(), (body.preferred_model || '').trim(),
    toIntOrNull(body.year_min), toIntOrNull(body.year_max),
    toIntOrNull(body.budget_min), toIntOrNull(body.budget_max),
    body.timeline || '', (body.anything_else || '').trim(),
    honeypotFilled ? 'honeypot_review' : 'new',
  ).run();
  const referralId = referralResult.meta.last_row_id;

  const alert = sendAdminLeadAlert(env,
    `New referral lead: ${first_name} ${last_name}${honeypotFilled ? ' (honeypot filled, review)' : ''}`,
    brandedEmailHtml(`<p><strong>${escapeHtml(first_name)} ${escapeHtml(last_name)}</strong> was referred${body.referred_by ? ' by ' + escapeHtml(body.referred_by) : ''} (referral ${referralId}).</p>
    <p>Email: ${escapeHtml(email)}<br/>Phone: ${escapeHtml((body.phone || '').trim() || 'not given')}<br/>
    Looking for: ${escapeHtml([body.preferred_make, body.preferred_model].filter(Boolean).join(' ') || 'not specified')}<br/>
    Budget: $${escapeHtml(String(body.budget_min || '?'))} to $${escapeHtml(String(body.budget_max || '?'))} · Timeline: ${escapeHtml(body.timeline || 'not given')}</p>
    ${honeypotFilled ? '<p><strong>Honeypot field was filled. Saved anyway, verify this is a real person before outreach.</strong></p>' : ''}
    <p><a href="https://crm.theexactmatch.com">Open CRM</a> · <a href="https://theexactmatch.com/Dealerportal.html">Open portal</a></p>`));
  const hook = notifyCrm(env, '/api/hooks/lead-created', {
    funnel_type: 'referral', source_lead_id: referralId, first_name, last_name, email,
    phone: (body.phone || '').trim(),
  }).catch(err => console.error('CRM referral hook failed', referralId, err));
  if (ctx) { ctx.waitUntil(alert); ctx.waitUntil(hook); } else { await alert; await hook; }

  return json({ success: true, id: referralId });
}

async function adminDealers(request, env) {
  const { results } = await env.DB.prepare(`
    SELECT dealers.id, dealers.name, dealers.dealership_name, dealers.email, dealers.role, dealers.status, dealers.created_at,
      dealers.zip, dealers.market, dealers.zone, dealers.rating, dealers.autodev_dealer_id, dealers.dealership_type,
      dealers.default_submission_visibility,
      EXISTS(SELECT 1 FROM admin_seen_items WHERE section = 'dealers' AND item_id = dealers.id) as seen
    FROM dealers WHERE role != 'admin' ORDER BY created_at DESC
  `).all();
  return json({ dealers: results.map(d => ({ ...d, seen: !!d.seen })) });
}

// ── Notification badges ──────────────────────────────────────────
// iOS-style unread counts per dashboard section — but "read" is per ITEM,
// marked only when admin actually reviews/approves/expands that specific
// item, never just from opening the tab (opening a tab must not be able to
// hide a submission that was never actually looked at).
const NOTIFICATION_SECTION_TABLES = {
  newsletter: 'inventory_submissions',
  find_car:   'find_car_reports',
  sell_car:   'sell_my_car_leads',
  messages:   'contact_messages',
  dealers:    'dealers',
};
const NOTIFICATION_SECTIONS = Object.keys(NOTIFICATION_SECTION_TABLES);

async function adminNotificationCounts(request, env) {
  const counts = {};
  for (const section of NOTIFICATION_SECTIONS) {
    const table = NOTIFICATION_SECTION_TABLES[section];
    const dealerFilter = section === 'dealers' ? `role != 'admin' AND ` : '';
    const row = await env.DB.prepare(`
      SELECT COUNT(*) as c FROM ${table} t
      WHERE ${dealerFilter}NOT EXISTS (SELECT 1 FROM admin_seen_items WHERE section = ? AND item_id = t.id)
    `).bind(section).first();
    counts[section] = row.c;
  }
  // Deal Reviews badge = reviews still waiting on a team member (a pending
  // review needs action until it's sent or rejected, seen or not).
  const pendingReviews = await env.DB.prepare(`SELECT COUNT(*) as c FROM deal_reviews WHERE status = 'pending'`).first().catch(() => null);
  counts.deal_reviews = pendingReviews?.c || 0;
  return json({ counts });
}

async function adminMarkItemSeen(request, env, params) {
  if (!NOTIFICATION_SECTIONS.includes(params.section)) return json({ error: 'Unknown section.' }, 400);
  const itemId = +params.itemId;
  if (!itemId) return json({ error: 'Invalid item id.' }, 400);
  await env.DB.prepare(`
    INSERT INTO admin_seen_items (section, item_id) VALUES (?, ?)
    ON CONFLICT(section, item_id) DO NOTHING
  `).bind(params.section, itemId).run();
  return json({ success: true });
}

// ── Dealer invites ────────────────────────────────────────────────
async function adminGenerateInvite(request, env) {
  const token = randomHex(24);
  await env.DB.prepare(
    `INSERT INTO dealer_invites (token, status, expires_at) VALUES (?, 'pending', datetime('now', '+72 hours'))`
  ).bind(token).run();
  return json({ success: true, token });
}

async function adminListInvites(request, env) {
  const { results } = await env.DB.prepare(
    `SELECT id, token, created_at, expires_at, (expires_at < datetime('now')) as expired
     FROM dealer_invites WHERE status = 'pending' ORDER BY created_at DESC`
  ).all();
  return json({ invites: results });
}

async function adminDeleteInvite(request, env, params) {
  await env.DB.prepare('DELETE FROM dealer_invites WHERE id = ?').bind(+params.id).run();
  return json({ success: true });
}

async function validateInvite(request, env, params) {
  const invite = await env.DB.prepare(
    `SELECT id, status, (expires_at < datetime('now')) as expired FROM dealer_invites WHERE token = ?`
  ).bind(params.token).first();
  if (!invite) return json({ valid: false, error: 'Invalid invite link.' });
  if (invite.status !== 'pending') return json({ valid: false, error: 'This invite has already been used.' });
  if (invite.expired) return json({ valid: false, error: 'This invite link has expired. Ask Jeff for a new one.' });
  return json({ valid: true });
}

async function dealerSignup(request, env, params, dealer, token2, ctx) {
  const body = await request.json().catch(() => ({}));
  const token           = (body.token || '').trim();
  const first_name      = (body.first_name || '').trim();
  const last_name       = (body.last_name || '').trim();
  const dealership_name = (body.dealership_name || '').trim();
  const email           = (body.email || '').trim().toLowerCase();
  const password        = body.password || '';

  if (!token) return json({ error: 'Missing invite token.' }, 400);
  if (!first_name || !last_name || !dealership_name || !email || !password || !body.dealership_website) {
    return json({ error: 'All fields are required.' }, 400);
  }
  if (!EMAIL_RE.test(email)) return json({ error: 'Invalid email address.' }, 400);
  if (password.length < 8) return json({ error: 'Password must be at least 8 characters.' }, 400);

  const { url: dealership_website, error: websiteError } = normalizeWebsiteUrl(body.dealership_website);
  if (websiteError) return json({ error: websiteError }, 400);

  const invite = await env.DB.prepare(
    `SELECT id, status, (expires_at < datetime('now')) as expired FROM dealer_invites WHERE token = ?`
  ).bind(token).first();
  if (!invite) return json({ error: 'Invalid invite link.' }, 400);
  if (invite.status !== 'pending') return json({ error: 'This invite has already been used.' }, 400);
  if (invite.expired) return json({ error: 'This invite link has expired. Ask Jeff for a new one.' }, 400);

  const existing = await env.DB.prepare('SELECT id FROM dealers WHERE email = ?').bind(email).first();
  if (existing) return json({ error: 'An account with this email already exists.' }, 409);

  const salt = randomHex(16);
  const hash = await hashPassword(password, salt);
  const name = `${first_name} ${last_name}`;

  const result = await env.DB.prepare(
    `INSERT INTO dealers (name, dealership_name, dealership_website, email, password_hash, password_salt, role, status)
     VALUES (?, ?, ?, ?, ?, ?, 'dealer', 'active')`
  ).bind(name, dealership_name, dealership_website, email, hash, salt).run();

  const dealerId = result.meta.last_row_id;

  await env.DB.prepare(
    `UPDATE dealer_invites SET status = 'used', used_at = datetime('now'), dealer_id = ? WHERE id = ?`
  ).bind(dealerId, invite.id).run();

  const sessionToken = randomHex(32);
  await env.DB.prepare(
    `INSERT INTO dealer_sessions (id, dealer_id, expires_at) VALUES (?, ?, datetime('now', '+30 days'))`
  ).bind(sessionToken, dealerId).run();

  // Gated behind DEALER_WELCOME_EMAIL_ENABLED. Sent 30 minutes after signup via the job
  // queue rather than immediately, so a dealer isn't mid-onboarding-form when it lands.
  if (env.DEALER_WELCOME_EMAIL_ENABLED === 'true' && ctx) {
    ctx.waitUntil(enqueueJob(env, { type: 'dealer_welcome_email', to: email, firstName: first_name }, { delaySeconds: 1800 }));
  }

  return json({
    token: sessionToken,
    dealer: { id: dealerId, name, dealership_name, dealership_website, email, role: 'dealer' },
  });
}

async function adminUpdateDealer(request, env, params) {
  const body = await request.json().catch(() => ({}));
  const sets = [];
  const values = [];

  if ('status' in body) {
    if (!VALID_DEALER_STATUSES.includes(body.status)) return json({ error: 'Invalid status.' }, 400);
    sets.push('status = ?'); values.push(body.status);
  }
  if ('autodev_dealer_id' in body) {
    sets.push('autodev_dealer_id = ?'); values.push(body.autodev_dealer_id || null);
  }
  if ('zip' in body) { sets.push('zip = ?'); values.push((body.zip || '').trim() || null); }
  if ('market' in body) { sets.push('market = ?'); values.push((body.market || '').trim() || null); }
  if ('zone' in body) { sets.push('zone = ?'); values.push((body.zone || '').trim() || null); }
  if ('rating' in body) {
    const rating = +body.rating;
    if (!Number.isFinite(rating)) return json({ error: 'Invalid rating.' }, 400);
    sets.push('rating = ?'); values.push(rating);
  }
  // Partner-network fields (departure handling, Section 13) — same table,
  // same edit endpoint, since dealers ARE partners.
  if ('departure_flag' in body) {
    sets.push('departure_flag = ?'); values.push(body.departure_flag ? 1 : 0);
  }
  if ('replacement_referral' in body) {
    sets.push('replacement_referral = ?'); values.push(body.replacement_referral || null);
  }
  // Which pool a dealer's submissions default into — 'highlights' (public
  // newsletter candidate, today's only behavior) unless set otherwise. Only
  // Max Motors uses 'private' today; exposed generally in case another
  // wholesale-style dealer relationship comes up later.
  if ('default_submission_visibility' in body) {
    const value = body.default_submission_visibility || null;
    if (value !== null && !VALID_SUBMISSION_VISIBILITY.includes(value)) {
      return json({ error: 'Invalid default_submission_visibility.' }, 400);
    }
    sets.push('default_submission_visibility = ?'); values.push(value);
  }
  if (!sets.length) return json({ error: 'Nothing to update.' }, 400);

  values.push(+params.id);
  await env.DB.prepare(`UPDATE dealers SET ${sets.join(', ')} WHERE id = ?`).bind(...values).run();
  return json({ success: true });
}

// Manually (re-)sends the "Dealer Welcome" Brevo template to an existing
// dealer — the automatic send only fires once, 30 minutes after invite
// signup. Unlike sendBrevoTemplateEmail (used by the queue consumer, which
// deliberately swallows errors so a bad send never breaks the pipeline),
// this reports the real Brevo response back to the admin, since a manual
// send should surface whether it actually worked.
async function adminSendDealerWelcomeEmail(request, env, params) {
  const dealer = await env.DB.prepare('SELECT id, name, email FROM dealers WHERE id = ?').bind(+params.id).first();
  if (!dealer) return json({ error: 'Dealer not found.' }, 404);

  const firstName = (dealer.name || '').trim().split(/\s+/)[0] || dealer.name;
  const res = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'api-key': env.BREVO_API_KEY },
    body: JSON.stringify({
      to: [{ email: dealer.email }],
      templateId: DEALER_WELCOME_TEMPLATE_ID,
      params: { FIRSTNAME: firstName },
    }),
  });

  if (!res.ok) {
    const body = await res.text().catch(() => '');
    return json({ error: `Brevo rejected the send (HTTP ${res.status}).`, detail: body }, 502);
  }

  return json({ success: true, sent_to: dealer.email });
}

// Auto.dev has no exact dealerId filter, only a name filter — and dealer
// names aren't unique (confirmed live: two unrelated dealers both named
// "Audi North Austin"). This searches by the partner's registered
// dealership_name and groups results by the dealerId Auto.dev actually
// returns, so an admin can visually confirm the right one (by city/state/
// sample listings) before saving it via PATCH /api/admin/dealers/:id.
async function adminAutodevDealerLookup(request, env, params) {
  const url = new URL(request.url);
  const dealer = await env.DB.prepare('SELECT id, dealership_name FROM dealers WHERE id = ?').bind(+params.id).first();
  if (!dealer) return json({ error: 'Dealer not found.' }, 404);

  const zip = url.searchParams.get('zip') || '';
  const distance = url.searchParams.get('distance') || '50';
  // No ?select= — retailListing.dealerId silently returns null under
  // select regardless of field path (confirmed live), and that's the one
  // field this lookup exists to get right.
  const { ok, status, data } = await autodevFetch(env, '/listings', {
    'retailListing.dealer': dealer.dealership_name,
    zip: zip || undefined,
    distance: zip ? distance : undefined,
    limit: 50,
  }, {});

  if (!ok) return json({ error: `Auto.dev search failed (HTTP ${status}).` }, 502);

  const byId = new Map();
  for (const raw of data?.data || []) {
    const v = raw.vehicle || {};
    const r = raw.retailListing || {};
    const id = r.dealerId;
    if (!id) continue;
    if (!byId.has(id)) {
      byId.set(id, {
        autodev_dealer_id: id,
        dealer_name: r.dealer || null,
        city: r.city || null,
        state: r.state || null,
        zip: r.zip || null,
        sample_makes: new Set(),
        listing_count: 0,
      });
    }
    const entry = byId.get(id);
    entry.listing_count++;
    if (v.make) entry.sample_makes.add(v.make);
  }

  const candidates = [...byId.values()].map(e => ({ ...e, sample_makes: [...e.sample_makes] }));
  return json({ searched_name: dealer.dealership_name, candidates });
}

// ── Vehicle report admin actions ──────────────────────────────────
async function adminListReports(request, env) {
  const { results } = await env.DB.prepare(`
    SELECT find_car_reports.*, find_car_leads.first_name, find_car_leads.last_name, find_car_leads.email,
      (SELECT COUNT(*) FROM report_vehicles WHERE report_vehicles.report_id = find_car_reports.id AND report_vehicles.interested = 1) as interested_count
    FROM find_car_reports JOIN find_car_leads ON find_car_leads.id = find_car_reports.find_lead_id
    ORDER BY find_car_reports.created_at DESC
  `).all();
  return json({ reports: results });
}

async function adminGetReport(request, env, params) {
  const report = await env.DB.prepare(`
    SELECT find_car_reports.*, find_car_leads.first_name, find_car_leads.last_name, find_car_leads.email
    FROM find_car_reports JOIN find_car_leads ON find_car_leads.id = find_car_reports.find_lead_id
    WHERE find_car_reports.report_code = ?
  `).bind(params.code).first();
  if (!report) return json({ error: 'Report not found.' }, 404);

  const { results: vehicles } = await env.DB.prepare(
    `SELECT * FROM report_vehicles WHERE report_id = ? ORDER BY position`
  ).bind(report.id).all();

  // Full lead row (not just name/email above) so the Regenerate modal can
  // pre-fill every search-criteria field for editing before rerunning.
  const lead = await env.DB.prepare('SELECT * FROM find_car_leads WHERE id = ?').bind(report.find_lead_id).first();

  return json({ report, vehicles, lead });
}

const REPORT_VEHICLE_EDITABLE_FIELDS = [
  'year', 'make', 'model', 'trim', 'rationale', 'price', 'mileage', 'dealer_name', 'dealer_city', 'dealer_state',
  'engine', 'transmission', 'drivetrain', 'city_mpg', 'highway_mpg', 'exterior_color', 'exterior_color_options',
  'safety_rating', 'cargo_space', 'seating_capacity', 'warranty', 'notable_features',
  'source', 'verified', 'vin', 'vdp_url',
];

async function adminUpdateReportVehicle(request, env, params) {
  const body = await request.json().catch(() => ({}));
  const report = await env.DB.prepare('SELECT id FROM find_car_reports WHERE report_code = ?').bind(params.code).first();
  if (!report) return json({ error: 'Report not found.' }, 404);

  const sets = [];
  const values = [];
  for (const field of REPORT_VEHICLE_EDITABLE_FIELDS) {
    if (field in body) { sets.push(`${field} = ?`); values.push(body[field]); }
  }
  if (!sets.length) return json({ error: 'No editable fields provided.' }, 400);

  values.push(report.id, +params.position);
  await env.DB.prepare(`UPDATE report_vehicles SET ${sets.join(', ')} WHERE report_id = ? AND position = ?`).bind(...values).run();
  return json({ success: true });
}

// Manual White Glove quote entry for hard-to-find vehicles — the only case
// computeWhiteGloveFee() can't price on its own (see its comment: the
// hard-to-find fee is 5% of the client's budget, capped at $7,000 and never
// more than the gap between budget and purchase price, and neither the
// budget nor the negotiated price exists at request time). Deliberately its
// own endpoint rather than one more field on
// REPORT_VEHICLE_EDITABLE_FIELDS/adminUpdateReportVehicle — that PATCH is
// a raw passthrough with no validation, and the $7,000 cap given on
// /white-glove has to actually be enforced somewhere, not just asserted in
// marketing copy. `fee: null` clears a previously entered quote.
async function adminSetWhiteGloveFee(request, env, params) {
  const body = await request.json().catch(() => ({}));
  if (!('fee' in body)) return json({ error: 'fee is required.' }, 400);

  let fee = body.fee;
  if (fee !== null) {
    fee = Number(fee);
    if (!Number.isInteger(fee) || fee <= 0) {
      return json({ error: 'fee must be a whole-dollar amount greater than $0, or null to clear it.' }, 400);
    }
    if (fee > 7000) {
      return json({ error: 'White Glove fee cannot exceed $7,000.' }, 400);
    }
  }

  const report = await env.DB.prepare('SELECT id FROM find_car_reports WHERE report_code = ?').bind(params.code).first();
  if (!report) return json({ error: 'Report not found.' }, 404);

  const result = await env.DB.prepare(
    'UPDATE report_vehicles SET white_glove_fee = ? WHERE report_id = ? AND position = ?'
  ).bind(fee, report.id, +params.position).run();
  if (!result.meta.changes) return json({ error: 'Vehicle not found.' }, 404);

  return json({ success: true, fee });
}

// report_vehicles cascades off find_car_reports, and partner_leads/partner_fees
// cascade off report_vehicles in turn (same cascade adminRegenerateReport
// already relies on) — deleting a report can take an in-flight partner deal
// with it, so this is a real delete, not a soft one.
async function adminDeleteReport(request, env, params) {
  const report = await env.DB.prepare('SELECT id FROM find_car_reports WHERE report_code = ?').bind(params.code).first();
  if (!report) return json({ error: 'Report not found.' }, 404);
  await env.DB.prepare('DELETE FROM find_car_reports WHERE id = ?').bind(report.id).run();
  return json({ success: true });
}

async function adminApproveReport(request, env, params, dealer, token, ctx) {
  const report = await env.DB.prepare(`
    SELECT find_car_reports.*, find_car_leads.first_name, find_car_leads.email
    FROM find_car_reports JOIN find_car_leads ON find_car_leads.id = find_car_reports.find_lead_id
    WHERE find_car_reports.report_code = ?
  `).bind(params.code).first();
  if (!report) return json({ error: 'Report not found.' }, 404);
  if (report.status === 'approved') return json({ error: 'Report already approved.' }, 400);

  await env.DB.prepare(`UPDATE find_car_reports SET status = 'approved', approved_at = datetime('now') WHERE id = ?`).bind(report.id).run();

  // Vehicle count varies now (manual-consult and from-link reports are
  // routinely 1, not the automated pipeline's fixed 3) — same singular/plural
  // split the public report page itself uses (see reportPageHtml's `multi`).
  const { count: vehicleCount } = await env.DB.prepare(
    'SELECT COUNT(*) as count FROM report_vehicles WHERE report_id = ?'
  ).bind(report.id).first();
  const multi = vehicleCount > 1;

  await sendBrevoEmail(env, {
    to: report.email,
    subject: multi ? `Your ${vehicleCount} matched vehicles are ready` : 'Your matched vehicle is ready',
    html: `<p>Hi ${escapeHtml(report.first_name)},</p><p>Your ${multi ? 'curated vehicle options are' : 'vehicle match is'} ready to view:</p>
           <p><a href="https://theexactmatch.com/reports/${escapeHtml(report.report_code)}">View ${multi ? 'your matches' : 'your match'} →</a></p>
           <p>Questions? Text Jeff directly at (512) 650-9328.</p>`,
  });

  if (ctx) {
    ctx.waitUntil(notifyCrm(env, '/api/hooks/log-touch', {
      funnel_type: 'find_my_car', source_lead_id: report.find_lead_id, type: 'report_email', advance_stage: 'report_sent',
    }).catch(err => console.error('CRM log-touch hook failed', report.id, err)));
  }

  return json({ success: true });
}

// Re-runs sourcing for a lead — either because a report failed to find real
// listings (e.g. an Auto.dev outage left every position "sourcing_in_progress")
// or because the client didn't like the 3 options and the underlying search
// criteria itself needs to change first (wrong model, mileage cap too tight,
// budget off). The admin UI's Regenerate modal always sends the full
// editable-fields set (unchanged fields included) since it's pre-filled from
// the current lead row, so this just applies whatever it receives rather
// than distinguishing "changed" from "resubmitted as-is". Deletes this
// report_code and its vehicles first so the old attempt doesn't sit in the
// admin queue alongside the fresh one — the new report gets its own
// report_code. Not gated on report status: an admin using this deliberately
// should be trusted the same as any other admin action in this file.
const LEAD_REGENERATE_EDITABLE_FIELDS = [
  'vehicle_type', 'size_preference', 'condition', 'budget_min', 'budget_max',
  'priorities', 'preferred_make', 'preferred_model', 'considering',
  'specific_needs', 'anything_else',
];
const LEAD_REGENERATE_INT_FIELDS = ['max_mileage', 'year_min', 'year_max'];

async function adminRegenerateReport(request, env, params) {
  const report = await env.DB.prepare('SELECT id, find_lead_id FROM find_car_reports WHERE report_code = ?').bind(params.code).first();
  if (!report) return json({ error: 'Report not found.' }, 404);

  const body = await request.json().catch(() => ({}));
  const fieldUpdates = {};
  for (const f of LEAD_REGENERATE_EDITABLE_FIELDS) {
    if (body[f] !== undefined) fieldUpdates[f] = (body[f] ?? '').toString().trim();
  }
  for (const f of LEAD_REGENERATE_INT_FIELDS) {
    if (body[f] === undefined) continue;
    const n = parseInt(body[f], 10);
    fieldUpdates[f] = Number.isFinite(n) ? n : null;
  }
  if (body.undecided !== undefined) fieldUpdates.undecided = body.undecided ? 1 : 0;

  const updateKeys = Object.keys(fieldUpdates);
  if (updateKeys.length) {
    await env.DB.prepare(`UPDATE find_car_leads SET ${updateKeys.map(f => `${f} = ?`).join(', ')} WHERE id = ?`)
      .bind(...updateKeys.map(f => fieldUpdates[f]), report.find_lead_id).run();
  }

  await env.DB.prepare('DELETE FROM report_vehicles WHERE report_id = ?').bind(report.id).run();
  await env.DB.prepare('DELETE FROM find_car_reports WHERE id = ?').bind(report.id).run();

  await generateReportForLead(env, report.find_lead_id);

  const fresh = await env.DB.prepare('SELECT report_code, status FROM find_car_reports WHERE find_lead_id = ? ORDER BY id DESC LIMIT 1').bind(report.find_lead_id).first();
  return json({ success: true, report: fresh });
}

// ── Public hosted report page + client interest ───────────────────
async function adminUploadReportVehiclePhoto(request, env, params) {
  const report = await env.DB.prepare('SELECT id FROM find_car_reports WHERE report_code = ?').bind(params.code).first();
  if (!report) return json({ error: 'Report not found.' }, 404);

  const formData = await request.formData().catch(() => null);
  const file = formData?.get('photo');
  if (!file || typeof file === 'string') return json({ error: 'No photo file provided.' }, 400);

  const key = `reports/${params.code}/${params.position}`;
  await env.PHOTOS.put(key, file.stream(), { httpMetadata: { contentType: file.type || 'image/jpeg' } });

  const photoUrl = `https://theexactmatch.com/reports/photos/${params.code}/${params.position}`;
  await env.DB.prepare('UPDATE report_vehicles SET photo_url = ? WHERE report_id = ? AND position = ?')
    .bind(photoUrl, report.id, +params.position).run();

  return json({ success: true, photo_url: photoUrl });
}

async function servePhoto(env, params, method) {
  const key = `reports/${params.code}/${params.position}`;
  const object = method === 'HEAD' ? await env.PHOTOS.head(key) : await env.PHOTOS.get(key);
  if (!object) return new Response(method === 'HEAD' ? null : 'Not found', { status: 404 });
  return new Response(method === 'HEAD' ? null : object.body, {
    headers: { 'Content-Type': object.httpMetadata?.contentType || 'image/jpeg', 'Cache-Control': 'public, max-age=86400' },
  });
}

function sendInterestConfirmationEmail(env, details, deepDiveUrl) {
  const html = brandedEmailHtml(`
    <p>Hey ${escapeHtml(details.first_name)},</p>
    <p>Got it — we've noted your interest in the ${escapeHtml(details.year)} ${escapeHtml(details.make)} ${escapeHtml(details.model)} ${escapeHtml(details.trim)}. Jeff will be in touch shortly to help you take the next step.</p>
    <p><a href="${deepDiveUrl}">See the full details on this vehicle →</a></p>
    <p>— Jeff</p>
  `);
  return sendBrevoEmail(env, {
    to: details.email,
    subject: "We've got your interest — Jeff will be in touch shortly",
    html,
  });
}

// Section 8 trigger point: a buyer's "interested" click on a Find My Car
// report vehicle that a partner actually sourced (report_vehicles.matched_partner_id)
// is what starts the whole verification/lead pipeline. No separate buyer-facing
// "search partners" surface exists or is needed — Find My Car already is the
// buyer's search.
async function createPartnerLeadOnInterest(env, ctx, vehicle, details) {
  const partner = await env.DB.prepare('SELECT * FROM dealers WHERE id = ?').bind(vehicle.matched_partner_id).first();
  if (!partner) return;

  const cfg = await getPartnerConfig(env);
  const listingSnapshot = JSON.stringify({
    year: vehicle.year, make: vehicle.make, model: vehicle.model, trim: vehicle.trim,
    price: vehicle.price, mileage: vehicle.mileage, vdp_url: vehicle.vdp_url,
  });

  const result = await env.DB.prepare(`
    INSERT INTO partner_leads (
      report_vehicle_id, partner_id, buyer_name, buyer_email, buyer_phone, buyer_zip,
      vehicle_vin, listing_snapshot, market, zone, status, verification_deadline
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'interested', datetime('now', '+' || ? || ' hours'))
  `).bind(
    vehicle.id, partner.id, `${details.first_name} ${details.last_name}`, details.email, details.phone, details.zip,
    vehicle.vin || null, listingSnapshot, partner.market, partner.zone, cfg.verify_timeout_hours
  ).run();
  const partnerLeadId = result.meta.last_row_id;

  await sendBrevoEmail(env, {
    to: partner.email,
    subject: `A buyer wants your ${vehicle.year} ${vehicle.make} ${vehicle.model} — please verify availability`,
    html: brandedEmailHtml(`
      <p>Hey ${escapeHtml(partner.name)},</p>
      <p>A TheExactMatch client is interested in this ${escapeHtml(String(vehicle.year))} ${escapeHtml(vehicle.make)} ${escapeHtml(vehicle.model)} ${escapeHtml(vehicle.trim || '')} from your inventory.</p>
      <p>Please confirm it's still available in your Partner Portal dashboard as soon as you can — the target is within 1 hour, and buyer contact info unlocks the moment you verify.</p>
      <p><a href="https://theexactmatch.com/Dealerportal.html#partner-portal" style="color:#C09A5B">Verify availability →</a></p>
    `),
  }).catch(err => console.error('partner verify-request email failed', partnerLeadId, err));

  await env.DB.prepare(`UPDATE partner_leads SET status = 'pending_verification', pending_verification_at = datetime('now') WHERE id = ?`)
    .bind(partnerLeadId).run();
}

async function publicExpressReportInterest(request, env, params, dealer, token, ctx) {
  const report = await env.DB.prepare(
    `SELECT id, report_code, find_lead_id FROM find_car_reports WHERE report_code = ? AND status = 'approved'`
  ).bind(params.code).first();
  if (!report) return json({ error: 'Report not found.' }, 404);

  const position = +params.position;
  const vehicle = await env.DB.prepare(
    'SELECT id, year, make, model, trim, price, mileage, vdp_url, vin, interested, matched_partner_id FROM report_vehicles WHERE report_id = ? AND position = ?'
  ).bind(report.id, position).first();
  if (!vehicle) return json({ error: 'Vehicle not found.' }, 404);

  const deepDiveUrl = `https://theexactmatch.com/reports/${report.report_code}-${slugify(`${vehicle.year} ${vehicle.make} ${vehicle.model} ${vehicle.trim}`)}`;

  if (!vehicle.interested) {
    await env.DB.prepare(
      `UPDATE report_vehicles SET interested = 1, interested_at = datetime('now') WHERE id = ?`
    ).bind(vehicle.id).run();

    const details = await env.DB.prepare(`
      SELECT find_car_leads.first_name, find_car_leads.last_name, find_car_leads.email, find_car_leads.phone, find_car_leads.zip,
        report_vehicles.year, report_vehicles.make, report_vehicles.model, report_vehicles.trim
      FROM report_vehicles
      JOIN find_car_reports ON find_car_reports.id = report_vehicles.report_id
      JOIN find_car_leads ON find_car_leads.id = find_car_reports.find_lead_id
      WHERE report_vehicles.id = ?
    `).bind(vehicle.id).first();

    await sendBrevoEmail(env, {
      to: 'theexactmatch@gmail.com',
      subject: 'Client expressed interest in a vehicle',
      html: brandedEmailHtml(`
        <p><strong>${escapeHtml(details.first_name)} ${escapeHtml(details.last_name)}</strong> is interested in the
        ${escapeHtml(details.year)} ${escapeHtml(details.make)} ${escapeHtml(details.model)} ${escapeHtml(details.trim)}.</p>
        <p><strong>Contact:</strong><br/>
        Email: <a href="mailto:${escapeHtml(details.email)}">${escapeHtml(details.email)}</a><br/>
        Phone: ${details.phone ? escapeHtml(details.phone) : 'not provided'}</p>
        <p><a href="https://theexactmatch.com/Dealerportal.html">View in dashboard →</a></p>
      `),
    });

    await sendInterestConfirmationEmail(env, details, deepDiveUrl);

    if (vehicle.matched_partner_id) {
      if (ctx) ctx.waitUntil(createPartnerLeadOnInterest(env, ctx, vehicle, details).catch(err => console.error('partner lead creation failed', vehicle.id, err)));
      else await createPartnerLeadOnInterest(env, ctx, vehicle, details).catch(err => console.error('partner lead creation failed', vehicle.id, err));
    }

    if (ctx) {
      ctx.waitUntil(notifyCrm(env, '/api/hooks/log-touch', {
        funnel_type: 'find_my_car', source_lead_id: report.find_lead_id, type: 'interested',
        summary: `${vehicle.year} ${vehicle.make} ${vehicle.model} ${vehicle.trim}`,
        advance_stage: 'negotiation',
      }).catch(err => console.error('CRM log-touch hook failed', vehicle.id, err)));
    }
  }

  return json({ success: true, deep_dive_url: deepDiveUrl });
}

// White Glove pricing (see /white-glove on the site worker for the
// customer-facing copy this must stay in sync with). Settled pricing
// (Nov 2026): Regular tier = 1% of the client's budget, minimum $250;
// Hard to Find tier = 5% of the client's budget, capped at $7,000 and
// never more than the gap between budget and purchase price; car + fee
// never exceeds the client's budget.
// This function only ever sees a VEHICLE price, not the client's budget:
// the budget (find_car_leads.budget_max) isn't loaded at two of the three
// call sites, and the lifecycle-email call site has no lead at all. So it
// prices 1% off the vehicle price with the $250 floor, as the budget
// proxy — matched cars are in-budget by construction, so the proxy can
// only ever come in at or under 1% of the stated budget. The guarantee
// (car + fee never over budget) is enforced at quote/negotiation time,
// not here. Above the cutoff this returns null and the confirmation UI
// falls back to "I'll follow up with pricing" (see the wg-overlay markup
// below): the hard-to-find 5% needs a budget and a negotiated price that
// don't exist yet at this point, so it stays a custom quote entered via
// adminSetWhiteGloveFee, which enforces the $7,000 cap.
const WHITE_GLOVE_STANDARD_RATE = 0.01;
const WHITE_GLOVE_MIN_FEE = 250;
const WHITE_GLOVE_STANDARD_CUTOFF = 200000;
function computeWhiteGloveFee(price) {
  if (price == null) return null;
  if (price >= WHITE_GLOVE_STANDARD_CUTOFF) return null;
  return Math.max(WHITE_GLOVE_MIN_FEE, Math.round(price * WHITE_GLOVE_STANDARD_RATE));
}

async function publicRequestWhiteGlove(request, env, params, dealer, token, ctx) {
  const report = await env.DB.prepare(
    `SELECT id, report_code, find_lead_id FROM find_car_reports WHERE report_code = ? AND status = 'approved'`
  ).bind(params.code).first();
  if (!report) return json({ error: 'Report not found.' }, 404);

  const position = +params.position;
  const vehicle = await env.DB.prepare(
    'SELECT id, year, make, model, trim, price, white_glove_requested, white_glove_fee FROM report_vehicles WHERE report_id = ? AND position = ?'
  ).bind(report.id, position).first();
  if (!vehicle) return json({ error: 'Vehicle not found.' }, 404);

  const fee = vehicle.white_glove_requested ? vehicle.white_glove_fee : computeWhiteGloveFee(vehicle.price);

  if (!vehicle.white_glove_requested) {
    await env.DB.prepare(
      `UPDATE report_vehicles SET white_glove_requested = 1, white_glove_requested_at = datetime('now'), white_glove_fee = ? WHERE id = ?`
    ).bind(fee, vehicle.id).run();

    const details = await env.DB.prepare(`
      SELECT find_car_leads.first_name, find_car_leads.last_name, find_car_leads.email, find_car_leads.phone
      FROM find_car_reports JOIN find_car_leads ON find_car_leads.id = find_car_reports.find_lead_id
      WHERE find_car_reports.id = ?
    `).bind(report.id).first();

    await sendBrevoEmail(env, {
      to: 'theexactmatch@gmail.com',
      subject: '🎩 White Glove request — needs prompt follow-up',
      html: brandedEmailHtml(`
        <p><strong>${escapeHtml(details.first_name)} ${escapeHtml(details.last_name)}</strong> requested White Glove Service on the
        ${escapeHtml(vehicle.year)} ${escapeHtml(vehicle.make)} ${escapeHtml(vehicle.model)} ${escapeHtml(vehicle.trim)}.</p>
        <p><strong>Fee:</strong> ${fee != null ? '$' + fee.toLocaleString() : 'Over $200k — needs manual pricing'}</p>
        <p><strong>Contact:</strong><br/>
        Email: <a href="mailto:${escapeHtml(details.email)}">${escapeHtml(details.email)}</a><br/>
        Phone: ${details.phone ? escapeHtml(details.phone) : 'not provided'}</p>
        <p><a href="https://theexactmatch.com/Dealerportal.html">View in dashboard →</a></p>
      `),
    });

    if (ctx) {
      ctx.waitUntil(notifyCrm(env, '/api/hooks/log-touch', {
        funnel_type: 'find_my_car', source_lead_id: report.find_lead_id, type: 'white_glove_requested',
        summary: `${vehicle.year} ${vehicle.make} ${vehicle.model} ${vehicle.trim} — fee ${fee != null ? '$' + fee : 'TBD (over $200k)'}`,
        advance_stage: 'negotiation',
        set_fields: { white_glove: 1, ...(fee != null ? { fee_amount: fee } : {}) },
      }).catch(err => console.error('CRM log-touch hook failed', vehicle.id, err)));
    }
  }

  return json({ success: true, fee, manual_pricing: fee == null });
}

async function publicReadyToMoveForward(request, env, params) {
  const report = await env.DB.prepare(
    `SELECT id FROM find_car_reports WHERE report_code = ? AND status = 'approved'`
  ).bind(params.code).first();
  if (!report) return json({ error: 'Report not found.' }, 404);

  const position = +params.position;
  const vehicle = await env.DB.prepare(
    'SELECT id, ready FROM report_vehicles WHERE report_id = ? AND position = ?'
  ).bind(report.id, position).first();
  if (!vehicle) return json({ error: 'Vehicle not found.' }, 404);

  if (!vehicle.ready) {
    await env.DB.prepare(
      `UPDATE report_vehicles SET ready = 1, ready_at = datetime('now') WHERE id = ?`
    ).bind(vehicle.id).run();

    const details = await env.DB.prepare(`
      SELECT find_car_leads.first_name, find_car_leads.last_name, find_car_leads.email, find_car_leads.phone,
        report_vehicles.year, report_vehicles.make, report_vehicles.model, report_vehicles.trim
      FROM report_vehicles
      JOIN find_car_reports ON find_car_reports.id = report_vehicles.report_id
      JOIN find_car_leads ON find_car_leads.id = find_car_reports.find_lead_id
      WHERE report_vehicles.id = ?
    `).bind(vehicle.id).first();

    await sendBrevoEmail(env, {
      to: 'theexactmatch@gmail.com',
      subject: '🚗 Client ready to move forward',
      html: brandedEmailHtml(`
        <p><strong>${escapeHtml(details.first_name)} ${escapeHtml(details.last_name)}</strong> is ready to move forward on the
        ${escapeHtml(details.year)} ${escapeHtml(details.make)} ${escapeHtml(details.model)} ${escapeHtml(details.trim)}.</p>
        <p><strong>Contact:</strong><br/>
        Email: <a href="mailto:${escapeHtml(details.email)}">${escapeHtml(details.email)}</a><br/>
        Phone: ${details.phone ? escapeHtml(details.phone) : 'not provided'}</p>
      `),
    });
  }

  return json({ success: true });
}

function htmlResponse(html, status = 200) {
  return new Response(html, { status, headers: { 'Content-Type': 'text/html; charset=utf-8' } });
}

function reportNotFoundHtml() {
  return `<!DOCTYPE html><html><head><meta charset="UTF-8"/><title>Report Not Found — TheExactMatch</title>
<style>body{font-family:sans-serif;background:#F5F0E8;color:#0C1C33;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
.box{text-align:center;padding:3rem;max-width:480px}</style></head><body>
<div class="box"><h1>Report not found</h1><p>This report link is invalid or not yet ready. Contact Jeff at (512) 650-9328 if you think this is a mistake.</p></div>
</body></html>`;
}

function reportPageHtml(report, vehicles) {
  const multi = vehicles.length > 1;
  const cards = vehicles.map(v => {
    const detailUrl = `https://theexactmatch.com/reports/${report.report_code}-${slugify(`${v.year} ${v.make} ${v.model} ${v.trim}`)}`;
    return `
    <div class="vcard">
      ${v.photo_url
        ? `<img src="${escapeHtml(v.photo_url)}" alt="${escapeHtml(v.year)} ${escapeHtml(v.make)} ${escapeHtml(v.model)}" class="vphoto"/>`
        : `<div class="vphoto vphoto-placeholder"><span>Photo coming soon</span></div>`}
      <div class="vbody">
        <div>
          <div class="vtitle">${escapeHtml(v.year)} ${escapeHtml(v.make)} ${escapeHtml(v.model)}</div>
          <div class="vtrim">${escapeHtml(v.trim || '')}</div>
        </div>
        <div>
          <div class="vprice-label">${v.source === 'sourcing_in_progress' ? 'Status' : 'Listed Price'}</div>
          <div class="vprice">${v.source === 'sourcing_in_progress' ? 'Sourcing in progress' : (v.price != null ? '$' + Number(v.price).toLocaleString() : '—')}</div>
        </div>
        <a class="more-btn" href="${detailUrl}">More Details</a>
      </div>
    </div>`;
  }).join('');

  return `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>Your Matches — TheExactMatch</title>
<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:ital,wght@0,500;1,500&family=Jost:wght@300;400;500;600;700&display=swap" rel="stylesheet"/>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{--navy:#152238;--navy2:#1e2f4d;--gold:#c9a227;--bronze:#8a6a12;--cream:#f7f4ee;--white:#fff;--ink:#1a1a1a;--border:rgba(21,34,56,.12);--muted:#5b5b5b}
html,body{background:var(--cream)}
body{font-family:'Jost',sans-serif;color:var(--ink);font-weight:300;font-size:.92rem}
h1{font-family:'Playfair Display',serif;font-weight:500;color:var(--white)}
header.hero{background:var(--navy);padding:3.5rem 2rem 3rem;text-align:center}
.eyebrow{font-size:.68rem;font-weight:700;letter-spacing:.22em;text-transform:uppercase;color:var(--gold);margin-bottom:.9rem}
h1.title{font-size:clamp(1.7rem,3.4vw,2.4rem);line-height:1.25}
h1.title em{font-style:italic;color:var(--gold)}
.sub{color:rgba(247,244,238,.62);font-size:.88rem;margin-top:.85rem;font-weight:300}
.wrap{max-width:1080px;margin:0 auto;padding:3rem 2rem 4rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:1.6rem}
.vcard{background:var(--white);border:1px solid var(--border);border-radius:5px;overflow:hidden;display:flex;flex-direction:column;transition:box-shadow .2s,transform .2s}
.vcard:hover{box-shadow:0 10px 28px rgba(21,34,56,.12);transform:translateY(-2px)}
.vphoto{width:100%;height:190px;object-fit:cover;display:block;background:var(--cream)}
.vphoto-placeholder{display:flex;align-items:center;justify-content:center;color:var(--muted);font-size:.75rem;font-style:italic}
.vbody{padding:1.4rem 1.4rem 1.5rem;display:flex;flex-direction:column;gap:.8rem;flex:1}
.vtitle{font-family:'Playfair Display',serif;font-size:1.15rem;font-weight:500;color:var(--ink);line-height:1.3}
.vtrim{font-size:.74rem;color:var(--muted);margin-top:.15rem}
.vprice{font-family:'Playfair Display',serif;font-size:1.4rem;font-weight:600;color:var(--navy);margin-top:.2rem}
.vprice-label{font-size:.62rem;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--bronze);margin-bottom:.15rem}
.more-btn{margin-top:auto;padding:.8rem;background:var(--gold);color:var(--navy);border:none;border-radius:3px;font-family:'Jost',sans-serif;font-weight:700;font-size:.72rem;letter-spacing:.09em;text-transform:uppercase;cursor:pointer;text-align:center;text-decoration:none;display:block}
.more-btn:hover{background:#d8b23c}
footer{text-align:center;padding:2.2rem;font-size:.72rem;color:var(--muted)}
</style>
</head>
<body>
<header class="hero">
  <div class="eyebrow">Your Curated Matches</div>
  <h1 class="title">Hi ${escapeHtml(report.first_name)}, here ${multi ? `are <em>your ${vehicles.length} options.</em>` : `is <em>your match.</em>`}</h1>
  <div class="sub">Report ${escapeHtml(report.report_code)}. Questions? Text Jeff at (512) 650-9328.</div>
</header>
<div class="wrap">
  <div class="grid">${cards}</div>
</div>
<footer>© ${new Date().getFullYear()} TheExactMatch.com</footer>
</body></html>`;
}

// Jeff's Target: a realistic below-asking negotiation range, capped so the
// discount never exceeds $5k even on very expensive vehicles. Both bounds
// share the same cap — capping only the 5% end would invert the range once
// 2% alone exceeds $5k (~$250k+ vehicles).
function computeJeffsTarget(price) {
  if (price == null) return null;
  const discountMin = Math.min(price * 0.02, 5000);
  const discountMax = Math.min(price * 0.05, 5000);
  return { low: Math.round(price - discountMax), high: Math.round(price - discountMin) };
}

const OPTION_ACCENT_COLORS = ['#2f5fa8', '#b3492f', '#3f7a52'];

// Estimated-payments assumptions. Not lender-sourced, illustrative only —
// disclosed as such in the rendered note. Flat TX rate/fees regardless of
// the vehicle's dealer state, since the client's registration state isn't
// collected on the form.
const CREDIT_TIERS = [
  { key: 'excellent', label: 'Excellent', apr: 0.06 },
  { key: 'good', label: 'Good', apr: 0.09 },
  { key: 'fair', label: 'Fair', apr: 0.13 },
  { key: 'poor', label: 'Poor', apr: 0.18 },
];
const OTD_TAX_RATE = 0.0625;
const OTD_FLAT_FEES = 300;
const FINANCING_TERMS = [48, 60, 72];

function creditTierFor(creditRange) {
  const key = (creditRange || '').toLowerCase().trim();
  return CREDIT_TIERS.find(t => t.key === key) || CREDIT_TIERS.find(t => t.key === 'good');
}

function computeOtdPrice(price) {
  if (price == null) return null;
  return Math.round((price * (1 + OTD_TAX_RATE) + OTD_FLAT_FEES) * 100) / 100;
}

function monthlyPayment(principal, annualApr, termMonths) {
  if (principal <= 0) return 0;
  const r = annualApr / 12;
  const factor = Math.pow(1 + r, termMonths);
  return principal * r * factor / (factor - 1);
}

// Shown for any payment method (including Cash/Leasing, which don't collect
// credit_range/down_payment on the form) so the section is never conditional
// on a specific answer — missing credit tier falls back to "Good", missing
// down payment falls back to 10% of price, so there's always a sensible
// illustrative table rather than nothing.
function computeFinancingTable(price, downPaymentRaw, creditRange) {
  if (price == null) return null;
  const tier = creditTierFor(creditRange);
  const otd = computeOtdPrice(price);
  const parsedDown = Number(downPaymentRaw);
  const stated = Number.isFinite(parsedDown) && parsedDown > 0 ? parsedDown : Math.round(price * 0.1);
  const downOptions = [Math.max(0, Math.round(stated * 0.8)), stated, Math.round(stated * 1.2)];
  const rows = FINANCING_TERMS.map(term => ({
    term,
    payments: downOptions.map(down => monthlyPayment(otd - down, tier.apr, term)),
  }));
  return { tier, otd, downOptions, rows };
}

function vehicleDeepDiveHtml(report, vehicle, vehicleCount) {
  const v = vehicle;
  const sourcing = v.source === 'sourcing_in_progress';
  let features = [];
  try { features = JSON.parse(v.notable_features || '[]'); } catch { features = []; }
  let photos = [];
  try { photos = JSON.parse(v.photo_urls || '[]'); } catch { photos = []; }
  if (!photos.length && v.photo_url) photos = [v.photo_url];

  const specRows = [
    v.engine && ['Engine', v.engine],
    v.transmission && ['Transmission', v.transmission],
    v.drivetrain && ['Drivetrain', v.drivetrain],
    v.mileage != null && ['Mileage', `${Number(v.mileage).toLocaleString()} mi`],
    v.exterior_color && ['Exterior Color', v.exterior_color],
  ].filter(Boolean);

  const accent = OPTION_ACCENT_COLORS[((v.position || 1) - 1) % OPTION_ACCENT_COLORS.length];
  const target = sourcing ? null : computeJeffsTarget(v.price);
  const fee = sourcing ? null : computeWhiteGloveFee(v.price);
  const financing = sourcing ? null : computeFinancingTable(v.price, report.down_payment, report.credit_range);

  const gallery = photos.length
    ? photos.map(p => `<img src="${escapeHtml(p)}" alt="${escapeHtml(v.year)} ${escapeHtml(v.make)} ${escapeHtml(v.model)}" class="gphoto"/>`).join('')
    : `<div class="gphoto gphoto-placeholder"><span>Photo coming soon</span></div>`;

  return `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>${escapeHtml(v.year)} ${escapeHtml(v.make)} ${escapeHtml(v.model)} — TheExactMatch</title>
<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:ital,wght@0,500;1,500&family=Jost:wght@300;400;500;600;700&display=swap" rel="stylesheet"/>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{--navy:#152238;--navy2:#1e2f4d;--gold:#c9a227;--bronze:#8a6a12;--cream:#f7f4ee;--white:#fff;--ink:#1a1a1a;--border:rgba(21,34,56,.12);--muted:#5b5b5b;--status-good:#2f7a4f}
html,body{background:var(--cream)}
body{font-family:'Jost',sans-serif;color:var(--ink);font-weight:300;font-size:.92rem}
h1,h2,h3{font-family:'Playfair Display',serif;font-weight:500;color:var(--ink)}
.page{max-width:760px;margin:0 auto;padding:0 0 4rem}
.backlink{display:block;padding:1.2rem 1.5rem 0;font-size:.74rem;color:var(--muted);text-decoration:none}
.backlink:hover{color:var(--ink)}
header.vhead{padding:1.4rem 1.5rem 1.8rem;border-bottom:4px solid ${accent}}
.option-badge{display:inline-flex;align-items:center;gap:.4rem;font-size:.68rem;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:var(--white);background:${accent};padding:.3rem .8rem;border-radius:20px;margin-bottom:1rem}
h1.vname{font-size:clamp(1.5rem,3.4vw,2rem);line-height:1.25;margin-bottom:.5rem}
.vdealer{font-size:.82rem;color:var(--muted)}
.specs-bar{display:grid;grid-template-columns:repeat(2,1fr);gap:1px;background:var(--border);border:1px solid var(--border);margin:1.4rem 1.5rem 0;border-radius:4px;overflow:hidden}
.spec-tile{background:var(--white);padding:1.1rem 1.2rem}
.spec-tile-label{font-size:.62rem;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--bronze);margin-bottom:.35rem}
.spec-tile-value{font-family:'Playfair Display',serif;font-size:1.3rem;font-weight:600;color:var(--navy);line-height:1.15}
.spec-tile-value .unit{font-family:'Jost',sans-serif;font-size:.7rem;font-weight:500;color:var(--muted);margin-left:.25rem}
.photos-toggle{display:block;width:calc(100% - 3rem);margin:1.6rem 1.5rem 0;padding:.85rem;background:var(--white);border:1px solid var(--border);border-radius:4px;font-family:'Jost',sans-serif;font-weight:600;font-size:.78rem;letter-spacing:.04em;color:var(--navy);cursor:pointer;text-align:center}
.photos-toggle:hover{border-color:var(--gold)}
.gallery{display:none;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:.5rem;margin:.7rem 1.5rem 0}
.gallery.open{display:grid}
.gallery img,.gphoto{width:100%;height:200px;object-fit:cover;border-radius:4px;background:var(--cream);display:block}
.gphoto-placeholder{display:flex;align-items:center;justify-content:center;color:var(--muted);font-size:.8rem;font-style:italic;grid-column:1/-1}
.section{margin:2rem 1.5rem 0}
.section-title{font-size:.68rem;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:var(--bronze);margin-bottom:.9rem;padding-bottom:.6rem;border-bottom:1px solid var(--border)}
.spec-rows{display:flex;flex-direction:column}
.spec-row{display:flex;justify-content:space-between;gap:1rem;padding:.6rem 0;border-bottom:1px solid var(--border);font-size:.85rem}
.spec-row:last-child{border-bottom:none}
.spec-row-label{color:var(--muted)}
.spec-row-value{color:var(--ink);font-weight:500;text-align:right}
.features-list{display:flex;flex-wrap:wrap;gap:.5rem;margin-top:.9rem}
.feature-chip{font-size:.72rem;color:var(--navy);background:var(--cream);border:1px solid var(--border);padding:.35rem .75rem;border-radius:20px}
.jeff-take{background:var(--white);border:1px solid var(--border);border-left:3px solid var(--gold);border-radius:4px;padding:1.3rem 1.4rem}
.jeff-take p{font-size:.9rem;line-height:1.7;color:var(--ink)}
.jeff-signoff{font-size:.78rem;color:var(--muted);margin-top:.8rem;font-style:italic}
.finance-meta{display:flex;flex-wrap:wrap;gap:1.2rem;margin-bottom:1rem;font-size:.78rem;color:var(--muted)}
.finance-meta b{color:var(--ink);font-weight:600}
.finance-table-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:4px;background:var(--white)}
table.finance-table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
.finance-table th,.finance-table td{padding:.75rem 1rem;text-align:right;font-size:.85rem;white-space:nowrap}
.finance-table th{background:var(--navy);color:var(--cream);font-size:.65rem;font-weight:700;letter-spacing:.06em;text-transform:uppercase}
.finance-table th:first-child,.finance-table td:first-child{text-align:left}
.finance-table td:first-child{font-weight:600;color:var(--ink);background:var(--cream)}
.finance-table tbody tr:not(:last-child) td{border-bottom:1px solid var(--border)}
.finance-table td.stated-col{color:var(--navy);font-weight:700;background:rgba(201,162,39,.08)}
.finance-table th.stated-col{background:var(--navy2)}
.finance-note{font-size:.72rem;color:var(--muted);margin-top:.8rem;line-height:1.6}
.target-box{background:var(--navy);color:var(--white);border-radius:4px;padding:1.2rem 1.4rem;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.8rem;margin-bottom:1.1rem}
.target-label{font-size:.65rem;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--gold)}
.target-value{font-family:'Playfair Display',serif;font-size:1.35rem;font-weight:600;margin-top:.25rem}
.target-vs{font-size:.75rem;color:rgba(247,244,238,.6);text-align:right}
.tactics-list{display:flex;flex-direction:column;gap:.9rem}
.tactic{display:flex;gap:.8rem;align-items:flex-start}
.tactic-num{flex-shrink:0;width:24px;height:24px;border-radius:50%;background:var(--cream);border:1.5px solid var(--bronze);color:var(--bronze);font-size:.72rem;font-weight:700;display:flex;align-items:center;justify-content:center}
.tactic-text{font-size:.85rem;line-height:1.6;color:var(--ink);padding-top:.1rem}
.tactic-text b{color:var(--navy)}
.wg-intro{font-size:.88rem;line-height:1.7;color:var(--ink);margin-bottom:1.3rem}
.wg-steps{display:flex;flex-direction:column;gap:0;margin-bottom:1.2rem}
.wg-step{display:flex;gap:1rem;padding:.85rem 0;border-bottom:1px solid var(--border)}
.wg-step:last-child{border-bottom:none}
.wg-step-num{flex-shrink:0;width:26px;height:26px;border-radius:50%;background:var(--navy);color:var(--gold);font-family:'Playfair Display',serif;font-size:.8rem;font-weight:600;display:flex;align-items:center;justify-content:center}
.wg-step-text{font-size:.85rem;line-height:1.55;color:var(--ink);padding-top:.15rem}
.wg-value-callout{background:rgba(201,162,39,.1);border-left:3px solid var(--gold);border-radius:4px;padding:1rem 1.2rem;font-size:.85rem;line-height:1.65;color:var(--ink)}
.wg-value-callout b{color:var(--bronze)}
.listing-link-wrap{text-align:center;padding:1.5rem 0 .5rem}
.listing-link{font-size:.72rem;color:var(--muted);text-decoration:underline;text-underline-offset:2px}
.listing-link:hover{color:var(--ink)}
.action-bar{background:var(--white);border-top:1px solid var(--border);margin:1.5rem 1.5rem 0;padding:1.3rem 0 0;display:flex;flex-direction:column;gap:.7rem}
.action-btn{padding:.9rem;border-radius:4px;font-family:'Jost',sans-serif;font-weight:700;font-size:.78rem;letter-spacing:.05em;text-align:center;cursor:pointer;border:none}
.action-btn.primary{background:var(--gold);color:var(--navy)}
.action-btn.primary:hover{background:#d8b23c}
.action-btn.primary:disabled{background:var(--status-good);color:var(--white);cursor:default}
.action-btn.secondary{background:var(--navy);color:var(--white)}
.action-btn.secondary:hover{background:var(--navy2)}
.conf-overlay{position:fixed;inset:0;background:rgba(21,34,56,.6);display:none;align-items:center;justify-content:center;padding:1.2rem;z-index:50}
.conf-overlay.open{display:flex}
.conf-box{background:var(--white);border-radius:16px;padding:2rem 1.8rem;max-width:440px;width:100%;max-height:90vh;overflow-y:auto}
.conf-title{font-family:'Playfair Display',serif;font-size:1.3rem;font-weight:500;color:var(--ink);margin-bottom:.8rem}
.conf-body{font-size:.88rem;line-height:1.7;color:var(--ink);margin-bottom:1rem}
.conf-recap{background:var(--cream);border-radius:4px;padding:1rem 1.2rem;margin-bottom:1rem}
.conf-recap-title{font-size:.65rem;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--bronze);margin-bottom:.6rem}
.conf-recap ul{list-style:none;display:flex;flex-direction:column;gap:.4rem}
.conf-recap li{font-size:.82rem;color:var(--ink);padding-left:1rem;position:relative}
.conf-recap li::before{content:'';position:absolute;left:0;top:.5em;width:5px;height:5px;border-radius:50%;background:var(--gold)}
.conf-fee-box{display:flex;justify-content:space-between;align-items:center;background:var(--navy);color:var(--white);border-radius:12px;padding:1rem 1.2rem;margin-bottom:1rem}
.conf-fee-label{font-size:.68rem;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--gold)}
.conf-fee-value{font-family:'Playfair Display',serif;font-size:1.5rem;font-weight:600;margin-top:.2rem}
.conf-fee-note{font-size:.72rem;color:var(--muted);line-height:1.6;margin-bottom:1.2rem}

/* .conf-close is the primary action for both confirm flows on this page
   (White Glove's "Yes, Let's Do This" and the plain "Interested" flow's
   "Close") — shimmer here for the same reason as Find My Car/Sell My Car's
   submit: it's the high-intent action. .conf-cancel becomes the matching
   calm secondary style instead of a plain underlined text link. */
@property --gradient-angle{syntax:'<angle>';initial-value:0deg;inherits:false}
@property --gradient-angle-offset{syntax:'<angle>';initial-value:0deg;inherits:false}
@property --gradient-percent{syntax:'<percentage>';initial-value:5%;inherits:false}
@property --gradient-shine{syntax:'<color>';initial-value:#e0c069;inherits:false}
.conf-close{
  --cta-bg:var(--navy);--cta-bg-subtle:var(--navy2);--cta-fg:var(--white);
  --cta-highlight:var(--gold);--cta-highlight-subtle:#e0c069;
  --duration:3s;--transition:800ms cubic-bezier(.25,1,.5,1);
  isolation:isolate;position:relative;overflow:hidden;cursor:pointer;
  width:100%;padding:.9rem;margin-bottom:.6rem;
  font-family:'Jost',sans-serif;font-size:.82rem;font-weight:500;letter-spacing:.02em;
  border:1px solid transparent;border-radius:12px;color:var(--cta-fg);
  background:linear-gradient(var(--cta-bg),var(--cta-bg)) padding-box,
    conic-gradient(from calc(var(--gradient-angle) - var(--gradient-angle-offset)),
      transparent,var(--cta-highlight) var(--gradient-percent),
      var(--gradient-shine) calc(var(--gradient-percent) * 2),
      var(--cta-highlight) calc(var(--gradient-percent) * 3),transparent calc(var(--gradient-percent) * 4)
    ) border-box;
  box-shadow:inset 0 0 0 1px var(--cta-bg-subtle);
  transition:var(--transition);transition-property:--gradient-angle-offset,--gradient-percent,--gradient-shine;
  animation:gradient-angle var(--duration) linear infinite;
}
.conf-close::before{
  content:'';position:absolute;inset-inline-start:50%;inset-block-start:50%;translate:-50% -50%;
  pointer-events:none;z-index:-1;--size:calc(100% - 6px);--position:2px;--space:calc(var(--position) * 2);
  width:var(--size);height:var(--size);
  background:radial-gradient(circle at var(--position) var(--position),var(--cta-highlight-subtle) calc(var(--position) / 4),transparent 0) padding-box;
  background-size:var(--space) var(--space);background-repeat:space;
  mask-image:conic-gradient(from calc(var(--gradient-angle) + 45deg),black,transparent 10% 90%,black);
  border-radius:inherit;opacity:.22;
}
.conf-close:active{translate:0 1px}
.conf-close:is(:hover,:focus-visible){--gradient-percent:20%;--gradient-angle-offset:95deg;--gradient-shine:var(--cta-highlight-subtle);}
@keyframes gradient-angle{to{--gradient-angle:360deg}}
.conf-cancel{width:100%;padding:.7rem;cursor:pointer;background:transparent;color:var(--muted);border:1.5px solid var(--border);border-radius:12px;font-family:'Jost',sans-serif;font-size:.78rem;font-weight:500;transition:border-color .2s ease,color .2s ease,background .2s ease}
.conf-cancel:hover{border-color:var(--gold);color:var(--ink);background:rgba(201,162,39,.06)}
.hidden{display:none}
@media (min-width:600px){ .action-bar{flex-direction:row} .action-btn{flex:1} .specs-bar{grid-template-columns:repeat(3,1fr)} }
</style>
</head>
<body>
<div class="page">
  <a class="backlink" href="https://theexactmatch.com/reports/${escapeHtml(report.report_code)}">&larr; Back to all your options</a>

  <header class="vhead">
    ${vehicleCount > 1 ? `<div class="option-badge">Option ${escapeHtml(v.position)}</div>` : ''}
    <h1 class="vname">${escapeHtml(v.year)} ${escapeHtml(v.make)} ${escapeHtml(v.model)} ${escapeHtml(v.trim)}</h1>
    ${!sourcing && (v.dealer_name || v.dealer_city) ? `<div class="vdealer">${v.dealer_name ? escapeHtml(v.dealer_name) : ''}${v.dealer_name && v.dealer_city ? ', ' : ''}${v.dealer_city ? escapeHtml(v.dealer_city) + (v.dealer_state ? ', ' + escapeHtml(v.dealer_state) : '') : ''}</div>` : ''}
  </header>

  ${sourcing ? `
  <div class="section"><div class="jeff-take"><p>This one's still being sourced. I'll have full details for you shortly.</p></div></div>
  ` : `
  <div class="specs-bar">
    <div class="spec-tile"><div class="spec-tile-label">This Listing</div><div class="spec-tile-value">${v.price != null ? '$' + Number(v.price).toLocaleString() : '—'}</div></div>
    <div class="spec-tile"><div class="spec-tile-label">MPG</div><div class="spec-tile-value">${v.city_mpg || '—'}<span class="unit">city</span> / ${v.highway_mpg || '—'}<span class="unit">hwy</span></div></div>
    <div class="spec-tile"><div class="spec-tile-label">Cargo Space</div><div class="spec-tile-value" style="font-size:1rem">${v.cargo_space ? escapeHtml(v.cargo_space) : '—'}</div></div>
    <div class="spec-tile"><div class="spec-tile-label">Safety</div><div class="spec-tile-value" style="font-size:1rem">${v.safety_rating ? escapeHtml(v.safety_rating) : '—'}</div></div>
  </div>

  ${photos.length ? `
  <button class="photos-toggle" id="photos-toggle">View Photos <span>(${photos.length})</span></button>
  <div class="gallery" id="gallery">${gallery}</div>
  ` : ''}

  ${(specRows.length || features.length) ? `
  <div class="section">
    <div class="section-title">Vehicle Specs</div>
    ${specRows.length ? `<div class="spec-rows">${specRows.map(([label, value]) => `<div class="spec-row"><span class="spec-row-label">${escapeHtml(label)}</span><span class="spec-row-value">${escapeHtml(value)}</span></div>`).join('')}</div>` : ''}
    ${features.length ? `<div class="features-list">${features.map(f => `<span class="feature-chip">${escapeHtml(f)}</span>`).join('')}</div>` : ''}
  </div>
  ` : ''}

  ${v.rationale ? `
  <div class="section">
    <div class="section-title">Jeff's Take</div>
    <div class="jeff-take">
      <p>${escapeHtml(v.rationale)}</p>
      <div class="jeff-signoff">Jeff</div>
    </div>
  </div>
  ` : ''}

  ${financing ? `
  <div class="section">
    <div class="section-title">Estimated Payments</div>
    <div class="finance-meta">
      <span>Credit tier: <b>${escapeHtml(financing.tier.label)} (${Math.round(financing.tier.apr * 100)}% APR)</b></span>
      <span>Stated down payment: <b>$${financing.downOptions[1].toLocaleString()}</b></span>
      <span>Out-the-door before down payment: <b>$${financing.otd.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}</b> <span style="color:var(--muted)">(price + 6.25% TX tax + $300 fees)</span></span>
    </div>
    <div class="finance-table-wrap">
      <table class="finance-table">
        <thead>
          <tr>
            <th>Term</th>
            <th>$${financing.downOptions[0].toLocaleString()} down</th>
            <th class="stated-col">$${financing.downOptions[1].toLocaleString()} down</th>
            <th>$${financing.downOptions[2].toLocaleString()} down</th>
          </tr>
        </thead>
        <tbody>
          ${financing.rows.map(row => `
          <tr>
            <td>${row.term} months</td>
            <td>$${row.payments[0].toFixed(2)}/mo</td>
            <td class="stated-col">$${row.payments[1].toFixed(2)}/mo</td>
            <td>$${row.payments[2].toFixed(2)}/mo</td>
          </tr>`).join('')}
        </tbody>
      </table>
    </div>
    <div class="finance-note">These are estimates only. Your actual rate, term, and payment depend on lender approval and may vary from what's shown here.</div>
  </div>
  ` : ''}

  <div class="section">
    <div class="section-title">Negotiation Tactics</div>
    ${target ? `
    <div class="target-box">
      <div><div class="target-label">Your Target</div><div class="target-value">$${target.low.toLocaleString()} &ndash; $${target.high.toLocaleString()}</div></div>
      <div class="target-vs">vs. $${Number(v.price).toLocaleString()} asking</div>
    </div>` : ''}
    <div class="tactics-list">
      <div class="tactic"><div class="tactic-num">1</div><div class="tactic-text">Ask how long it's been on the lot. <b>The longer it's sat, the more room the dealer usually has to move on price</b>, since they're paying to keep it there.</div></div>
      <div class="tactic"><div class="tactic-num">2</div><div class="tactic-text">Get the <b>full out-the-door price in writing</b> before you say a word about trade-in or financing. Negotiate the vehicle price as its own conversation.</div></div>
      <div class="tactic"><div class="tactic-num">3</div><div class="tactic-text"><b>Don't let financing and trade-in get bundled</b> into the same number as the car. Handle each as a separate line item so you can see exactly what you're paying for what.</div></div>
    </div>
  </div>

  <div class="section">
    <div class="section-title">White Glove Service</div>
    <div class="wg-intro">Most buyers spend 4-6 hours on this: researching, calling dealers, negotiating, then doing it all again for financing and paperwork, usually solo against a sales team that does this every day. If you'd rather not, I'll do it for you.</div>
    <div class="wg-steps">
      <div class="wg-step"><div class="wg-step-num">1</div><div class="wg-step-text">Schedule your test drive, often right at your home.</div></div>
      <div class="wg-step"><div class="wg-step-num">2</div><div class="wg-step-text">Negotiate on your behalf to your target price and payment.</div></div>
      <div class="wg-step"><div class="wg-step-num">3</div><div class="wg-step-text">Handle your trade-in valuation.</div></div>
      <div class="wg-step"><div class="wg-step-num">4</div><div class="wg-step-text">Coordinate financing and paperwork before you ever sign anything.</div></div>
      <div class="wg-step"><div class="wg-step-num">5</div><div class="wg-step-text">Arrange delivery, if that's easier for you.</div></div>
    </div>
    <div class="wg-value-callout"><b>What you're really getting:</b> the hours back, and someone in your corner negotiating for you, not the dealer.</div>
  </div>

  ${v.vdp_url ? `<div class="listing-link-wrap"><a class="listing-link" href="${escapeHtml(v.vdp_url)}" target="_blank" rel="noopener">View original listing (dealer site)</a></div>` : ''}

  <div class="action-bar">
    <button class="action-btn primary" id="interested-btn" data-position="${v.position}" ${v.interested ? 'disabled' : ''}>${v.interested ? '✓ You expressed interest' : "I'm Interested: Send Me to the Dealer"}</button>
    <button class="action-btn secondary" id="wg-btn" data-position="${v.position}">${v.white_glove_requested ? 'White Glove Requested' : 'White Glove Service'}</button>
  </div>
  `}
</div>

<div class="conf-overlay" id="interested-overlay">
  <div class="conf-box">
    <div class="conf-title">Got it.</div>
    <div class="conf-body">I'll connect you directly with <b>${v.dealer_name ? escapeHtml(v.dealer_name) : 'the dealer'}</b> and make sure they know exactly what you're looking for. Expect to hear from me shortly.</div>
    <button class="conf-close" id="interested-close">Close</button>
  </div>
</div>

<div class="conf-overlay" id="wg-overlay">
  <div class="conf-box">
    <div id="wg-proposal">
      <div class="conf-title">White Glove Service</div>
      <div class="conf-body">Here's what I'll personally handle for you, and what it costs.</div>
      <div class="conf-recap">
        <div class="conf-recap-title">What I'm Doing</div>
        <ul>
          <li>Schedule your test drive</li>
          <li>Negotiate on your behalf to your target price</li>
          <li>Handle your trade-in valuation</li>
          <li>Coordinate financing and paperwork</li>
          <li>Arrange delivery if needed</li>
        </ul>
      </div>
      <div class="conf-fee-box">
        <div><div class="conf-fee-label">White Glove Fee</div><div class="conf-fee-value">${fee != null ? '$' + fee.toLocaleString() : "I'll follow up with pricing"}</div></div>
      </div>
      <div class="conf-fee-note">${fee != null ? 'This fee is only due if you move forward, nothing is charged now.' : "This one's outside our standard pricing tiers, so I'll follow up with the right number for you."}</div>
      <button class="conf-close" id="wg-proceed">Yes, Let's Do This</button>
      <button class="conf-cancel" id="wg-cancel">Not Right Now</button>
    </div>
    <div id="wg-confirmed" class="hidden">
      <div class="conf-title">You're all set.</div>
      <div class="conf-body">Got it. I'll follow up with you shortly to get started.</div>
      <button class="conf-close" id="wg-close">Close</button>
    </div>
  </div>
</div>

<script>
(function(){
  var API = 'https://theexactmatch-dealer-api.jeffakrong26.workers.dev/api/public/reports/${escapeHtml(report.report_code)}/vehicles/';
  var photosToggle = document.getElementById('photos-toggle');
  if (photosToggle) {
    photosToggle.addEventListener('click', function() {
      var gallery = document.getElementById('gallery');
      var open = gallery.classList.toggle('open');
      this.innerHTML = open ? 'Hide Photos' : 'View Photos <span>(${photos.length})</span>';
    });
  }

  var interestedBtn = document.getElementById('interested-btn');
  if (interestedBtn) {
    interestedBtn.addEventListener('click', async function() {
      if (this.disabled) return;
      document.getElementById('interested-overlay').classList.add('open');
      try {
        await fetch(API + this.dataset.position + '/interest', { method: 'POST' });
        this.disabled = true;
        this.textContent = '✓ You expressed interest';
      } catch (e) {}
    });
  }
  document.getElementById('interested-close').addEventListener('click', function() {
    document.getElementById('interested-overlay').classList.remove('open');
  });

  var wgBtn = document.getElementById('wg-btn');
  if (wgBtn) {
    wgBtn.addEventListener('click', function() {
      document.getElementById('wg-proposal').classList.remove('hidden');
      document.getElementById('wg-confirmed').classList.add('hidden');
      document.getElementById('wg-overlay').classList.add('open');
    });
  }
  document.getElementById('wg-cancel').addEventListener('click', function() {
    document.getElementById('wg-overlay').classList.remove('open');
  });
  document.getElementById('wg-proceed').addEventListener('click', async function() {
    try { await fetch(API + wgBtn.dataset.position + '/white-glove', { method: 'POST' }); } catch (e) {}
    document.getElementById('wg-proposal').classList.add('hidden');
    document.getElementById('wg-confirmed').classList.remove('hidden');
    if (wgBtn) wgBtn.textContent = 'White Glove Requested';
  });
  document.getElementById('wg-close').addEventListener('click', function() {
    document.getElementById('wg-overlay').classList.remove('open');
  });
})();
</script>
</body></html>`;
}

function slugify(s) {
  return (s || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '');
}

const REPORT_CODE_RE = /^(TEM-\d{4}-\d{4})(?:-(.+))?$/;

// ── TEMP diagnostic: market trend graph data-availability check ─────
// Not part of the product — buckets active listings by first-seen month to
// see what a "price trend" line would actually look like with real data.
// Remove after the Screen 2 trend-graph section is validated.
async function renderReportPage(request, env, params) {
  const m = (params.code || '').match(REPORT_CODE_RE);
  if (!m) return htmlResponse(reportNotFoundHtml(), 404);
  const [, reportCode, slug] = m;

  const report = await env.DB.prepare(`
    SELECT find_car_reports.*, find_car_leads.first_name, find_car_leads.last_name,
      find_car_leads.payment_method, find_car_leads.credit_range, find_car_leads.down_payment
    FROM find_car_reports JOIN find_car_leads ON find_car_leads.id = find_car_reports.find_lead_id
    WHERE find_car_reports.report_code = ?
  `).bind(reportCode).first();

  if (!report || report.status !== 'approved') return htmlResponse(reportNotFoundHtml(), 404);

  const { results: vehicles } = await env.DB.prepare(
    'SELECT * FROM report_vehicles WHERE report_id = ? ORDER BY position'
  ).bind(report.id).all();

  if (slug) {
    const vehicle = vehicles.find(v => slugify(`${v.year} ${v.make} ${v.model} ${v.trim}`) === slug);
    if (!vehicle) return htmlResponse(reportNotFoundHtml(), 404);
    return htmlResponse(vehicleDeepDiveHtml(report, vehicle, vehicles.length));
  }

  return htmlResponse(reportPageHtml(report, vehicles));
}

// ── Partner network: CRM mirroring ─────────────────────────────────
// The "admin CRM" in the spec is the existing separate theexactmatch-crm
// Worker (own D1, deals/touches model). A find_my_car deal already exists
// for this buyer from the moment their find_car_leads row was submitted —
// partner-lead status changes are mirrored onto that SAME deal as touches,
// only nudging its coarse 8-stage `stage` at real terminal points, rather
// than forcing all 10 partner-lead statuses into that vocabulary.
async function findLeadIdForPartnerLead(env, partnerLead) {
  const row = await env.DB.prepare(`
    SELECT find_car_reports.find_lead_id as id
    FROM report_vehicles JOIN find_car_reports ON find_car_reports.id = report_vehicles.report_id
    WHERE report_vehicles.id = ?
  `).bind(partnerLead.report_vehicle_id).first();
  return row?.id || null;
}

async function mirrorPartnerLeadToCrm(env, partnerLead, summary, advanceStage, setFields) {
  const sourceLeadId = await findLeadIdForPartnerLead(env, partnerLead);
  if (!sourceLeadId) return;
  await notifyCrm(env, '/api/hooks/log-touch', {
    funnel_type: 'find_my_car', source_lead_id: sourceLeadId, type: 'status_change',
    summary, advance_stage: advanceStage || undefined, set_fields: setFields,
  });
}

// ── Partner network: rating engine ─────────────────────────────────
// All deltas logged to partner_rating_events so the rating stays explainable.
// Grace window and floor/cap are enforced here, not at the matching layer,
// so partners.rating always reflects "what it would show right now."
async function applyPartnerRatingDelta(env, partnerId, partnerLeadId, type, delta, cfg) {
  const partner = await env.DB.prepare('SELECT rating FROM dealers WHERE id = ?').bind(partnerId).first();
  if (!partner) return;
  const newRating = Math.min(cfg.rating_cap, Math.max(cfg.rating_floor, partner.rating + delta));
  const countsTowardGrace = type.startsWith('verify_') ? 1 : 0;
  await env.DB.prepare(
    `UPDATE dealers SET rating = ?, rating_lead_count = rating_lead_count + ? WHERE id = ?`
  ).bind(newRating, countsTowardGrace, partnerId).run();
  await env.DB.prepare(
    `INSERT INTO partner_rating_events (partner_id, partner_lead_id, type, delta, rating_after) VALUES (?, ?, ?, ?, ?)`
  ).bind(partnerId, partnerLeadId ?? null, type, delta, newRating).run();
}

function verifyRatingTypeForElapsed(hours, cfg) {
  if (hours <= 1) return ['verify_0to1h', cfg.rating_delta_verify_0_1h];
  if (hours <= 3) return ['verify_1to3h', cfg.rating_delta_verify_1_3h];
  if (hours <= 8) return ['verify_3to8h', cfg.rating_delta_verify_3_8h];
  if (hours <= 24) return ['verify_8to24h', cfg.rating_delta_verify_8_24h];
  return ['verify_timeout', cfg.rating_delta_verify_timeout];
}

// ── Partner network: fee lifecycle (LEGACY) ────────────────────────
// Legacy only: under the White Glove model dealers pay nothing, so no new
// fee rows are created (see the guard at the createPendingFee call site in
// verifyLead). createPendingFee/markFeeOwed still serve pre-existing rows
// for partners who agreed fee terms before the model change.
async function createPendingFee(env, partnerLeadId, partner) {
  await env.DB.prepare(`
    INSERT INTO partner_fees (partner_lead_id, partner_id, fee_type, fee_amount, fee_percent, fee_percent_basis, dollar_amount, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')
  `).bind(
    partnerLeadId, partner.id, partner.fee_type,
    partner.fee_type === 'flat' ? partner.fee_amount : null,
    partner.fee_type === 'percent' ? partner.fee_amount : null,
    partner.fee_type === 'percent' ? partner.fee_percent_basis : null,
    partner.fee_type === 'flat' ? partner.fee_amount : null,
  ).run();
}

// won_delivered only (not won_delivery_pending) flips a fee to owed, per spec.
async function markFeeOwed(env, partnerLeadId, cfg) {
  await env.DB.prepare(`
    UPDATE partner_fees SET status = 'owed', owed_at = datetime('now'), due_date = datetime('now', '+' || ? || ' days')
    WHERE partner_lead_id = ? AND status = 'pending'
  `).bind(cfg.fee_due_days, partnerLeadId).run();
}

// ── Partner network: lifecycle email engine ────────────────────────
// AI content is always grounded in listing_snapshot (the real Auto.dev
// record frozen at interest time) — never free text — per Section 12.
// Approve-before-send is ON at launch: every generated email lands in
// partner_lifecycle_email_queue as 'pending' and Jeff approves it from the
// admin dashboard before Brevo ever sends it.
const LIFECYCLE_TEMPLATE_BY_STATUS = {
  test_drive_scheduled: 'test_drive_prep',
  still_shopping: 'still_shopping',
  won_delivered: 'won',
  won_delivery_pending: 'won',
  lost: 'lost',
};
const WHITE_GLOVE_TEMPLATES = new Set(['test_drive_prep', 'test_drive_followup', 'still_shopping', 'lost']);

async function generateLifecycleEmailContent(env, partnerLead, templateKey) {
  const listing = safeJsonParse(partnerLead.listing_snapshot, {});
  const car = `${listing.year || ''} ${listing.make || ''} ${listing.model || ''} ${listing.trim || ''}`.trim();
  const promptByTemplate = {
    test_drive_prep: `Write a short, warm email to a car buyer named ${partnerLead.buyer_name} about their upcoming test drive of a ${car}. Give 3-4 specific, concrete things to look for, check, or ask about on THIS test drive, grounded in real characteristics/common issues of this specific year/make/model/trim. Keep it concise and friendly, signed "The TheExactMatch team".`,
    test_drive_followup: `Write a short, warm "how did the test drive go?" follow-up email to ${partnerLead.buyer_name} about the ${car} they test drove. Invite them to reply with questions or next steps.`,
    still_shopping: `Write a short, encouraging email to ${partnerLead.buyer_name}, who is still deciding about the ${car}. Let them know we're still here to help and to check their TheExactMatch report for their other matched options.`,
    won: `Write a short, warm congratulations email to ${partnerLead.buyer_name} on taking delivery (or soon taking delivery) of their ${car}. Thank them, and politely ask for a review.`,
    lost: `Write a short, understanding email to ${partnerLead.buyer_name}, whose interest in the ${car} didn't work out (reason: ${partnerLead.lost_reason || 'other'}${partnerLead.lost_reason_notes ? ' — ' + partnerLead.lost_reason_notes : ''}). Acknowledge it kindly and offer next-step help matched to that reason: wrong_car -> offer to re-match them with other options; price -> offer to explore more budget-friendly options; other -> keep it open and inviting.`,
  };
  const prompt = promptByTemplate[templateKey];
  if (!prompt) throw new Error(`Unknown lifecycle template ${templateKey}`);

  const tool = {
    name: 'record_email', description: 'Record the generated email subject and body.', strict: true,
    input_schema: {
      type: 'object',
      properties: {
        subject: { type: 'string' },
        html: { type: 'string', description: 'Inner HTML only (e.g. <p> tags) — no <html>/<body>, it gets wrapped in the branded template.' },
      },
      required: ['subject', 'html'],
    },
  };
  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({
      model: 'claude-sonnet-4-6', max_tokens: 1024,
      tools: [tool], tool_choice: { type: 'tool', name: 'record_email' },
      messages: [{ role: 'user', content: prompt }],
    }),
  });
  if (!res.ok) throw new Error(`Claude API error (lifecycle email): HTTP ${res.status}`);
  const data = await res.json();
  const toolUse = (data.content || []).find(b => b.type === 'tool_use');
  if (!toolUse) throw new Error('Claude did not return a tool_use block for lifecycle email');
  return toolUse.input;
}

async function queueLifecycleEmail(env, partnerLead, templateKey, cfg) {
  if (!partnerLead.buyer_email) return;
  if (partnerLead.last_lifecycle_email_sent_at) {
    const hoursSince = (Date.now() - new Date(partnerLead.last_lifecycle_email_sent_at + 'Z').getTime()) / 3600000;
    if (hoursSince < cfg.lifecycle_email_dedupe_hours) return; // de-dupe window still open
  }

  const { subject, html } = await generateLifecycleEmailContent(env, partnerLead, templateKey);
  const whiteGlove = WHITE_GLOVE_TEMPLATES.has(templateKey);
  const listing = safeJsonParse(partnerLead.listing_snapshot, {});
  const wgFee = whiteGlove ? computeWhiteGloveFee(listing.price) : null;
  const fullHtml = brandedEmailHtml(`
    ${html}
    ${whiteGlove ? `<p style="margin-top:1.5rem;padding-top:1rem;border-top:1px solid #DDD8CC;font-size:.85rem">
      Want extra hand-holding on this one? Ask about <strong>White Glove</strong> service${wgFee ? ` (from $${wgFee})` : ''} — we manage the whole process for you.</p>` : ''}
  `);

  // Newest status change wins: any not-yet-sent draft for this lead is superseded.
  await env.DB.prepare(`UPDATE partner_lifecycle_email_queue SET status = 'rejected' WHERE partner_lead_id = ? AND status = 'pending'`).bind(partnerLead.id).run();
  await env.DB.prepare(`
    INSERT INTO partner_lifecycle_email_queue (partner_lead_id, template_key, to_email, subject, html, white_glove, status)
    VALUES (?, ?, ?, ?, ?, ?, 'pending')
  `).bind(partnerLead.id, templateKey, partnerLead.buyer_email, subject, fullHtml, whiteGlove ? 1 : 0).run();

  await env.DB.prepare(`UPDATE partner_leads SET last_lifecycle_email_sent_at = datetime('now') WHERE id = ?`).bind(partnerLead.id).run();

  await sendBrevoEmail(env, {
    to: 'theexactmatch@gmail.com',
    subject: `Review needed: buyer lifecycle email (${templateKey})`,
    html: brandedEmailHtml(`<p>A new AI-drafted lifecycle email for <strong>${escapeHtml(partnerLead.buyer_name || '')}</strong> is waiting for your approval.</p><p><a href="https://theexactmatch.com/Dealerportal.html">Review in dashboard →</a></p>`),
  }).catch(err => console.error('lifecycle email admin-notify failed', partnerLead.id, err));
}

async function sendLifecycleEmailForStatus(env, partnerLead, cfg) {
  const templateKey = LIFECYCLE_TEMPLATE_BY_STATUS[partnerLead.status];
  if (!templateKey) return;
  await queueLifecycleEmail(env, partnerLead, templateKey, cfg).catch(err => console.error('queueLifecycleEmail failed', partnerLead.id, err));
}

// ── Partner network: verification + buyer comms emails ─────────────
async function sendPartnerVerifyReminder(env, lead, escalated) {
  const partner = await env.DB.prepare('SELECT * FROM dealers WHERE id = ?').bind(lead.partner_id).first();
  if (!partner) return;
  const listing = safeJsonParse(lead.listing_snapshot, {});
  await sendBrevoEmail(env, {
    to: partner.email,
    subject: `Reminder: please verify the ${listing.year || ''} ${listing.make || ''} ${listing.model || ''}`,
    html: brandedEmailHtml(`
      <p>Hey ${escapeHtml(partner.name)},</p>
      <p>Just a reminder — a buyer is waiting to hear whether this vehicle is still available. Please verify in your Partner Portal dashboard.</p>
      <p><a href="https://theexactmatch.com/Dealerportal.html#partner-portal" style="color:#C09A5B">Verify now →</a></p>
    `),
  }).catch(err => console.error('verify reminder email failed', lead.id, err));

  if (escalated) {
    await sendBrevoEmail(env, {
      to: 'theexactmatch@gmail.com',
      subject: `⚠ Partner hasn't verified in 8h — please call/text ${partner.name}`,
      html: brandedEmailHtml(`<p><strong>${escapeHtml(partner.name)}</strong> (${escapeHtml(partner.dealership_name)}, ${escapeHtml(partner.phone || 'no phone on file')}) hasn't verified partner_leads.id=${lead.id} in 8 hours. Please reach out directly.</p>`),
    }).catch(err => console.error('verify escalation email failed', lead.id, err));
  }
}

async function sendBuyerHoldingEmail(env, lead) {
  if (!lead.buyer_email) return;
  const listing = safeJsonParse(lead.listing_snapshot, {});
  await sendBrevoEmail(env, {
    to: lead.buyer_email,
    subject: `Still confirming availability on the ${listing.year || ''} ${listing.make || ''} ${listing.model || ''}`,
    html: brandedEmailHtml(`<p>Hey ${escapeHtml(lead.buyer_name || '')},</p><p>We're still confirming this vehicle is available — thanks for your patience, we'll be in touch shortly.</p>`),
  }).catch(err => console.error('buyer holding email failed', lead.id, err));
}

async function sendBuyerRerouteEmail(env, lead) {
  if (!lead.buyer_email) return;
  const report = await env.DB.prepare(`
    SELECT find_car_reports.report_code FROM report_vehicles
    JOIN find_car_reports ON find_car_reports.id = report_vehicles.report_id
    WHERE report_vehicles.id = ?
  `).bind(lead.report_vehicle_id).first();
  await sendBrevoEmail(env, {
    to: lead.buyer_email,
    subject: `Couldn't confirm that one — here are your other options`,
    html: brandedEmailHtml(`
      <p>Hey ${escapeHtml(lead.buyer_name || '')},</p>
      <p>We weren't able to confirm that specific vehicle in time, so we don't want to keep you waiting on it. The good news: you had other strong matches in your report.</p>
      ${report ? `<p><a href="https://theexactmatch.com/reports/${escapeHtml(report.report_code)}">See your other options →</a></p>` : ''}
    `),
  }).catch(err => console.error('buyer reroute email failed', lead.id, err));
}

async function sendPartnerStatusNudge(env, lead, isStillShopping) {
  const partner = await env.DB.prepare('SELECT * FROM dealers WHERE id = ?').bind(lead.partner_id).first();
  if (!partner) return;
  await sendBrevoEmail(env, {
    to: partner.email,
    subject: isStillShopping ? 'Any update on this still-shopping buyer?' : 'Please update this deal\'s status',
    html: brandedEmailHtml(`
      <p>Hey ${escapeHtml(partner.name)},</p>
      <p>Could you update the status on partner lead #${lead.id} in your dashboard? Keeping it current helps us keep buyers in the loop.</p>
      <p><a href="https://theexactmatch.com/Dealerportal.html#partner-portal" style="color:#C09A5B">Update status →</a></p>
    `),
  }).catch(err => console.error('status nudge email failed', lead.id, err));
}

// ── Partner network: scheduled sweep (verification ladders, buyer
// comms ladder, status nudges, went-dark, timed test-drive follow-up) ──
// Runs on the frequent cron (every 15 min); the existing daily cron keeps
// doing cleanupStaleRecords. Kept as one pass over all non-terminal leads
// rather than per-lead scheduled tasks — simplest correct thing at this scale.
async function sweepPartnerTimers(env) {
  const cfg = await getPartnerConfig(env);

  const { results: awaitingVerify } = await env.DB.prepare(
    `SELECT * FROM partner_leads WHERE status IN ('interested', 'pending_verification')`
  ).all();

  for (const lead of awaitingVerify) {
    const hoursElapsed = (Date.now() - new Date(lead.interested_at + 'Z').getTime()) / 3600000;

    if (hoursElapsed >= cfg.verify_reminder_3h_hours && !lead.verify_reminder_3h_sent_at) {
      await sendPartnerVerifyReminder(env, lead, false);
      await env.DB.prepare(`UPDATE partner_leads SET verify_reminder_3h_sent_at = datetime('now') WHERE id = ?`).bind(lead.id).run();
    }
    if (hoursElapsed >= cfg.verify_reminder_8h_hours && !lead.verify_admin_escalated_at) {
      await sendPartnerVerifyReminder(env, lead, true);
      await env.DB.prepare(`UPDATE partner_leads SET verify_admin_escalated_at = datetime('now') WHERE id = ?`).bind(lead.id).run();
    }
    if (hoursElapsed >= cfg.verify_timeout_hours && !lead.verify_timed_out_at) {
      await env.DB.prepare(`
        UPDATE partner_leads SET status = 'lost', lost_reason = 'other',
          lost_reason_notes = 'Partner never verified availability (timed out).',
          verify_timed_out_at = datetime('now'), lost_at = datetime('now')
        WHERE id = ?
      `).bind(lead.id).run();
      await applyPartnerRatingDelta(env, lead.partner_id, lead.id, 'verify_timeout', cfg.rating_delta_verify_timeout, cfg);
      await mirrorPartnerLeadToCrm(env, lead, 'Partner never verified availability (timed out).', 'closed_lost').catch(err => console.error('CRM mirror failed', lead.id, err));
    }

    if (hoursElapsed >= cfg.buyer_holding_email_hours && !lead.buyer_holding_email_sent_at) {
      await sendBuyerHoldingEmail(env, lead);
      await env.DB.prepare(`UPDATE partner_leads SET buyer_holding_email_sent_at = datetime('now') WHERE id = ?`).bind(lead.id).run();
    }
    if (hoursElapsed >= cfg.buyer_reroute_hours && !lead.buyer_reroute_email_sent_at) {
      await sendBuyerRerouteEmail(env, lead);
      await env.DB.prepare(`UPDATE partner_leads SET buyer_reroute_email_sent_at = datetime('now') WHERE id = ?`).bind(lead.id).run();
    }
  }

  const { results: activeLeads } = await env.DB.prepare(
    `SELECT * FROM partner_leads WHERE status NOT IN ('interested', 'pending_verification', 'won_delivered', 'won_delivery_pending', 'lost')`
  ).all();

  for (const lead of activeLeads) {
    if (!lead.verified_at) continue;
    const sinceVerifiedHours = (Date.now() - new Date(lead.verified_at + 'Z').getTime()) / 3600000;

    if (lead.status === 'still_shopping') {
      const lastNudge = lead.status_nudge_still_shopping_last_sent_at || lead.verified_at;
      const daysSinceNudge = (Date.now() - new Date(lastNudge + 'Z').getTime()) / 86400000;
      if (daysSinceNudge >= cfg.status_nudge_still_shopping_days) {
        await sendPartnerStatusNudge(env, lead, true);
        await env.DB.prepare(`UPDATE partner_leads SET status_nudge_still_shopping_last_sent_at = datetime('now') WHERE id = ?`).bind(lead.id).run();
      }
      continue;
    }

    if (sinceVerifiedHours >= cfg.status_nudge_24h_hours && !lead.status_nudge_24h_sent_at) {
      await sendPartnerStatusNudge(env, lead, false);
      await env.DB.prepare(`UPDATE partner_leads SET status_nudge_24h_sent_at = datetime('now') WHERE id = ?`).bind(lead.id).run();
    }
    if (sinceVerifiedHours >= cfg.status_nudge_3d_hours && !lead.status_nudge_3d_sent_at) {
      await sendPartnerStatusNudge(env, lead, false);
      await env.DB.prepare(`UPDATE partner_leads SET status_nudge_3d_sent_at = datetime('now') WHERE id = ?`).bind(lead.id).run();
    }
    if (lead.status_nudge_3d_sent_at) {
      const hoursSinceThat = (Date.now() - new Date(lead.status_nudge_3d_sent_at + 'Z').getTime()) / 3600000;
      if (hoursSinceThat >= cfg.status_nudge_3d_hours) {
        const already = await env.DB.prepare(`SELECT 1 FROM partner_rating_events WHERE partner_lead_id = ? AND type = 'went_dark'`).bind(lead.id).first();
        if (!already) await applyPartnerRatingDelta(env, lead.partner_id, lead.id, 'went_dark', cfg.rating_delta_went_dark, cfg);
      }
    }

    if (lead.status === 'test_drive_scheduled' && lead.test_drive_scheduled_at) {
      const hoursSinceTD = (Date.now() - new Date(lead.test_drive_scheduled_at + 'Z').getTime()) / 3600000;
      if (hoursSinceTD >= 24) await queueLifecycleEmail(env, lead, 'test_drive_followup', cfg).catch(err => console.error('test-drive followup email failed', lead.id, err));
    }
  }
}

// ── Partner network: partner-facing dashboard endpoints ────────────
function maskBuyerContactIfLocked(lead) {
  const locked = ['interested', 'pending_verification'].includes(lead.status);
  return locked ? { ...lead, buyer_name: null, buyer_email: null, buyer_phone: null } : lead;
}

// Buyer's original Find My Car intake (budget/financing/trade/credit) —
// joined in read-only for the Active/Closed Deals expand view. Not masked
// pre-verification like buyer_name/email/phone: it's shopping context, not
// a contact channel a partner could use to route around us.
async function partnerLeadsList(request, env, params, partner) {
  const { results } = await env.DB.prepare(`
    SELECT partner_leads.*,
      find_car_leads.budget_min, find_car_leads.budget_max, find_car_leads.payment_method,
      find_car_leads.credit_range, find_car_leads.desired_monthly_min, find_car_leads.desired_monthly_max,
      find_car_leads.down_payment, find_car_leads.trade_in, find_car_leads.current_vehicle,
      find_car_leads.current_like, find_car_leads.current_change, find_car_leads.priorities,
      find_car_leads.specific_needs, find_car_leads.considering, find_car_leads.anything_else,
      find_car_leads.timeline, find_car_leads.max_mileage, find_car_leads.vehicle_type,
      find_car_leads.size_preference, find_car_leads.condition
    FROM partner_leads
    LEFT JOIN report_vehicles ON report_vehicles.id = partner_leads.report_vehicle_id
    LEFT JOIN find_car_reports ON find_car_reports.id = report_vehicles.report_id
    LEFT JOIN find_car_leads ON find_car_leads.id = find_car_reports.find_lead_id
    WHERE partner_leads.partner_id = ?
    ORDER BY partner_leads.created_at DESC
  `).bind(partner.id).all();
  return json({ leads: results.map(maskBuyerContactIfLocked) });
}

async function partnerVerifyLead(request, env, params, partner, token, ctx) {
  const lead = await env.DB.prepare('SELECT * FROM partner_leads WHERE id = ? AND partner_id = ?').bind(+params.id, partner.id).first();
  if (!lead) return json({ error: 'Lead not found.' }, 404);
  if (!['interested', 'pending_verification'].includes(lead.status)) return json({ error: 'This lead is not awaiting verification.' }, 400);

  const cfg = await getPartnerConfig(env);
  let stillListed = null;
  if (lead.vehicle_vin) {
    const fresh = await getAutodevListingByVin(env, lead.vehicle_vin, { leadId: lead.id });
    stillListed = !!fresh;
  }

  const hoursElapsed = (Date.now() - new Date(lead.interested_at + 'Z').getTime()) / 3600000;
  const [ratingType, delta] = verifyRatingTypeForElapsed(hoursElapsed, cfg);

  await env.DB.prepare(`UPDATE partner_leads SET status = 'verified', verified_at = datetime('now'), updated_at = datetime('now') WHERE id = ?`).bind(lead.id).run();
  await applyPartnerRatingDelta(env, partner.id, lead.id, ratingType, delta, cfg);
  if (stillListed === false) await applyPartnerRatingDelta(env, partner.id, lead.id, 'stale_car', cfg.rating_delta_stale_car, cfg);
  // No dealer fees under the White Glove model (2026-11-18): a fee row is
  // only created when the partner actually has fee terms on record
  // (legacy applications from before the model change). New partners have
  // no fee terms, so no row is created and nothing can ever flip to owed.
  if (partner.fee_type && partner.fee_amount > 0) await createPendingFee(env, lead.id, partner);

  if (ctx) {
    ctx.waitUntil(mirrorPartnerLeadToCrm(
      env, lead, 'Partner verified the vehicle is available.', 'negotiation',
      { dealer_id: partner.id, dealer_name: partner.dealership_name }
    ).catch(err => console.error('CRM mirror failed', lead.id, err)));
  }

  return json({ success: true, still_listed: stillListed, buyer: { name: lead.buyer_name, email: lead.buyer_email, phone: lead.buyer_phone } });
}

// Distinct from verifyLead: the partner is telling us this specific match is
// NOT actually available (spot inventory already sold, listing stale, etc.)
// rather than just being slow to confirm — feeds the "stale/already-sold
// match" rating signal explicitly rather than only inferring it from our
// own single-VIN re-pull.
async function partnerReportUnavailable(request, env, params, partner, token, ctx) {
  const lead = await env.DB.prepare('SELECT * FROM partner_leads WHERE id = ? AND partner_id = ?').bind(+params.id, partner.id).first();
  if (!lead) return json({ error: 'Lead not found.' }, 404);
  if (!['interested', 'pending_verification'].includes(lead.status)) return json({ error: 'This lead is not awaiting verification.' }, 400);

  const cfg = await getPartnerConfig(env);
  await env.DB.prepare(`
    UPDATE partner_leads SET status = 'lost', lost_reason = 'wrong_car',
      lost_reason_notes = 'Partner reported this specific vehicle is no longer available.', lost_at = datetime('now'), updated_at = datetime('now')
    WHERE id = ?
  `).bind(lead.id).run();
  await applyPartnerRatingDelta(env, partner.id, lead.id, 'stale_car', cfg.rating_delta_stale_car, cfg);

  if (ctx) ctx.waitUntil(mirrorPartnerLeadToCrm(env, lead, 'Partner reported the vehicle is no longer available.', 'closed_lost').catch(err => console.error('CRM mirror failed', lead.id, err)));
  return json({ success: true });
}

const PARTNER_LEAD_VALID_NEXT_STATUSES = ['video_sent', 'test_drive_scheduled', 'negotiations', 'still_shopping', 'won_delivered', 'won_delivery_pending', 'lost'];
const PARTNER_LEAD_TERMINAL = ['won_delivered', 'won_delivery_pending', 'lost'];

async function partnerUpdateLeadStatus(request, env, params, partner, token, ctx) {
  const lead = await env.DB.prepare('SELECT * FROM partner_leads WHERE id = ? AND partner_id = ?').bind(+params.id, partner.id).first();
  if (!lead) return json({ error: 'Lead not found.' }, 404);
  if (PARTNER_LEAD_TERMINAL.includes(lead.status)) return json({ error: 'This lead has already reached a terminal status.' }, 400);

  const body = await request.json().catch(() => ({}));
  const newStatus = body.status;
  if (!PARTNER_LEAD_VALID_NEXT_STATUSES.includes(newStatus)) return json({ error: 'Invalid status.' }, 400);
  if (newStatus === 'lost' && !body.lost_reason) return json({ error: 'A lost reason is required.' }, 400);
  if (newStatus === 'test_drive_scheduled' && !['home', 'dealership'].includes(body.test_drive_location)) {
    return json({ error: 'Test drive location (home/dealership) is required.' }, 400);
  }

  const cfg = await getPartnerConfig(env);
  const sets = ['status = ?', `${newStatus}_at = datetime('now')`, `updated_at = datetime('now')`];
  const values = [newStatus];
  if (newStatus === 'test_drive_scheduled') { sets.push('test_drive_location = ?'); values.push(body.test_drive_location); }
  if (newStatus === 'lost') { sets.push('lost_reason = ?', 'lost_reason_notes = ?'); values.push(body.lost_reason, body.lost_reason_notes || null); }
  values.push(lead.id);
  await env.DB.prepare(`UPDATE partner_leads SET ${sets.join(', ')} WHERE id = ?`).bind(...values).run();

  const followedNudge = !!(lead.status_nudge_24h_sent_at || lead.status_nudge_3d_sent_at || lead.status_nudge_still_shopping_last_sent_at);
  await applyPartnerRatingDelta(
    env, partner.id, lead.id,
    followedNudge ? 'update_after_nudge' : 'update_no_nudge',
    followedNudge ? cfg.rating_delta_update_after_nudge : cfg.rating_delta_update_no_nudge,
    cfg
  );

  const updatedLead = { ...lead, status: newStatus, test_drive_location: body.test_drive_location, lost_reason: body.lost_reason, lost_reason_notes: body.lost_reason_notes };

  if (PARTNER_LEAD_TERMINAL.includes(newStatus)) {
    if (newStatus === 'won_delivered') {
      await markFeeOwed(env, lead.id, cfg);
      if (!followedNudge && lead.verified_at) {
        const verifyHours = (new Date(lead.verified_at + 'Z') - new Date(lead.interested_at + 'Z')) / 3600000;
        if (verifyHours <= 1) await applyPartnerRatingDelta(env, partner.id, lead.id, 'clean_cycle', cfg.rating_delta_clean_cycle, cfg);
      }
    }
    const stage = newStatus === 'lost' ? 'closed_lost' : 'closed_won';
    if (ctx) {
      ctx.waitUntil(mirrorPartnerLeadToCrm(
        env, lead, `Status: ${newStatus}${newStatus === 'lost' ? ' (' + body.lost_reason + ')' : ''}`, stage
      ).catch(err => console.error('CRM mirror failed', lead.id, err)));
    }
  } else if (ctx) {
    ctx.waitUntil(mirrorPartnerLeadToCrm(env, lead, `Status: ${newStatus}`, null).catch(err => console.error('CRM mirror failed', lead.id, err)));
  }

  if (ctx) ctx.waitUntil(sendLifecycleEmailForStatus(env, updatedLead, cfg).catch(err => console.error('lifecycle email failed', lead.id, err)));

  return json({ success: true });
}

// Free-text working notes on a lead — independent of status, usable from
// both the Verify Availability and Active Deals tabs.
async function partnerUpdateLeadNotes(request, env, params, partner) {
  const lead = await env.DB.prepare('SELECT id FROM partner_leads WHERE id = ? AND partner_id = ?').bind(+params.id, partner.id).first();
  if (!lead) return json({ error: 'Lead not found.' }, 404);

  const body = await request.json().catch(() => ({}));
  await env.DB.prepare(`UPDATE partner_leads SET notes = ?, updated_at = datetime('now') WHERE id = ?`)
    .bind((body.notes || '').trim() || null, lead.id).run();
  return json({ success: true });
}

// Fees & Payouts tab: every fee row this partner has earned, with the
// originating vehicle for context.
async function partnerFeesList(request, env, params, partner) {
  const { results } = await env.DB.prepare(`
    SELECT partner_fees.*, partner_leads.id AS partner_lead_id, partner_leads.listing_snapshot,
      partner_leads.status AS lead_status, partner_leads.buyer_name
    FROM partner_fees
    JOIN partner_leads ON partner_leads.id = partner_fees.partner_lead_id
    WHERE partner_fees.partner_id = ?
    ORDER BY partner_fees.created_at DESC
  `).bind(partner.id).all();

  const now = Date.now();
  return json({
    fees: results.map(f => ({
      ...f,
      overdue: f.status === 'owed' && !!f.due_date && new Date(f.due_date + 'Z').getTime() < now,
    })),
  });
}

const FEE_NOT_REQUESTED_REASONS = ['waiting_paperwork', 'waiting_title', 'waiting_on_accounting', 'other'];

// Dealer-facing half of the payout loop: mark "I submitted a payout
// request" or record why not yet. Actually flipping a fee to 'paid' happens
// from the CRM once Jeff pays it — that write lands directly on this same
// partner_fees row from the other app, not through this endpoint.
async function partnerUpdateFeePayout(request, env, params, partner) {
  const fee = await env.DB.prepare('SELECT id FROM partner_fees WHERE id = ? AND partner_id = ?').bind(+params.id, partner.id).first();
  if (!fee) return json({ error: 'Fee not found.' }, 404);

  const body = await request.json().catch(() => ({}));
  if (body.action === 'mark_requested') {
    await env.DB.prepare(`
      UPDATE partner_fees SET payout_requested_at = datetime('now'), payout_not_requested_reason = NULL, payout_not_requested_notes = NULL WHERE id = ?
    `).bind(fee.id).run();
  } else if (body.action === 'set_reason') {
    if (!FEE_NOT_REQUESTED_REASONS.includes(body.reason)) return json({ error: 'Please choose a reason.' }, 400);
    await env.DB.prepare(`
      UPDATE partner_fees SET payout_requested_at = NULL, payout_not_requested_reason = ?, payout_not_requested_notes = ? WHERE id = ?
    `).bind(body.reason, (body.notes || '').trim() || null, fee.id).run();
  } else {
    return json({ error: 'Invalid action.' }, 400);
  }
  return json({ success: true });
}

// ── Partner network: public application (= signup, Section 4) ──────
const PARTNER_DEALERSHIP_TYPES = ['franchise_new_used', 'independent_used', 'used_superstore'];
const PARTNER_USED_SCOPES = ['all_makes', 'mostly_own_brand'];
const PARTNER_ROLES = ['salesperson', 'sales_manager', 'internet_bdc', 'gm'];
const PARTNER_CONTACT_METHODS = ['email', 'text', 'both'];

// Coverage target is one partner per brand per zone (Section 6) — overlap is
// same market+zone+brand for franchise reps; for independents/superstores
// (no single OEM brand to key on) it's same market+zone+dealership_type.
// Flagged for admin review, never auto-rejected.
async function computeOverlapFlag(env, { market, zone, dealershipType, brandsNew }) {
  if (!zone) return { flag: false, notes: null }; // unmapped market — nothing to compare against yet

  if (dealershipType === 'franchise_new_used' && brandsNew?.length) {
    const { results } = await env.DB.prepare(
      `SELECT id, dealership_name, brands_new FROM dealers WHERE status = 'active' AND market = ? AND zone = ? AND dealership_type = 'franchise_new_used'`
    ).bind(market, zone).all();
    for (const p of results) {
      const existingBrands = safeJsonParse(p.brands_new, []).map(b => (b || '').toLowerCase());
      const overlap = brandsNew.map(b => (b || '').toLowerCase()).filter(b => existingBrands.includes(b));
      if (overlap.length) return { flag: true, notes: `Overlaps with ${p.dealership_name} (partner #${p.id}) on: ${overlap.join(', ')}` };
    }
    return { flag: false, notes: null };
  }

  const { results } = await env.DB.prepare(
    `SELECT id, dealership_name FROM dealers WHERE status = 'active' AND market = ? AND zone = ? AND dealership_type = ?`
  ).bind(market, zone, dealershipType).all();
  if (results.length) return { flag: true, notes: `Overlaps with ${results.map(p => `${p.dealership_name} (#${p.id})`).join(', ')} — same zone, same dealership type.` };
  return { flag: false, notes: null };
}

function getClientIp(request) {
  return request.headers.get('CF-Connecting-IP') || 'unknown';
}

async function submitPartnerApplication(request, env) {
  const body = await request.json().catch(() => ({}));

  // Honeypot: a real applicant never fills this hidden field. Report success
  // without creating anything, so bots get no signal their submission failed.
  if (body.company_website) return json({ success: true });

  const ip = getClientIp(request);
  const cfg = await getPartnerConfig(env);
  const { count } = await env.DB.prepare(
    `SELECT COUNT(*) as count FROM partner_apply_attempts WHERE ip = ? AND created_at > datetime('now', '-1 hour')`
  ).bind(ip).first();
  if (count >= cfg.apply_rate_limit_per_ip_per_hour) {
    return json({ error: 'Too many applications from this connection recently. Please try again later.' }, 429);
  }
  await env.DB.prepare('INSERT INTO partner_apply_attempts (ip) VALUES (?)').bind(ip).run();

  const name       = (body.full_name || '').trim();
  const email      = (body.email || '').trim().toLowerCase();
  const password   = body.password || '';
  const phone      = (body.phone || '').trim();
  const dealership_name = (body.dealership_name || '').trim();
  const zip        = (body.zip || '').trim();
  const city       = (body.city || '').trim();
  const state      = (body.state || '').trim();
  const dealership_type = body.dealership_type;
  const used_scope = body.used_scope;
  // Job title at the dealership (salesperson/sales_manager/internet_bdc/gm) —
  // stored as contact_role, distinct from dealers.role which is the account's
  // permission level ('dealer' | 'admin').
  const contact_role = body.role;
  const monthly_units = body.monthly_units != null ? +body.monthly_units : null;
  const lead_contact_method = body.lead_contact_method;

  if (!name || !email || !password || !phone || !dealership_name || !zip) {
    return json({ error: 'All required fields must be filled in.' }, 400);
  }
  if (!EMAIL_RE.test(email)) return json({ error: 'Invalid email address.' }, 400);
  if (password.length < 8) return json({ error: 'Password must be at least 8 characters.' }, 400);
  if (!PARTNER_DEALERSHIP_TYPES.includes(dealership_type)) return json({ error: 'Invalid dealership type.' }, 400);
  if (!PARTNER_USED_SCOPES.includes(used_scope)) return json({ error: 'Invalid used-inventory scope.' }, 400);
  if (!PARTNER_ROLES.includes(contact_role)) return json({ error: 'Invalid role.' }, 400);
  if (!PARTNER_CONTACT_METHODS.includes(lead_contact_method)) return json({ error: 'Invalid contact method.' }, 400);
  if (!body.agreed_terms) return json({ error: 'You must agree to the terms to apply.' }, 400);

  const brands_new = dealership_type === 'franchise_new_used' ? JSON.stringify(body.brands_new || []) : null;

  const existing = await env.DB.prepare('SELECT id FROM dealers WHERE email = ?').bind(email).first();
  if (existing) return json({ error: 'An account with this email already exists.' }, 409);

  const { market, zone, unmapped } = await resolveZoneForZip(env, zip, city, state);
  const { flag: overlap_flag, notes: overlap_notes } = await computeOverlapFlag(env, {
    market, zone, dealershipType: dealership_type, brandsNew: brands_new ? JSON.parse(brands_new) : [],
  });

  const salt = randomHex(16);
  const hash = await hashPassword(password, salt);

  const result = await env.DB.prepare(`
    INSERT INTO dealers (
      name, email, password_hash, password_salt, phone, dealership_name, zip, city, state,
      market, zone, market_unmapped, dealership_type, brands_new, used_scope, contact_role, monthly_units,
      lead_contact_method, anything_else, overlap_flag, overlap_notes, status, agreed_terms_at, signup_ip
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', datetime('now'), ?)
  `).bind(
    name, email, hash, salt, phone, dealership_name, zip, city || null, state || null,
    market, zone, unmapped ? 1 : 0, dealership_type, brands_new, used_scope, contact_role, monthly_units,
    lead_contact_method, (body.anything_else || '').trim() || null, overlap_flag ? 1 : 0, overlap_notes,
    ip
  ).run();

  await sendBrevoEmail(env, {
    to: 'theexactmatch@gmail.com',
    subject: `New dealer partner application: ${dealership_name}`,
    html: brandedEmailHtml(`
      <p><strong>${escapeHtml(name)}</strong> (${escapeHtml(contact_role)}) at <strong>${escapeHtml(dealership_name)}</strong> applied to the partner network.</p>
      <p>Market: ${escapeHtml(market)}${zone ? ' / ' + escapeHtml(zone) : ' (unmapped)'}${overlap_flag ? '<br/><strong style="color:#9B2335">⚠ Overlap flagged — review before approving.</strong>' : ''}</p>
      <p><a href="https://theexactmatch.com/Dealerportal.html">Review in dashboard →</a></p>
    `),
  });

  await sendBrevoEmail(env, {
    to: email,
    subject: 'Thanks for applying to the TheExactMatch partner network',
    html: brandedEmailHtml(`
      <p>Hey ${escapeHtml(name)},</p>
      <p>Thanks for applying to the TheExactMatch Partner Network on behalf of ${escapeHtml(dealership_name)}. We review every application personally — we'll follow up soon.</p>
    `),
  }).catch(err => console.error('partner application confirmation email failed', email, err));

  return json({ success: true, result_id: result.meta.last_row_id });
}

// ── Admin review + management (partner applications are just dealers
// table rows with dealership_type set — same table, same tab) ──────
async function adminListPartners(request, env) {
  const { results } = await env.DB.prepare(`
    SELECT *, EXISTS(SELECT 1 FROM admin_seen_items WHERE section = 'dealers' AND item_id = dealers.id) as seen
    FROM dealers WHERE role != 'admin' ORDER BY created_at DESC
  `).all();
  return json({ partners: results.map(p => ({ ...p, seen: !!p.seen, brands_new: safeJsonParse(p.brands_new, []) })) });
}

async function adminGetPartner(request, env, params) {
  const partner = await env.DB.prepare('SELECT * FROM dealers WHERE id = ?').bind(+params.id).first();
  if (!partner) return json({ error: 'Partner not found.' }, 404);
  return json({ partner: { ...partner, brands_new: safeJsonParse(partner.brands_new, []) } });
}

async function adminApprovePartner(request, env, params) {
  const partner = await env.DB.prepare('SELECT * FROM dealers WHERE id = ?').bind(+params.id).first();
  if (!partner) return json({ error: 'Partner not found.' }, 404);
  if (partner.status !== 'pending') return json({ error: 'This application is not pending.' }, 400);

  await env.DB.prepare(`UPDATE dealers SET status = 'active', activated_at = datetime('now') WHERE id = ?`).bind(partner.id).run();

  await sendBrevoEmail(env, {
    to: partner.email,
    subject: "You're in — welcome to the TheExactMatch dealer partner network",
    html: brandedEmailHtml(`
      <p>Hey ${escapeHtml(partner.name)},</p>
      <p>Good news — you're approved. Your Dealer Portal account is live now, no separate signup needed: just log in with the email and password you applied with.</p>
      <p><a href="https://theexactmatch.com/Dealerportal.html" style="color:#C09A5B">Log in to your Dealer Portal →</a></p>
      <p>From here, matched buyer leads in your zone will route to you first. When a buyer expresses interest in one of your vehicles, you'll get an email — please verify availability as fast as you can (we aim for under an hour) since that's what unlocks the buyer's contact info to you.</p>
      <p>Quick recap of the Partner Network Terms you agreed to when you applied:</p>
      <ul style="padding-left:1.2rem;margin:.5rem 0 1rem">
        <li><strong>Free to join.</strong> No cost at this time — we'll tell you directly if that ever changes.</li>
        <li><strong>Speed matters.</strong> Verify buyer leads fast (ideally within the hour) and keep their status updated — slow or silent partners lose priority in the network.</li>
        <li><strong>No fees.</strong> Partner dealers pay nothing — no referral fee, no commission. Our revenue comes from the client, who pays us for our White Glove service only if they want the whole deal handled.</li>
        <li><strong>Customer satisfaction</strong> — we check in with referred buyers afterward, and continued partnership depends on how they're treated.</li>
        <li><strong>One partner per market/zone.</strong> If you ever move to a different dealership, just email us where you're headed and we'll confirm your new zone is open.</li>
        <li>Keep listings accurate, keep buyer info private, and either side can end the partnership at any time.</li>
      </ul>
      <p><a href="https://theexactmatch.com/partner-terms.html" style="color:#C09A5B">Read the full Partner Network Terms →</a></p>
      <p>Welcome aboard.</p>
    `),
  }).catch(err => console.error('partner activation email failed', partner.id, err));

  return json({ success: true });
}

const PARTNER_REJECT_REASONS = ['zone_already_covered', 'brand_already_covered', 'units_too_low', 'incomplete_unverifiable', 'other'];

async function adminRejectPartner(request, env, params) {
  const partner = await env.DB.prepare('SELECT * FROM dealers WHERE id = ?').bind(+params.id).first();
  if (!partner) return json({ error: 'Partner not found.' }, 404);
  if (partner.status !== 'pending') return json({ error: 'This application is not pending.' }, 400);

  const body = await request.json().catch(() => ({}));
  if (!PARTNER_REJECT_REASONS.includes(body.reason)) return json({ error: 'A rejection reason is required.' }, 400);

  await env.DB.prepare(`
    UPDATE dealers SET status = 'rejected', rejected_reason = ?, rejected_notes = ?, rejected_at = datetime('now') WHERE id = ?
  `).bind(body.reason, (body.notes || '').trim() || null, partner.id).run();

  const bodiesByReason = {
    zone_already_covered: `<p>Thanks so much for applying. Right now we're already fully covered in your zone for this network — but we'll keep your application on file, and if that changes we'll reach back out.</p>`,
    brand_already_covered: `<p>Thanks for applying. We're currently covered on your brand in your area — we'll keep your info on file in case that opens up.</p>`,
    units_too_low: `<p>Thanks for your interest. We're looking for partners moving a bit more volume right now to make the partnership worthwhile for everyone — we'd love to hear from you again down the road.</p>`,
    incomplete_unverifiable: `<p>Thanks for applying — we weren't able to verify a couple of details on your application. Feel free to reply to this email or resubmit with a bit more detail.</p>`,
    other: `<p>Thanks for applying to the TheExactMatch partner network.</p>`,
  };

  await sendBrevoEmail(env, {
    to: partner.email,
    subject: 'Your TheExactMatch partner application',
    html: brandedEmailHtml(`
      <p>Hey ${escapeHtml(partner.name)},</p>
      ${bodiesByReason[body.reason]}
      <p>If anything above doesn't sound right, just reply to this email.</p>
    `),
  }).catch(err => console.error('partner rejection email failed', partner.id, err));

  return json({ success: true });
}

// adminUpdateDealer and adminAutodevDealerLookup (both defined earlier,
// already dealers-table-based) now cover what adminUpdatePartner and
// adminPartnerAutodevLookup used to do separately — same table, same admin
// edit/lookup surface, no duplicate functions needed.

// Partner lead oversight, fee accounting (adminUpdateFee, including the
// referral_fee_collected CRM mirror), and lifecycle email approval used to
// live here — moved to the CRM Worker (crm/src/index.js), which now has a
// second D1 binding (DEALER_DB) onto this same dealer-portal database, so
// it can manage partner_leads/partner_fees/partner_lifecycle_email_queue
// directly. Creation of lifecycle-email rows stays here (queueLifecycleEmail)
// since that's tightly coupled to the lead lifecycle already happening in
// this Worker; fee rows are legacy-only now (createPendingFee is guarded —
// see verifyLead — and markFeeOwed only ever touches pre-existing rows).

// ── The Tape: daily market-intelligence ingestion ──────────────────
// Six independent sources feed market_items; each wrapped in
// runIngestionSource so one source's failure (dead scraper, API shape
// change) never blocks the others or the day's brief. market_source_status
// tracks last-success per source for the /market "sources" footer row.

function normalizeTaxonomyKey(brand, model) {
  // Auto.dev listings occasionally carry a non-string make/model (confirmed
  // live: a real listing threw "(model || '').trim is not a function" mid-
  // ingestion run) — String() coercion first so a stray number/object never
  // takes down the whole inventory-signals source.
  return `${String(brand ?? '').trim().toLowerCase()}|${String(model ?? '').trim().toLowerCase()}`;
}

function taxonomyLookup(brand, model) {
  return TAXONOMY[normalizeTaxonomyKey(brand, model)] || null;
}

// Display format from the spec: "{size} {body_style}" with a tier prefix
// when not mainstream, e.g. "midsize sedan", "luxury midsize SUV". size/tier
// can be null for a DOM bucket that got rolled up to a broader granularity
// (see rollupDomBySegment) — in that case just drop that part of the label
// rather than printing "null".
function segmentLabel({ body_style, size, tier }) {
  const bodyLabel = { sedan: 'sedan', suv_crossover: 'SUV', truck: 'truck', van: 'van', coupe_convertible: 'coupe/convertible', hatchback: 'hatchback' }[body_style] || body_style;
  const sizeLabel = size ? ({ subcompact: 'subcompact', compact: 'compact', midsize: 'midsize', fullsize: 'full-size' }[size] || size) : '';
  const tierPrefix = tier && tier !== 'mainstream' ? `${tier} ` : '';
  return `${tierPrefix}${sizeLabel ? sizeLabel + ' ' : ''}${bodyLabel}`;
}

function toSqliteDatetime(date) {
  return date.toISOString().slice(0, 19).replace('T', ' ');
}

async function recordSourceStatus(env, source, ok, error) {
  try {
    if (ok) {
      await env.DB.prepare(
        `INSERT INTO market_source_status (source, last_success_at) VALUES (?, datetime('now'))
         ON CONFLICT(source) DO UPDATE SET last_success_at = datetime('now')`
      ).bind(source).run();
    } else {
      await env.DB.prepare(
        `INSERT INTO market_source_status (source, last_error, last_error_at) VALUES (?, ?, datetime('now'))
         ON CONFLICT(source) DO UPDATE SET last_error = excluded.last_error, last_error_at = excluded.last_error_at`
      ).bind(source, String(error?.message || error || 'unknown error')).run();
    }
  } catch (err) {
    console.error('recordSourceStatus failed', source, err);
  }
}

async function runIngestionSource(env, source, fn) {
  try {
    await fn();
    await recordSourceStatus(env, source, true);
  } catch (err) {
    console.error(`[market] ingestion source "${source}" failed`, err?.stack || err);
    await recordSourceStatus(env, source, false, err);
  }
}

// ── NHTSA recalls ───────────────────────────────────────────────────
// recallsByVehicle requires make+model+modelYear — confirmed live, no
// wildcard/all-recalls-since-date endpoint exists. A full taxonomy sweep
// (~190 models x 2 years = ~380 fetches) blew through the Worker's
// per-invocation subrequest ceiling in production before any other source
// even got its first request in — every source shares ONE budget for the
// whole runMarketIngestion() call. This curated list of the highest-volume,
// Texas-relevant models keeps NHTSA's share small enough to leave headroom
// for the other five sources + synthesis in the same invocation.
const NHTSA_RECALL_WATCHLIST = [
  ['Toyota', 'Camry'], ['Toyota', 'RAV4'], ['Toyota', 'Highlander'], ['Toyota', 'Tacoma'],
  ['Honda', 'Accord'], ['Honda', 'CR-V'], ['Honda', 'Civic'],
  ['Ford', 'F-150'], ['Ford', 'Explorer'],
  ['Chevrolet', 'Silverado 1500'], ['Chevrolet', 'Tahoe'], ['Chevrolet', 'Equinox'],
  ['Ram', '1500'], ['Jeep', 'Grand Cherokee'], ['Nissan', 'Altima'],
];

function nhtsaModelYears() {
  const y = new Date().getFullYear();
  return [y, y - 1];
}

async function fetchNhtsaRecalls(make, model, modelYear) {
  const url = new URL('https://api.nhtsa.gov/recalls/recallsByVehicle');
  url.searchParams.set('make', make);
  url.searchParams.set('model', model);
  url.searchParams.set('modelYear', String(modelYear));
  const res = await fetch(url.toString());
  if (!res.ok) return [];
  const data = await res.json().catch(() => null);
  return Array.isArray(data?.results) ? data.results : [];
}

// NHTSA's ReportReceivedDate is "DD/MM/YYYY" (confirmed live), not ISO.
function parseNhtsaDate(str) {
  const m = /^(\d{2})\/(\d{2})\/(\d{4})$/.exec(str || '');
  if (!m) return null;
  const d = new Date(`${m[3]}-${m[2]}-${m[1]}T00:00:00Z`);
  return Number.isNaN(d.getTime()) ? null : d;
}

async function ingestNhtsaRecalls(env) {
  const years = nhtsaModelYears();
  const jobs = [];
  for (const [brand, model] of NHTSA_RECALL_WATCHLIST) {
    const taxonomy = taxonomyLookup(brand, model) || {};
    for (const year of years) jobs.push({ brand, model, taxonomy, year });
  }

  const cutoff = Date.now() - 7 * 24 * 3600 * 1000;
  const seenCampaigns = new Set();
  let inserted = 0;

  const BATCH_SIZE = 10;
  for (let i = 0; i < jobs.length; i += BATCH_SIZE) {
    const batch = jobs.slice(i, i + BATCH_SIZE);
    const results = await Promise.all(batch.map(job =>
      fetchNhtsaRecalls(job.brand, job.model, job.year).catch(() => []).then(recalls => ({ job, recalls }))
    ));

    for (const { job, recalls } of results) {
      for (const r of recalls) {
        if (seenCampaigns.has(r.NHTSACampaignNumber)) continue;
        const reportedAt = parseNhtsaDate(r.ReportReceivedDate);
        if (!reportedAt || reportedAt.getTime() < cutoff) continue;
        seenCampaigns.add(r.NHTSACampaignNumber);

        const existing = await env.DB.prepare(`SELECT id FROM market_items WHERE source = 'nhtsa' AND source_url = ?`)
          .bind(`https://www.nhtsa.gov/recalls?nhtsaId=${r.NHTSACampaignNumber}`).first();
        if (existing) continue;

        await env.DB.prepare(`
          INSERT INTO market_items (type, title, detail, source, source_url, brand, model, body_style, size, tier, electrified, region, ingested_at, expires_at)
          VALUES ('recall', ?, ?, 'nhtsa', ?, ?, ?, ?, ?, ?, 'none', 'national', datetime('now'), datetime('now', '+30 days'))
        `).bind(
          `${job.brand} ${job.model}: ${r.Component || 'Recall'}`,
          r.Summary || null,
          `https://www.nhtsa.gov/recalls?nhtsaId=${r.NHTSACampaignNumber}`,
          job.brand, job.model, job.taxonomy.body_style, job.taxonomy.size, job.taxonomy.tier
        ).run();
        inserted++;
      }
    }
  }
  console.log(`[market] nhtsa recalls: ${inserted} inserted from ${jobs.length} vehicle/year checks`);
}

// ── Auto.dev inventory signals (Houston/Austin) ────────────────────
// Anchored on a downtown zip per zone at a fixed radius — same shape as the
// existing searchAutodevListings zip+distance call, just unfiltered by
// make/model for a broad market read.
//
// DOM is computed ONLY from closed (sold/delisted) listings, never as a
// same-day snapshot of currently-active listings' current age — that metric
// is inherently noisy (a small active-listing pool, often <15 per segment/
// zone, means a few listings closing or posting can swing the average 20+
// days overnight; this was a known bug in an earlier version of this
// function). A listing is "closed" when it drops out of today's fetch after
// having been open; DOM = last confirmed day - first seen day.
const MARKET_INVENTORY_ANCHORS = {
  houston: { zip: '77002', distance: 30 },
  austin: { zip: '78701', distance: 30 },
};

// Minimum sample size to trust a bucket at its native granularity; below
// this, roll up to a broader bucket (drop tier, then drop size). Below the
// absolute floor even at the broadest (body_style-only) bucket, omit
// entirely rather than show a small-N number.
const DOM_MIN_PREFERRED_N = 15;
const DOM_ABSOLUTE_FLOOR_N = 8;

function autodevListingCreatedAt(raw) {
  const rawDate = raw.createdAt || raw.retailListing?.createdAt || raw.retailListing?.firstSeenDate || null;
  if (!rawDate) return null;
  const d = new Date(rawDate);
  return Number.isNaN(d.getTime()) ? null : d;
}

function daysBetweenDates(startDate, endDate) {
  return Math.round((new Date(endDate + 'T00:00:00Z').getTime() - new Date(startDate + 'T00:00:00Z').getTime()) / 86400000);
}

function domBucketAvg(idxs, rows) {
  const doms = idxs.map(i => rows[i].dom);
  const n = doms.length;
  return { dom: Math.round((doms.reduce((a, c) => a + c, 0) / n) * 10) / 10, n };
}

// Progressive rollup: emit the finest (body_style,size,tier) bucket where
// n >= DOM_MIN_PREFERRED_N; for the rest, re-group by (body_style,size) and
// emit those that clear the threshold; whatever's left rolls up to
// body_style alone, shown only if it clears the absolute floor.
function rollupDomBySegment(rows) {
  const out = [];

  const fullBuckets = new Map();
  rows.forEach((r, i) => {
    const key = `${r.body_style}|${r.size}|${r.tier}`;
    if (!fullBuckets.has(key)) fullBuckets.set(key, { body_style: r.body_style, size: r.size, tier: r.tier, idxs: [] });
    fullBuckets.get(key).idxs.push(i);
  });
  const leftoverAfterFull = [];
  for (const b of fullBuckets.values()) {
    if (b.idxs.length >= DOM_MIN_PREFERRED_N) out.push({ body_style: b.body_style, size: b.size, tier: b.tier, ...domBucketAvg(b.idxs, rows) });
    else leftoverAfterFull.push(...b.idxs);
  }

  const dropTierBuckets = new Map();
  leftoverAfterFull.forEach(i => {
    const r = rows[i];
    const key = `${r.body_style}|${r.size}`;
    if (!dropTierBuckets.has(key)) dropTierBuckets.set(key, { body_style: r.body_style, size: r.size, idxs: [] });
    dropTierBuckets.get(key).idxs.push(i);
  });
  const leftoverAfterDropTier = [];
  for (const b of dropTierBuckets.values()) {
    if (b.idxs.length >= DOM_MIN_PREFERRED_N) out.push({ body_style: b.body_style, size: b.size, tier: null, ...domBucketAvg(b.idxs, rows) });
    else leftoverAfterDropTier.push(...b.idxs);
  }

  const dropSizeBuckets = new Map();
  leftoverAfterDropTier.forEach(i => {
    const key = rows[i].body_style;
    if (!dropSizeBuckets.has(key)) dropSizeBuckets.set(key, { body_style: key, idxs: [] });
    dropSizeBuckets.get(key).idxs.push(i);
  });
  for (const b of dropSizeBuckets.values()) {
    if (b.idxs.length >= DOM_ABSOLUTE_FLOOR_N) out.push({ body_style: b.body_style, size: null, tier: null, ...domBucketAvg(b.idxs, rows) });
    // else: omit — even the broadest bucket doesn't clear the absolute floor.
  }

  return out;
}

async function ingestAutodevInventorySignals(env) {
  const today = new Date().toISOString().slice(0, 10);

  for (const [region, anchor] of Object.entries(MARKET_INVENTORY_ANCHORS)) {
    const { ok, data } = await autodevFetch(env, '/listings', {
      zip: anchor.zip, distance: anchor.distance, 'retailListing.used': 'true', limit: 50,
    });
    if (!ok || !Array.isArray(data?.data)) continue;

    const seenVins = new Set();
    for (const raw of data.data) {
      const listing = mapAutodevListing(raw, 0);
      if (!listing.vin) continue;
      seenVins.add(listing.vin);
      const taxonomy = taxonomyLookup(listing.make, listing.model);
      const createdAt = autodevListingCreatedAt(raw);
      const firstSeenDate = createdAt ? toSqliteDatetime(createdAt).slice(0, 10) : today;

      await env.DB.prepare(`
        INSERT INTO market_inventory_watch (vin, brand, model, body_style, size, tier, electrified, region, first_seen_date, last_seen_date)
        VALUES (?, ?, ?, ?, ?, ?, 'none', ?, ?, ?)
        ON CONFLICT(vin) DO UPDATE SET last_seen_date = excluded.last_seen_date, closed_date = NULL
      `).bind(listing.vin, listing.make, listing.model, taxonomy?.body_style ?? null, taxonomy?.size ?? null, taxonomy?.tier ?? null, region,
        firstSeenDate, today).run();
    }

    // Anything still marked open for this region that wasn't in today's
    // fetch just closed (sold or delisted) — this is the only place DOM
    // gets computed, from (last confirmed day - first seen day).
    const { results: openRows } = await env.DB.prepare(
      `SELECT vin, body_style, size, tier, first_seen_date, last_seen_date FROM market_inventory_watch
       WHERE region = ? AND closed_date IS NULL AND last_seen_date < ?`
    ).bind(region, today).all();

    for (const row of openRows) {
      if (seenVins.has(row.vin)) continue;
      const dom = Math.max(0, daysBetweenDates(row.first_seen_date, row.last_seen_date));
      await env.DB.prepare(`UPDATE market_inventory_watch SET closed_date = ? WHERE vin = ?`).bind(today, row.vin).run();
      if (row.body_style && row.size && row.tier) {
        await env.DB.prepare(`
          INSERT INTO market_closed_listings (vin, region, body_style, size, tier, dom, closed_date)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `).bind(row.vin, region, row.body_style, row.size, row.tier, dom, today).run();
      }
    }
  }

  const regionAvgDom = {};
  let domSegmentArray = [];
  for (const region of Object.keys(MARKET_INVENTORY_ANCHORS)) {
    const { results: closedRows } = await env.DB.prepare(
      `SELECT body_style, size, tier, dom FROM market_closed_listings WHERE region = ? AND closed_date > date('now', '-7 days')`
    ).bind(region).all();

    regionAvgDom[region] = closedRows.length >= DOM_ABSOLUTE_FLOOR_N
      ? Math.round((closedRows.reduce((s, r) => s + r.dom, 0) / closedRows.length) * 10) / 10
      : null;

    domSegmentArray = domSegmentArray.concat(rollupDomBySegment(closedRows).map(b => ({ ...b, region })));
  }

  // Week-over-week movers vs. yesterday's snapshot, surfaced as market_move
  // items so synthesis can call out "segment X now averaging Y days, up/down
  // from yesterday" without re-deriving it from raw rows itself. A ≥3-day
  // swing floor keeps ordinary day-to-day wobble from reading as a "move"
  // (the 7-day trailing average already smooths most of that out).
  const yesterday = await env.DB.prepare(
    `SELECT dom_by_segment FROM market_daily WHERE day < ? ORDER BY day DESC LIMIT 1`
  ).bind(today).first();
  const priorSegments = yesterday?.dom_by_segment ? JSON.parse(yesterday.dom_by_segment) : [];

  for (const seg of domSegmentArray) {
    const prior = priorSegments.find(p => p.region === seg.region && p.body_style === seg.body_style && p.size === seg.size && p.tier === seg.tier);
    if (!prior || prior.dom == null) continue;
    const delta = Math.round((seg.dom - prior.dom) * 10) / 10;
    if (Math.abs(delta) < 3) continue;
    const regionLabel = seg.region === 'houston' ? 'Houston' : 'Austin';
    await env.DB.prepare(`
      INSERT INTO market_items (type, title, detail, source, body_style, size, tier, electrified, region, direction, magnitude, ingested_at, expires_at)
      VALUES ('inventory_signal', ?, ?, 'autodev', ?, ?, ?, 'none', ?, ?, ?, datetime('now'), datetime('now', '+1 days'))
    `).bind(
      `${segmentLabel(seg)} inventory ${delta > 0 ? 'sitting longer' : 'moving faster'} in ${regionLabel}`,
      `Averaging ${seg.dom} days on market (7-day trailing, n=${seg.n}), ${delta > 0 ? 'up' : 'down'} from ${prior.dom} yesterday.`,
      seg.body_style, seg.size, seg.tier, seg.region, delta > 0 ? 'up' : 'down', delta
    ).run();
  }

  await env.DB.prepare(`
    INSERT INTO market_daily (day, hou_avg_dom, atx_avg_dom, dom_by_segment)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(day) DO UPDATE SET hou_avg_dom = excluded.hou_avg_dom, atx_avg_dom = excluded.atx_avg_dom, dom_by_segment = excluded.dom_by_segment
  `).bind(today, regionAvgDom.houston ?? null, regionAvgDom.austin ?? null, JSON.stringify(domSegmentArray)).run();
}

// ── Manheim Used Vehicle Value Index ────────────────────────────────
// Published monthly, no API — the Cox Automotive insights list page
// reliably links the latest post (confirmed live), which is then run
// through the same fetch-HTML-then-Claude-extract pattern already used
// for dealer listing scraping (extractListingWithClaude). Re-running this
// on days without a new post just re-extracts the same value/as-of month,
// which is exactly the "carry forward, don't fake movement" behavior the
// spec asks for.
async function ingestManheimIndex(env) {
  const listRes = await fetch('https://www.coxautoinc.com/insights/?insight_series=manheim-used-vehicle-index', {
    headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchTape/1.0)' },
  });
  if (!listRes.ok) throw new Error(`Cox Automotive insights list HTTP ${listRes.status}`);
  const listHtml = await listRes.text();
  const match = listHtml.match(/href="(https:\/\/www\.coxautoinc\.com\/insights\/manheim[^"]*)"/);
  if (!match) throw new Error('Could not find latest MUVVI post URL');
  const postUrl = match[1];

  const postRes = await fetch(postUrl, { headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchTape/1.0)' } });
  if (!postRes.ok) throw new Error(`MUVVI post fetch HTTP ${postRes.status}`);
  const cleaned = cleanHtmlText(await postRes.text()).slice(0, 8000);

  const tool = {
    name: 'record_muvvi',
    description: 'Record the Manheim Used Vehicle Value Index value reported in this article.',
    strict: true,
    input_schema: {
      type: 'object',
      properties: {
        index_value: { type: 'number', description: 'The current Manheim Used Vehicle Value Index numeric value (e.g. 212.9)' },
        as_of_month: { type: 'string', description: 'The month/period this index value is reported as-of, e.g. "June 2026"' },
        pct_change_yoy: { type: 'number', description: 'Year-over-year percent change if stated in the article, else 0' },
        found: { type: 'boolean', description: 'false if this article does not actually report an index value' },
      },
      required: ['index_value', 'as_of_month', 'pct_change_yoy', 'found'],
      additionalProperties: false,
    },
  };

  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({
      model: 'claude-sonnet-4-6', max_tokens: 300,
      tools: [tool], tool_choice: { type: 'tool', name: 'record_muvvi' },
      messages: [{ role: 'user', content: `Extract the Manheim Used Vehicle Value Index figure from this article.\n\n${cleaned}` }],
    }),
  });
  if (!res.ok) throw new Error(`Claude API error (MUVVI extraction): HTTP ${res.status}`);
  const data = await res.json();
  const result = (data.content || []).find(b => b.type === 'tool_use')?.input;
  if (!result?.found) throw new Error('MUVVI article did not contain a parseable index value');

  const today = new Date().toISOString().slice(0, 10);
  await env.DB.prepare(`
    INSERT INTO market_daily (day, used_index, used_index_asof)
    VALUES (?, ?, ?)
    ON CONFLICT(day) DO UPDATE SET used_index = excluded.used_index, used_index_asof = excluded.used_index_asof
  `).bind(today, result.index_value, result.as_of_month).run();

  if (result.pct_change_yoy) {
    const moveTitle = `Manheim index at ${result.index_value} (${result.as_of_month})`;
    // Same as-of month re-extracted again today (re-runs, or the monthly
    // post just hasn't changed yet) shouldn't add another ticker item.
    const existing = await env.DB.prepare(
      `SELECT id FROM market_items WHERE type = 'market_move' AND source = 'manheim' AND title = ? AND ingested_at > datetime('now', '-20 hours')`
    ).bind(moveTitle).first();
    if (!existing) {
      await env.DB.prepare(`
        INSERT INTO market_items (type, title, detail, source, source_url, direction, magnitude, region, ingested_at, expires_at)
        VALUES ('market_move', ?, ?, 'manheim', ?, ?, ?, 'national', datetime('now'), datetime('now', '+1 days'))
      `).bind(
        moveTitle,
        `${result.pct_change_yoy >= 0 ? 'Up' : 'Down'} ${Math.abs(result.pct_change_yoy)}% year-over-year.`,
        postUrl, result.pct_change_yoy >= 0 ? 'up' : 'down', result.pct_change_yoy
      ).run();
    }
  }
}

// ── Incentives ───────────────────────────────────────────────────────
// Best-effort: one public aggregator page (CarsDirect — Edmunds' incentive
// page 403s on any non-browser client and isn't worth fighting), run
// through the same fetch-then-Claude-extract pattern as Manheim above.
// One row per offer; `source` already makes this swappable for another
// aggregator later without a schema change, per the spec.
function tryParseMonthEnd(monthYearStr) {
  const m = /([A-Za-z]+)\s+(\d{4})/.exec(monthYearStr || '');
  if (!m) return null;
  const monthIdx = new Date(`${m[1]} 1, 2000`).getMonth();
  if (Number.isNaN(monthIdx)) return null;
  return new Date(Date.UTC(Number(m[2]), monthIdx + 1, 0));
}

async function ingestIncentives(env) {
  const res = await fetch('https://www.carsdirect.com/deals', {
    headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchTape/1.0)' },
  });
  if (!res.ok) throw new Error(`CarsDirect deals HTTP ${res.status}`);
  const cleaned = cleanHtmlText(await res.text()).slice(0, 15000);

  const tool = {
    name: 'record_incentives',
    description: 'Record current new-vehicle incentive offers (APR, lease, or cash back) found on this page.',
    strict: true,
    input_schema: {
      type: 'object',
      properties: {
        incentives: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              brand: { type: 'string' },
              model: { type: 'string' },
              offer_type: { type: 'string', enum: ['apr', 'lease', 'cash'] },
              headline: { type: 'string', description: 'Short one-line summary, e.g. "0% APR for 60 months"' },
              ends_month: { type: 'string', description: 'Month this offer expires, e.g. "July 2026" — empty string if not stated' },
            },
            required: ['brand', 'model', 'offer_type', 'headline', 'ends_month'],
            additionalProperties: false,
          },
        },
      },
      required: ['incentives'],
      additionalProperties: false,
    },
  };

  const apiRes = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({
      model: 'claude-sonnet-4-6', max_tokens: 2048,
      tools: [tool], tool_choice: { type: 'tool', name: 'record_incentives' },
      messages: [{ role: 'user', content: `Extract every distinct current new-vehicle incentive offer (APR/lease/cash) from this deals page. Skip generic marketing copy — only actual named offers tied to a specific make/model.\n\n${cleaned}` }],
    }),
  });
  if (!apiRes.ok) throw new Error(`Claude API error (incentive extraction): HTTP ${apiRes.status}`);
  const data = await apiRes.json();
  const incentives = (data.content || []).find(b => b.type === 'tool_use')?.input?.incentives || [];

  let inserted = 0;
  for (const inc of incentives) {
    const title = `${inc.brand} ${inc.model}: ${inc.headline}`;
    // No stable per-offer URL to dedupe on (source_url is always the same
    // /deals page) — same brand+model+title re-ingested same-day is the
    // next best key, since re-running this source mid-day (as happened
    // during manual debug testing) would otherwise insert a fresh duplicate
    // batch every time, and unchecked would do the same every day in prod.
    const existing = await env.DB.prepare(`
      SELECT id FROM market_items WHERE type = 'incentive' AND source = 'carsdirect' AND title = ? AND ingested_at > datetime('now', '-20 hours')
    `).bind(title).first();
    if (existing) continue;

    const taxonomy = taxonomyLookup(inc.brand, inc.model);
    const endsAtDate = inc.ends_month ? tryParseMonthEnd(inc.ends_month) : null;
    const endsAt = endsAtDate ? toSqliteDatetime(endsAtDate) : null;
    const expiresAt = endsAt || toSqliteDatetime(new Date(Date.now() + 30 * 24 * 3600 * 1000));

    await env.DB.prepare(`
      INSERT INTO market_items (type, title, detail, source, source_url, brand, model, body_style, size, tier, electrified, region, starts_at, ends_at, ingested_at, expires_at)
      VALUES ('incentive', ?, ?, 'carsdirect', ?, ?, ?, ?, ?, ?, 'none', 'national', datetime('now'), ?, datetime('now'), ?)
    `).bind(
      title, `${inc.offer_type.toUpperCase()} offer.`,
      'https://www.carsdirect.com/deals',
      inc.brand, inc.model, taxonomy?.body_style ?? null, taxonomy?.size ?? null, taxonomy?.tier ?? 'mainstream',
      endsAt, expiresAt
    ).run();
    inserted++;
  }
  console.log(`[market] incentives: ${inserted} inserted (${incentives.length} extracted) from CarsDirect`);
}

// ── Exotic watchlist matching ───────────────────────────────────────
// Runtime-editable watchlist (see market/watchlist.html + adminWatchlist*
// below) — matching works off raw title text rather than the TAXONOMY
// model list, since classic exotics (360, F430, Murciélago, Gallardo, ...)
// mostly aren't in TAXONOMY at all (that list only tracks current-gen
// models for body_style/size/tier classification).
function normalizeMatchText(s) {
  return String(s ?? '')
    .normalize('NFD').replace(/[\u0300-\u036f]/g, '') // strip diacritics: e.g. accented e -> plain e
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

// Word-boundary containment, with a guard against a plain trim (e.g. "GT3")
// matching a title for a more decorated variant of the same car (e.g. a
// "992 GT3 RS" listing shouldn't satisfy a watchlist row for plain "GT3").
const TRIM_DISTINGUISHING_SUFFIXES = new Set(['rs', 's', 'speciale', 'stradale', 'pista', 'anniversario', 'performante']);
function watchlistTrimMatches(haystackNorm, trimNorm) {
  if (!trimNorm) return true;
  const escaped = trimNorm.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`(^|\\s)${escaped}(\\s|$)`);
  const m = re.exec(haystackNorm);
  if (!m) return false;
  const after = haystackNorm.slice(m.index + m[0].length).trim().split(/\s+/)[0] || '';
  const trimWords = trimNorm.split(/\s+/);
  const trimEndsWithSuffix = TRIM_DISTINGUISHING_SUFFIXES.has(trimWords[trimWords.length - 1]);
  return trimEndsWithSuffix || !TRIM_DISTINGUISHING_SUFFIXES.has(after);
}

async function loadActiveWatchlist(env) {
  const { results } = await env.DB.prepare(`SELECT * FROM exotic_watchlist WHERE active = 1`).all();
  return results;
}

// haystack combines any structured brand/model already known plus the raw
// title/detail text, so this works both for ingestion (title only) and
// manual admin entries (structured brand/model fields).
function matchExoticWatchlistRow(watchlistRows, { title, brand, model, year }) {
  const haystackNorm = normalizeMatchText([brand, model, title].filter(Boolean).join(' '));
  let best = null, bestScore = -1;
  for (const row of watchlistRows) {
    const brandNorm = normalizeMatchText(row.brand);
    if (!haystackNorm.includes(brandNorm)) continue;
    const modelNorm = normalizeMatchText(row.model);
    if (modelNorm && !haystackNorm.includes(modelNorm)) continue;
    if (year != null) {
      if (row.year_start != null && year < row.year_start) continue;
      if (row.year_end != null && year > row.year_end) continue;
    }
    const trimNorm = normalizeMatchText(row.trim);
    if (row.trim && !watchlistTrimMatches(haystackNorm, trimNorm)) continue;

    let score = 1;
    if (row.trim) score += 2;
    if (row.year_start != null || row.year_end != null) score += 1;
    if (score > bestScore) { bestScore = score; best = row; }
  }
  return best;
}

// null = no mileage filter applies to this row, or mileage unknown (can't
// confirm clean either way) — only 0/1 when it's actually verifiable.
function computeBelowMileageThreshold(row, mileage) {
  if (row.max_mileage == null || mileage == null) return null;
  return mileage <= row.max_mileage ? 1 : 0;
}

async function loadVehicleReference(env) {
  const { results } = await env.DB.prepare(`SELECT * FROM vehicle_reference`).all();
  return results;
}

// Broader gate than the watchlist: is this even an exotic/supercar/
// hypercar/luxury/sports-brand vehicle at all, independent of Jeff's
// curated tiers? Used as the hard ingestion filter for auction sources —
// see the skip-if-neither-matches check in ingestAuctionResults et al.
//
// Short/common model tokens (e.g. Ford "GT", BMW "M3") are ambiguous as a
// bare substring — "Ford Mustang GT" would otherwise false-match the "Ford
// GT" supercar row just because both words appear somewhere in the title.
// Multi-word model strings (e.g. "Continental GT", "Challenger Hellcat")
// already enforce adjacency via substring matching, so only single-token
// models need the explicit brand+model-adjacent-phrase guard.
function matchVehicleReference(refRows, { title, brand, model }) {
  const haystackNorm = normalizeMatchText([brand, model, title].filter(Boolean).join(' '));
  for (const row of refRows) {
    const brandNorm = normalizeMatchText(row.brand);
    if (!haystackNorm.includes(brandNorm)) continue;
    const modelNorm = normalizeMatchText(row.model);
    if (!modelNorm) continue;

    if (!modelNorm.includes(' ') && modelNorm.length <= 3) {
      const phrase = `${brandNorm} ${modelNorm}`;
      if (haystackNorm.includes(phrase)) return row;
      continue;
    }

    if (haystackNorm.includes(modelNorm)) return row;
  }
  return null;
}

// Word-boundary phrase containment — used for exclusion-rule matching so a
// bare keyword like "project" doesn't false-match inside an unrelated word
// (e.g. "Projector"). Pads both sides with spaces so the phrase must be
// bounded by whitespace (or string start/end) on both ends.
function haystackIncludesPhrase(haystackNorm, phraseNorm) {
  if (!phraseNorm) return false;
  return (' ' + haystackNorm + ' ').includes(' ' + phraseNorm + ' ');
}

async function loadActiveExclusions(env) {
  const { results } = await env.DB.prepare(`SELECT * FROM market_exclusions WHERE active = 1`).all();
  return results;
}

// Brand+model matching only answers "is this the right car" — it says
// nothing about whether the listing is actually a complete, sellable
// vehicle (auction sites also sell parts lots, bare chassis, and
// explicitly-incomplete project cars under the same make/model — a "1973
// Porsche 911T Project" selling for $26k is a completeness signal, not a
// clean-example comp), nor whether it's the wrong trim/spec Jeff doesn't
// track. market_exclusions accumulates all three kinds of rule — seeded
// keyword defaults at build time, plus whatever Jeff flags via the "Not
// relevant" action on /market (see adminMarketItemNotRelevant) — and this
// runs as a second, independent hard filter alongside the watchlist/
// vehicle_reference match, regardless of tier.
function isExcludedByRules(exclusions, { title, brand, model }) {
  const haystackNorm = normalizeMatchText([brand, model, title].filter(Boolean).join(' '));
  for (const rule of exclusions) {
    if (rule.scope === 'listing_keyword') {
      if (rule.keyword && haystackIncludesPhrase(haystackNorm, normalizeMatchText(rule.keyword))) return true;
    } else if (rule.scope === 'brand_model') {
      if (!rule.brand || !rule.model) continue;
      if (haystackIncludesPhrase(haystackNorm, normalizeMatchText(rule.brand)) && haystackIncludesPhrase(haystackNorm, normalizeMatchText(rule.model))) return true;
    } else if (rule.scope === 'brand_model_trim') {
      if (!rule.brand || !rule.model || !rule.trim) continue;
      if (haystackIncludesPhrase(haystackNorm, normalizeMatchText(rule.brand))
        && haystackIncludesPhrase(haystackNorm, normalizeMatchText(rule.model))
        && haystackIncludesPhrase(haystackNorm, normalizeMatchText(rule.trim))) return true;
    }
  }
  return false;
}

// Broader candidate list purely for the "Not relevant → parts/chassis/
// project only" reason on the flag action — used to guess which keyword(s)
// to log as a new listing_keyword rule from a flagged title, independent of
// what's already enforced in market_exclusions.
const NOT_RELEVANT_KEYWORD_CANDIDATES = [
  'chassis', 'drivetrain only', 'parts car', 'parts only', 'for parts',
  'project car', 'project', 'restoration project', 'non-running', 'non running',
  'not running', 'no engine', 'missing engine', 'engine out',
  'rolling shell', 'rolling chassis', 'salvage', 'basket case', 'donor car',
  'shell only', 'parting out', 'stripped chassis', 'no title',
];

function extractYearFromTitle(title) {
  const m = /\b(19[5-9]\d|20[0-4]\d)\b/.exec(title || '');
  return m ? parseInt(m[0], 10) : null;
}

function extractMileageFromTitle(title) {
  const t = title || '';
  let m = /(\d[\d,]*(?:\.\d+)?)\s*k[\s-]*mile/i.exec(t);
  if (m) return Math.round(parseFloat(m[1].replace(/,/g, '')) * 1000);
  m = /(\d[\d,]*)[\s-]*mile/i.exec(t);
  if (m) return parseInt(m[1].replace(/,/g, ''), 10);
  return null;
}

// ── Auction results (exotic corner) ─────────────────────────────────
// Multiple sources per spec, each independent so one failing doesn't take
// down the others (see runMarketIngestion). Confirmed live, one at a time:
//   - Bring a Trailer: results page embeds a clean `auctionsCompletedInitialData`
//     JSON blob — no HTML scraping needed.
//   - PCarMarket: a genuine public JSON REST API sits under the site
//     (discovered via the "next" pagination link embedded in the /results
//     page) — /api/auctions/?status=sold&type=cars returns clean structured
//     data (make/model/year/mileage_body/odometer_type/high_bid/status),
//     no HTML parsing needed at all.
//   - Collecting Cars: the /sold page embeds a full Algolia InstantSearch
//     server-rendered state blob with a "hits" array of the same shape
//     (productMake/modelName/productYear/priceSold/features.mileage) —
//     extracted via extractJsonArrayAfterKey since it's deeply nested
//     inside a larger state object, not a clean standalone blob like BaT's.
//   - Cars & Bids: past-auctions page is a client-rendered SPA — the only
//     embedded data is generic site-wide stats/reviews, not auction results;
//     real data loads via a client-side API call this Worker can't easily
//     reverse-engineer. Skipped (source string already makes it addable
//     later without a schema change).
//   - Classic.com: sits behind a Cloudflare bot-challenge (confirmed in the
//     comp-search research above); skipped for the same reason.
async function ingestAuctionResults(env) {
  const res = await fetch('https://bringatrailer.com/auctions/results/', {
    headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchTape/1.0)' },
  });
  if (!res.ok) throw new Error(`BaT results HTTP ${res.status}`);
  const html = await res.text();
  const match = html.match(/var auctionsCompletedInitialData = (\{.*?\});/s);
  if (!match) throw new Error('Could not find BaT results data blob');
  const items = JSON.parse(match[1])?.items || [];
  const watchlistRows = await loadActiveWatchlist(env);
  const referenceRows = await loadVehicleReference(env);
  const exclusionRows = await loadActiveExclusions(env);

  let inserted = 0, skipped = 0;
  for (const item of items.slice(0, 20)) {
    const soldMatch = /Sold for ([A-Z]+ \$[\d,]+)/.exec(item.sold_text || '');
    if (!soldMatch) continue; // reserve-not-met / bid-to-only — not a completed sale
    const priceNum = Number((soldMatch[1].match(/[\d,]+/) || ['0'])[0].replace(/,/g, ''));

    const titleLower = (item.title || '').toLowerCase();
    const brandEntry = [...new Set(Object.keys(TAXONOMY).map(k => k.split('|')[0]))]
      .find(b => titleLower.includes(b));
    let taxonomy = null, model = null;
    if (brandEntry) {
      const modelMatch = Object.entries(TAXONOMY).find(([k]) => k.startsWith(brandEntry + '|') && titleLower.includes(k.split('|')[1]));
      if (modelMatch) { taxonomy = modelMatch[1]; model = modelMatch[0].split('|')[1]; }
    }

    const year = extractYearFromTitle(item.title);
    const mileage = extractMileageFromTitle(item.title);
    const wlMatch = matchExoticWatchlistRow(watchlistRows, { title: item.title, year });
    const belowThreshold = wlMatch ? computeBelowMileageThreshold(wlMatch, mileage) : null;
    // Fall back to the watchlist row's own brand/model when TAXONOMY (which
    // only covers current-gen exotics) didn't catch this one — e.g. a 360
    // Challenge Stradale still ends up with brand/model set, just no
    // body_style/size yet (falls into the unmapped-taxonomy admin queue).
    const finalBrand = brandEntry || wlMatch?.brand || null;
    const finalModel = model || wlMatch?.model || null;

    // Hard filter: BaT sells everything from trucks to motorcycles to
    // project-car chassis alongside genuine exotics — a listing matching
    // neither the curated watchlist nor the broader reference table is
    // discarded outright, not stored and down-ranked. (To tighten this to
    // watchlist-only matches, drop the `|| refMatch` below.)
    const refMatch = wlMatch ? null : matchVehicleReference(referenceRows, { title: item.title, brand: finalBrand, model: finalModel });
    if ((!wlMatch && !refMatch) || isExcludedByRules(exclusionRows, { title: item.title, brand: finalBrand, model: finalModel })) { skipped++; continue; }

    const existing = await env.DB.prepare(`SELECT id FROM market_items WHERE source = 'bat' AND source_url = ?`).bind(item.url).first();
    if (existing) continue;

    await env.DB.prepare(`
      INSERT INTO market_items (type, title, detail, source, source_url, brand, model, body_style, size, tier, electrified, region, direction, magnitude, ingested_at, expires_at, mileage, watchlist_id, watchlist_tier, below_mileage_threshold)
      VALUES ('auction', ?, ?, 'bat', ?, ?, ?, ?, ?, ?, 'none', 'national', 'neutral', ?, datetime('now'), datetime('now', '+14 days'), ?, ?, ?, ?)
    `).bind(
      item.title, `Sold for ${soldMatch[1]}.`, item.url,
      finalBrand, finalModel, taxonomy?.body_style ?? null, taxonomy?.size ?? null, taxonomy?.tier ?? 'exotic',
      priceNum, mileage, wlMatch?.id ?? null, wlMatch?.tier ?? null, belowThreshold
    ).run();
    inserted++;
  }
  console.log(`[market] auctions: ${inserted} BaT sales inserted, ${skipped} non-exotic listings filtered out`);
}

// Balanced-bracket scan for a JSON array embedded at "key":[ ... ] inside a
// larger blob that isn't valid JSON on its own (e.g. Collecting Cars' full
// page state) — a non-greedy regex can't safely bound nested arrays/objects,
// so this walks the array tracking string/escape state until depth returns
// to zero.
function extractJsonArrayAfterKey(text, key) {
  const marker = `"${key}":[`;
  const start = text.indexOf(marker);
  if (start === -1) return null;
  const arrStart = start + marker.length - 1;
  let depth = 0, inString = false, escape = false;
  for (let i = arrStart; i < text.length; i++) {
    const c = text[i];
    if (inString) {
      if (escape) escape = false;
      else if (c === '\\') escape = true;
      else if (c === '"') inString = false;
      continue;
    }
    if (c === '"') { inString = true; continue; }
    if (c === '[') depth++;
    else if (c === ']') {
      depth--;
      if (depth === 0) return JSON.parse(text.slice(arrStart, i + 1));
    }
  }
  return null;
}

async function ingestPCarMarketResults(env) {
  const res = await fetch('https://www.pcarmarket.com/api/auctions/?limit=30&sort_by=ending_soon&status=sold&type=cars', {
    headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchTape/1.0)', 'Accept': 'application/json' },
  });
  if (!res.ok) throw new Error(`PCarMarket API HTTP ${res.status}`);
  const data = await res.json();
  const items = data?.results || [];
  const watchlistRows = await loadActiveWatchlist(env);
  const referenceRows = await loadVehicleReference(env);
  const exclusionRows = await loadActiveExclusions(env);

  let inserted = 0, skipped = 0;
  for (const item of items) {
    if (item.status_class !== 'sold' || !item.high_bid) continue; // active/reserve-not-met — not a completed sale

    const brand = item.vehicle?.make || null;
    const model = item.vehicle?.model || null;
    const year = item.vehicle?.year || extractYearFromTitle(item.title);
    let mileage = item.mileage_body != null ? Number(item.mileage_body) : extractMileageFromTitle(item.title);
    if (mileage != null && item.odometer_type === 'km') mileage = Math.round(mileage * 0.621371);

    const taxonomy = taxonomyLookup(brand, model);
    const wlMatch = matchExoticWatchlistRow(watchlistRows, { title: item.title, brand, model, year });
    const belowThreshold = wlMatch ? computeBelowMileageThreshold(wlMatch, mileage) : null;

    // Hard filter — see the matching comment in ingestAuctionResults.
    const refMatch = wlMatch ? null : matchVehicleReference(referenceRows, { title: item.title, brand, model });
    if ((!wlMatch && !refMatch) || isExcludedByRules(exclusionRows, { title: item.title, brand, model })) { skipped++; continue; }

    const url = `https://www.pcarmarket.com/auction/${item.slug}`;
    const existing = await env.DB.prepare(`SELECT id FROM market_items WHERE source = 'pcarmarket' AND source_url = ?`).bind(url).first();
    if (existing) continue;

    await env.DB.prepare(`
      INSERT INTO market_items (type, title, detail, source, source_url, brand, model, body_style, size, tier, electrified, region, direction, magnitude, ingested_at, expires_at, mileage, watchlist_id, watchlist_tier, below_mileage_threshold)
      VALUES ('auction', ?, ?, 'pcarmarket', ?, ?, ?, ?, ?, ?, 'none', 'national', 'neutral', ?, datetime('now'), datetime('now', '+14 days'), ?, ?, ?, ?)
    `).bind(
      item.title, `Sold for ${item.current_bid}.`, url,
      brand || wlMatch?.brand || null, model || wlMatch?.model || null,
      taxonomy?.body_style ?? null, taxonomy?.size ?? null, taxonomy?.tier ?? 'exotic',
      item.high_bid, mileage, wlMatch?.id ?? null, wlMatch?.tier ?? null, belowThreshold
    ).run();
    inserted++;
  }
  console.log(`[market] auctions: ${inserted} PCarMarket sales inserted, ${skipped} non-exotic listings filtered out`);
}

async function ingestCollectingCarsResults(env) {
  const res = await fetch('https://collectingcars.com/sold', {
    headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchTape/1.0)' },
  });
  if (!res.ok) throw new Error(`Collecting Cars HTTP ${res.status}`);
  const html = await res.text();
  const hits = extractJsonArrayAfterKey(html, 'hits');
  if (!hits) throw new Error('Could not find Collecting Cars hits data blob');
  const watchlistRows = await loadActiveWatchlist(env);
  const referenceRows = await loadVehicleReference(env);
  const exclusionRows = await loadActiveExclusions(env);

  let inserted = 0, skipped = 0;
  for (const hit of hits.slice(0, 20)) {
    if (hit.listingStage !== 'sold' || hit.isSoldPriceHidden || !hit.priceSold) continue;

    const brand = hit.productMake || hit.vehicleMake || null;
    const model = hit.modelName || null;
    const year = hit.productYear ? parseInt(hit.productYear, 10) : (hit.features?.modelYear ? parseInt(hit.features.modelYear, 10) : null);

    let mileage = null;
    const mileageMatch = /([\d,]+)\s*(km|mi)/i.exec(hit.features?.mileage || '');
    if (mileageMatch) {
      const n = parseInt(mileageMatch[1].replace(/,/g, ''), 10);
      mileage = /km/i.test(mileageMatch[2]) ? Math.round(n * 0.621371) : n;
    }

    const taxonomy = taxonomyLookup(brand, model);
    const wlMatch = matchExoticWatchlistRow(watchlistRows, { title: hit.title, brand, model, year });
    const belowThreshold = wlMatch ? computeBelowMileageThreshold(wlMatch, mileage) : null;

    // Hard filter — see the matching comment in ingestAuctionResults.
    const refMatch = wlMatch ? null : matchVehicleReference(referenceRows, { title: hit.title, brand, model });
    if ((!wlMatch && !refMatch) || isExcludedByRules(exclusionRows, { title: hit.title, brand, model })) { skipped++; continue; }

    const url = `https://collectingcars.com/for-sale/${hit.slug}`;
    const existing = await env.DB.prepare(`SELECT id FROM market_items WHERE source = 'collectingcars' AND source_url = ?`).bind(url).first();
    if (existing) continue;

    await env.DB.prepare(`
      INSERT INTO market_items (type, title, detail, source, source_url, brand, model, body_style, size, tier, electrified, region, direction, magnitude, ingested_at, expires_at, mileage, watchlist_id, watchlist_tier, below_mileage_threshold)
      VALUES ('auction', ?, ?, 'collectingcars', ?, ?, ?, ?, ?, ?, 'none', 'national', 'neutral', ?, datetime('now'), datetime('now', '+14 days'), ?, ?, ?, ?)
    `).bind(
      hit.title, `Sold for ${(hit.currencyCode || '').toUpperCase()} ${Number(hit.priceSold).toLocaleString()}.`, url,
      brand || wlMatch?.brand || null, model || wlMatch?.model || null,
      taxonomy?.body_style ?? null, taxonomy?.size ?? null, taxonomy?.tier ?? 'exotic',
      hit.priceSold, mileage, wlMatch?.id ?? null, wlMatch?.tier ?? null, belowThreshold
    ).run();
    inserted++;
  }
  console.log(`[market] auctions: ${inserted} Collecting Cars sales inserted, ${skipped} non-exotic listings filtered out`);
}

// ── Active listing tracker (Jeff's watchlist, for-sale right now) ──────
// Same three sources as the sold-results ingestion above (BaT/PCarMarket/
// Collecting Cars all confirmed fetchable; Cars & Bids/Classic.com remain
// blocked for the same reasons already documented there) — just pointed at
// each site's live/current listings instead of completed sales. Matches
// strictly against exotic_watchlist, not the broader vehicle_reference net
// — this table exists to track specific cars Jeff is watching for, not a
// general activity feed — with market_exclusions still applied on top
// since a watchlist match can still be a parts/project listing.
async function upsertActiveListing(env, { watchlistId, source, url, externalId, brand, model, trim, year, mileage, priceAsking }) {
  await env.DB.prepare(`
    INSERT INTO active_listings (watchlist_id, source, external_url, external_id, brand, model, trim, year, mileage, price_asking, first_seen, last_seen, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'), 'active')
    ON CONFLICT(external_url) DO UPDATE SET
      last_seen = datetime('now'),
      price_asking = excluded.price_asking,
      mileage = excluded.mileage,
      status = CASE WHEN active_listings.status = 'manual_resolved' THEN active_listings.status ELSE 'active' END
  `).bind(watchlistId, source, url, externalId, brand, model, trim, year, mileage, priceAsking).run();
}

async function ingestBatActiveListings(env) {
  const res = await fetch('https://bringatrailer.com/auctions/', {
    headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchTape/1.0)' },
  });
  if (!res.ok) throw new Error(`BaT live-auctions HTTP ${res.status}`);
  const html = await res.text();
  const match = html.match(/var auctionsCurrentInitialData = (\{.*?\});\s*\n/s);
  if (!match) throw new Error('Could not find BaT live-auctions data blob');
  const items = JSON.parse(match[1])?.items || [];
  const watchlistRows = await loadActiveWatchlist(env);
  const exclusionRows = await loadActiveExclusions(env);

  let tracked = 0;
  for (const item of items) {
    if (item.sold_text) continue; // already ended — belongs to ingestAuctionResults, not here
    const year = item.year || extractYearFromTitle(item.title);
    const wlMatch = matchExoticWatchlistRow(watchlistRows, { title: item.title, year });
    if (!wlMatch) continue;
    if (isExcludedByRules(exclusionRows, { title: item.title, brand: wlMatch.brand, model: wlMatch.model })) continue;

    const mileage = extractMileageFromTitle(item.title);
    await upsertActiveListing(env, {
      watchlistId: wlMatch.id, source: 'bat', url: item.url, externalId: item.id != null ? String(item.id) : null,
      brand: wlMatch.brand, model: wlMatch.model, trim: wlMatch.trim, year,
      mileage, priceAsking: item.current_bid ?? null,
    });
    tracked++;
  }
  console.log(`[market] active listings: ${tracked} BaT watchlist matches tracked`);
}

async function ingestPCarMarketActiveListings(env) {
  const res = await fetch('https://www.pcarmarket.com/api/auctions/?limit=30&sort_by=ending_soon&status=live&type=cars', {
    headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchTape/1.0)', 'Accept': 'application/json' },
  });
  if (!res.ok) throw new Error(`PCarMarket live API HTTP ${res.status}`);
  const data = await res.json();
  const items = data?.results || [];
  const watchlistRows = await loadActiveWatchlist(env);
  const exclusionRows = await loadActiveExclusions(env);

  let tracked = 0;
  for (const item of items) {
    if (item.status !== 'Active') continue;
    const brand = item.vehicle?.make || null;
    const model = item.vehicle?.model || null;
    const year = item.vehicle?.year || extractYearFromTitle(item.title);
    const wlMatch = matchExoticWatchlistRow(watchlistRows, { title: item.title, brand, model, year });
    if (!wlMatch) continue;
    if (isExcludedByRules(exclusionRows, { title: item.title, brand, model })) continue;

    let mileage = item.mileage_body != null ? Number(item.mileage_body) : extractMileageFromTitle(item.title);
    if (mileage != null && item.odometer_type === 'km') mileage = Math.round(mileage * 0.621371);

    await upsertActiveListing(env, {
      watchlistId: wlMatch.id, source: 'pcarmarket', url: `https://www.pcarmarket.com/auction/${item.slug}`,
      externalId: item.slug, brand: brand || wlMatch.brand, model: model || wlMatch.model, trim: wlMatch.trim, year,
      mileage, priceAsking: item.high_bid ?? null,
    });
    tracked++;
  }
  console.log(`[market] active listings: ${tracked} PCarMarket watchlist matches tracked`);
}

async function ingestCollectingCarsActiveListings(env) {
  const res = await fetch('https://collectingcars.com/buy', {
    headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchTape/1.0)' },
  });
  if (!res.ok) throw new Error(`Collecting Cars HTTP ${res.status}`);
  const html = await res.text();
  const hits = extractJsonArrayAfterKey(html, 'hits');
  if (!hits) throw new Error('Could not find Collecting Cars hits data blob');
  const watchlistRows = await loadActiveWatchlist(env);
  const exclusionRows = await loadActiveExclusions(env);

  let tracked = 0;
  for (const hit of hits) {
    if (hit.listingStage !== 'live') continue;
    const brand = hit.productMake || hit.vehicleMake || null;
    const model = hit.modelName || null;
    const year = hit.productYear ? parseInt(hit.productYear, 10) : (hit.features?.modelYear ? parseInt(hit.features.modelYear, 10) : null);
    const wlMatch = matchExoticWatchlistRow(watchlistRows, { title: hit.title, brand, model, year });
    if (!wlMatch) continue;
    if (isExcludedByRules(exclusionRows, { title: hit.title, brand, model })) continue;

    let mileage = null;
    const mileageMatch = /([\d,]+)\s*(km|mi)/i.exec(hit.features?.mileage || '');
    if (mileageMatch) {
      const n = parseInt(mileageMatch[1].replace(/,/g, ''), 10);
      mileage = /km/i.test(mileageMatch[2]) ? Math.round(n * 0.621371) : n;
    }

    await upsertActiveListing(env, {
      watchlistId: wlMatch.id, source: 'collectingcars', url: `https://collectingcars.com/for-sale/${hit.slug}`,
      externalId: hit.id != null ? String(hit.id) : null, brand: brand || wlMatch.brand, model: model || wlMatch.model, trim: wlMatch.trim, year,
      mileage, priceAsking: hit.currentBid ?? null,
    });
    tracked++;
  }
  console.log(`[market] active listings: ${tracked} Collecting Cars watchlist matches tracked`);
}

// ── Weekly resolution: confirmed sold vs. disappeared ───────────────
// Per-source "is this specific listing still around, and did it sell"
// checks, used once a tracked listing has gone quiet for a week. Auction
// sources always publish a sold price once ended, so those resolve
// automatically; anything else (dealer sites, general marketplaces reached
// via the web_search sweep) never publishes one, so those listings only
// ever resolve via Jeff's manual action.
async function checkBatListingSold(url) {
  try {
    const res = await fetch(url, { headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchTape/1.0)' } });
    if (!res.ok) return null;
    const html = await res.text();
    const m = /Sold for ([A-Z]+ \$[\d,]+)/.exec(html);
    if (!m) return null;
    return { price: Number((m[1].match(/[\d,]+/) || ['0'])[0].replace(/,/g, '')) };
  } catch { return null; }
}

async function checkPCarMarketListingSold(externalId) {
  if (!externalId) return null;
  try {
    const res = await fetch(`https://www.pcarmarket.com/api/auctions/${externalId}/`, {
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchTape/1.0)', 'Accept': 'application/json' },
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (data?.status_class !== 'sold' || !data?.high_bid) return null;
    return { price: data.high_bid };
  } catch { return null; }
}

async function checkCollectingCarsListingSold(externalId) {
  if (!externalId) return null;
  try {
    const res = await fetch('https://collectingcars.com/sold', {
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchTape/1.0)' },
    });
    if (!res.ok) return null;
    const html = await res.text();
    const hits = extractJsonArrayAfterKey(html, 'hits');
    if (!hits) return null;
    // Recent-results feed only (site doesn't expose deep pagination easily)
    // — a sale from further back than that just falls through to
    // disappeared_unconfirmed like any other unverifiable source.
    const match = hits.find(h => String(h.id) === String(externalId) || String(h.auctionId) === String(externalId));
    if (!match || match.listingStage !== 'sold' || !match.priceSold) return null;
    return { price: match.priceSold };
  } catch { return null; }
}

async function resolveStaleActiveListings(env) {
  const { results: stale } = await env.DB.prepare(
    `SELECT * FROM active_listings WHERE status = 'active' AND last_seen < datetime('now', '-7 days')`
  ).all();

  let confirmedSold = 0, disappeared = 0;
  for (const listing of stale) {
    let soldInfo = null;
    if (listing.source === 'bat') soldInfo = await checkBatListingSold(listing.external_url);
    else if (listing.source === 'pcarmarket') soldInfo = await checkPCarMarketListingSold(listing.external_id);
    else if (listing.source === 'collectingcars') soldInfo = await checkCollectingCarsListingSold(listing.external_id);

    if (!soldInfo) {
      await env.DB.prepare(`UPDATE active_listings SET status = 'disappeared_unconfirmed' WHERE id = ?`).bind(listing.id).run();
      disappeared++;
      continue;
    }

    await env.DB.prepare(`
      UPDATE active_listings SET status = 'confirmed_sold', sold_price = ?, resolved_at = datetime('now') WHERE id = ?
    `).bind(soldInfo.price, listing.id).run();
    confirmedSold++;

    // Feed the confirmed sale back into market_items so it counts toward
    // the exotic corner / scoring like any other completed sale.
    const existing = await env.DB.prepare(`SELECT id FROM market_items WHERE source = ? AND source_url = ?`).bind(listing.source, listing.external_url).first();
    if (existing) continue;

    const wl = await env.DB.prepare(`SELECT tier, max_mileage FROM exotic_watchlist WHERE id = ?`).bind(listing.watchlist_id).first();
    const taxonomy = taxonomyLookup(listing.brand, listing.model);
    const belowThreshold = wl ? computeBelowMileageThreshold(wl, listing.mileage) : null;
    const daysListed = Math.max(0, Math.round((Date.now() - new Date(listing.first_seen.replace(' ', 'T') + 'Z').getTime()) / 86400000));

    await env.DB.prepare(`
      INSERT INTO market_items (type, title, detail, source, source_url, brand, model, body_style, size, tier, electrified, region, direction, magnitude, ingested_at, expires_at, mileage, watchlist_id, watchlist_tier, below_mileage_threshold)
      VALUES ('auction', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'none', 'national', 'neutral', ?, datetime('now'), datetime('now', '+14 days'), ?, ?, ?, ?)
    `).bind(
      [listing.brand, listing.model, listing.trim].filter(Boolean).join(' '),
      `Sold for $${Number(soldInfo.price).toLocaleString()} after ${daysListed} days listed (tracked via watchlist).`,
      listing.source, listing.external_url, listing.brand, listing.model,
      taxonomy?.body_style ?? null, taxonomy?.size ?? null, taxonomy?.tier ?? 'exotic',
      soldInfo.price, listing.mileage, listing.watchlist_id, wl?.tier ?? null, belowThreshold
    ).run();
  }
  console.log(`[market] active-listing resolution: ${confirmedSold} confirmed sold, ${disappeared} disappeared unconfirmed`);
}

// ── Web-search sweep (Classic.com / Autotrader / Cars.com / dealer sites) ──
// These three sites all bot-block direct scraping (Classic.com sits behind
// a Cloudflare challenge; Autotrader/Cars.com return blocked/soft-error
// pages to non-browser requests — confirmed live, same conclusion as the
// exotic comp-search research above). Anthropic's server-side web_search
// tool sidesteps that entirely, the same trick adminCompSearch already
// uses. On-demand only (triggered by "Search the market"), not the daily
// cron — cost scales per click, not per day, and it's a single consolidated
// call across every Tier 1 car rather than one call per watchlist entry.
// Tier 1 only: those are the cars most likely to trade off the major
// auction sites already covered by direct scraping.
const RECORD_ACTIVE_LISTINGS_TOOL = {
  name: 'record_active_listings',
  description: 'Record currently-for-sale vehicle listings found matching the requested watchlist cars.',
  input_schema: {
    type: 'object',
    properties: {
      listings: {
        type: 'array',
        items: {
          type: 'object',
          properties: {
            brand: { type: 'string' },
            model: { type: 'string' },
            trim: { type: 'string', description: 'Empty string if not applicable/unknown' },
            year: { type: 'number', description: '0 if unknown' },
            mileage: { type: 'number', description: '0 if unknown' },
            price_asking: { type: 'number', description: '0 if not listed' },
            url: { type: 'string' },
            source_site: { type: 'string', description: 'e.g. "Classic.com", "Autotrader", "Cars.com", or the dealer site name' },
          },
          required: ['brand', 'model', 'trim', 'year', 'mileage', 'price_asking', 'url', 'source_site'],
          additionalProperties: false,
        },
      },
    },
    required: ['listings'],
    additionalProperties: false,
  },
};

async function ingestWebSearchActiveListings(env) {
  const { results: tier1 } = await env.DB.prepare(`SELECT * FROM exotic_watchlist WHERE active = 1 AND tier = 1`).all();
  if (!tier1.length) return { tracked: 0 };

  const carList = tier1.map(w => {
    const yearRange = w.year_start && w.year_end ? `${w.year_start}-${w.year_end}` : w.year_start ? `${w.year_start}+` : w.year_end ? `up to ${w.year_end}` : 'any year';
    return `- ${w.brand} ${w.model}${w.trim ? ' ' + w.trim : ''} (${yearRange}${w.max_mileage ? `, under ${w.max_mileage.toLocaleString()} miles preferred` : ''})`;
  }).join('\n');

  const prompt = `Search Classic.com, Autotrader, Cars.com, and general dealer/marketplace listings for vehicles CURRENTLY FOR SALE (not sold, not auction results) matching any of these tracked cars:

${carList}

Only report listings that are actually currently for sale with a real listing URL. Skip anything you can't verify is still active. For each one found, record it with the record_active_listings tool.`;

  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({
      model: 'claude-sonnet-4-6', max_tokens: 4000,
      tools: [{ type: 'web_search_20260209', name: 'web_search', max_uses: 12 }, RECORD_ACTIVE_LISTINGS_TOOL],
      tool_choice: { type: 'auto' },
      messages: [{ role: 'user', content: prompt }],
      stream: true,
    }),
  });
  if (!res.ok) throw new Error(`Claude web-search sweep HTTP ${res.status}`);

  // Same streaming-accumulation pattern as adminCompSearch (a multi-round
  // web_search call can run past Cloudflare's idle-connection timeout on a
  // plain blocking request), extended to also accumulate tool_use JSON
  // deltas rather than just text.
  const blocks = [];
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split('\n');
    buffer = lines.pop();
    for (const line of lines) {
      if (!line.startsWith('data: ')) continue;
      let evt;
      try { evt = JSON.parse(line.slice(6)); } catch { continue; }
      if (evt.type === 'content_block_start') {
        blocks[evt.index] = { type: evt.content_block.type, text: '', json: '', name: evt.content_block.name };
      } else if (evt.type === 'content_block_delta') {
        if (evt.delta?.type === 'text_delta' && blocks[evt.index]) blocks[evt.index].text += evt.delta.text;
        else if (evt.delta?.type === 'input_json_delta' && blocks[evt.index]) blocks[evt.index].json += evt.delta.partial_json;
      }
    }
  }

  const toolBlock = blocks.filter(b => b?.type === 'tool_use' && b.name === 'record_active_listings').pop();
  if (!toolBlock) { console.log('[market] web-search sweep: no listings tool call returned'); return { tracked: 0 }; }

  let input;
  try { input = JSON.parse(toolBlock.json); } catch { return { tracked: 0 }; }
  const listings = input?.listings || [];

  const exclusionRows = await loadActiveExclusions(env);
  let tracked = 0;
  for (const l of listings) {
    if (!l.url || !l.brand || !l.model) continue;
    // Re-verify against the watchlist rather than trusting Claude's
    // brand/model reporting outright — occasionally over-reports an
    // adjacent model.
    const wlMatch = matchExoticWatchlistRow(tier1, { title: `${l.brand} ${l.model} ${l.trim || ''}`, brand: l.brand, model: l.model, year: l.year || null });
    if (!wlMatch) continue;
    if (isExcludedByRules(exclusionRows, { title: `${l.brand} ${l.model} ${l.trim || ''}`, brand: l.brand, model: l.model })) continue;

    await upsertActiveListing(env, {
      watchlistId: wlMatch.id, source: 'web_search', url: l.url, externalId: null,
      brand: l.brand, model: l.model, trim: l.trim || wlMatch.trim, year: l.year || null,
      mileage: l.mileage || null, priceAsking: l.price_asking || null,
    });
    tracked++;
  }
  console.log(`[market] active listings: ${tracked} web-search-sweep matches tracked (Classic.com/Autotrader/Cars.com/dealer)`);
  return { tracked };
}

// ── News ─────────────────────────────────────────────────────────────
// Automotive News' RSS URL now redirects to a Google-News-shaped sitemap
// (confirmed live) — still just title/link/date per item, which is all the
// spec needs ("one-line summaries only, always link out"). Deduped by
// source_url so re-running daily doesn't re-insert the same headline.
async function ingestNews(env) {
  const res = await fetch('https://www.autonews.com/section/rss/news', {
    headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TheExactMatchTape/1.0)' },
  });
  if (!res.ok) throw new Error(`Automotive News feed HTTP ${res.status}`);
  const xml = await res.text();
  const urlBlocks = [...xml.matchAll(/<url>([\s\S]*?)<\/url>/g)].map(m => m[1]);

  let inserted = 0;
  for (const block of urlBlocks.slice(0, 15)) {
    const loc = (/<loc>([^<]+)<\/loc>/.exec(block) || [])[1];
    const title = (/<news:title><!\[CDATA\[([\s\S]*?)\]\]><\/news:title>/.exec(block) || [])[1];
    const pubDate = (/<news:publication_date>([^<]+)<\/news:publication_date>/.exec(block) || [])[1];
    if (!loc || !title) continue;

    const existing = await env.DB.prepare(`SELECT id FROM market_items WHERE source_url = ?`).bind(loc).first();
    if (existing) continue;

    const ingestedAt = pubDate && !Number.isNaN(new Date(pubDate).getTime()) ? toSqliteDatetime(new Date(pubDate)) : toSqliteDatetime(new Date());
    await env.DB.prepare(`
      INSERT INTO market_items (type, title, source, source_url, region, ingested_at, expires_at)
      VALUES ('news', ?, 'news:autonews.com', ?, 'national', ?, datetime('now', '+7 days'))
    `).bind(title, loc, ingestedAt).run();
    inserted++;
  }
  console.log(`[market] news: ${inserted} new items from Automotive News`);
}

// ── Retention ────────────────────────────────────────────────────────
async function cleanupExpiredMarketItems(env) {
  const deletedItems = await env.DB.prepare(`DELETE FROM market_items WHERE expires_at IS NOT NULL AND expires_at < datetime('now')`).run();
  const deletedWatch = await env.DB.prepare(`DELETE FROM market_inventory_watch WHERE last_seen_date < date('now', '-10 days')`).run();
  // 35 days is comfortably beyond the 7-day trailing window the DOM rollup
  // reads from — kept a bit longer than strictly needed as a debugging
  // buffer, without letting the table grow unbounded.
  const deletedClosed = await env.DB.prepare(`DELETE FROM market_closed_listings WHERE closed_date < date('now', '-35 days')`).run();
  console.log(`[market] cleanup: ${deletedItems.meta.changes} expired items, ${deletedWatch.meta.changes} stale inventory-watch rows, ${deletedClosed.meta.changes} old closed-listing rows removed`);
}

// ── Scoring + Samantha safety net ───────────────────────────────────
// Any active incentive whose brand+model matches an open deal in the real
// pipeline (partner_leads, via report_vehicles for make/model) gets pinned
// hot=1 — highest-priority item on the board, and called out by name in the
// reminder email when the deal is in a near-close stage.
async function crossCheckPipelineMatches(env) {
  await env.DB.prepare(`UPDATE market_items SET hot = 0 WHERE type = 'incentive'`).run();

  const { results: openDeals } = await env.DB.prepare(`
    SELECT DISTINCT rv.make AS brand, rv.model AS model, pl.status
    FROM partner_leads pl
    JOIN report_vehicles rv ON rv.id = pl.report_vehicle_id
    WHERE pl.status NOT IN ('won_delivered', 'lost') AND rv.make IS NOT NULL AND rv.model IS NOT NULL
  `).all();

  const nearCloseStatuses = new Set(['negotiations', 'test_drive_scheduled']);
  const hotMatches = [];

  for (const deal of openDeals) {
    const { results: matches } = await env.DB.prepare(`
      SELECT id FROM market_items
      WHERE type = 'incentive' AND (expires_at IS NULL OR expires_at > datetime('now'))
        AND LOWER(brand) = LOWER(?) AND LOWER(model) = LOWER(?)
    `).bind(deal.brand, deal.model).all();

    for (const m of matches) {
      await env.DB.prepare(`UPDATE market_items SET hot = 1 WHERE id = ?`).bind(m.id).run();
      hotMatches.push({ brand: deal.brand, model: deal.model, nearClose: nearCloseStatuses.has(deal.status) });
    }
  }
  return hotMatches;
}

// recency + type weight (spec order: pipeline match > TX incentives > recalls
// on high-volume models > big inventory swings > news > exotic). The hot
// bonus dwarfs everything else so a pipeline match always sorts first;
// among non-hot items, type weight dominates and recency breaks ties.
const MARKET_TYPE_WEIGHTS = { incentive: 50, market_move: 35, recall: 40, inventory_signal: 30, auction: 20, news: 15 };

// Tier 1 watchlist matches over the mileage threshold are still stored (for
// trend context) but deprioritized — Jeff wants clean low-mile examples
// surfaced first, not buried among higher-mileage cars (spec: exotic
// watchlist matching logic).
const WATCHLIST_TIER_BONUS = { 1: 25, 2: 10, 3: 5 };
function watchlistScoreBonus(watchlistTier, belowMileageThreshold) {
  if (!watchlistTier) return 0;
  const base = WATCHLIST_TIER_BONUS[watchlistTier] ?? 0;
  if (watchlistTier === 1 && belowMileageThreshold === 0) return -30;
  return base;
}

async function scoreMarketItems(env) {
  const { results: items } = await env.DB.prepare(
    `SELECT id, type, region, hot, ingested_at, watchlist_tier, below_mileage_threshold FROM market_items WHERE expires_at IS NULL OR expires_at > datetime('now')`
  ).all();

  for (const item of items) {
    const ageHours = (Date.now() - new Date(item.ingested_at.replace(' ', 'T') + 'Z').getTime()) / 3600000;
    const recencyScore = Math.max(0, 100 - ageHours);
    const typeWeight = MARKET_TYPE_WEIGHTS[item.type] ?? 10;
    const regionBonus = item.type === 'incentive' && ['tx', 'houston', 'austin'].includes(item.region) ? 20 : 0;
    const hotBonus = item.hot ? 1000 : 0;
    const watchlistBonus = watchlistScoreBonus(item.watchlist_tier, item.below_mileage_threshold);
    await env.DB.prepare(`UPDATE market_items SET score = ? WHERE id = ?`).bind(typeWeight + recencyScore + regionBonus + hotBonus + watchlistBonus, item.id).run();
  }
}

// ── Synthesis ────────────────────────────────────────────────────────
// One Anthropic call/day, forced through a strict tool schema (same
// tool-use pattern as extractListingWithClaude/generateValuationNarrative
// above) rather than "respond only in JSON" prompting — more reliable, and
// consistent with how every other Claude call in this file works.
const MARKET_BRIEF_TOOL = {
  name: 'record_market_brief',
  description: "Record today's synthesized market intelligence brief for The Tape.",
  strict: true,
  input_schema: {
    type: 'object',
    properties: {
      tape: {
        type: 'array', description: 'Exactly 5-6 ticker items.',
        items: {
          type: 'object',
          properties: {
            label: { type: 'string' }, value: { type: 'string' }, change: { type: 'string' },
            direction: { type: 'string', enum: ['up', 'down', 'neutral'] },
          },
          required: ['label', 'value', 'change', 'direction'], additionalProperties: false,
        },
      },
      headline: { type: 'string', description: 'One plain-English sentence: the single most important thing today. No hype — if the day was quiet, say so plainly.' },
      movers: {
        type: 'array', description: 'Up to 5 items, fewer if there is less to report.',
        items: { type: 'object', properties: { label: { type: 'string' }, why: { type: 'string' } }, required: ['label', 'why'], additionalProperties: false },
      },
      incentives: {
        type: 'array', description: 'Up to 8 items, ranked, HOT ones first.',
        items: {
          type: 'object',
          properties: { label: { type: 'string' }, detail: { type: 'string' }, hot: { type: 'boolean' } },
          required: ['label', 'detail', 'hot'], additionalProperties: false,
        },
      },
      recalls: {
        type: 'array', description: 'Up to 3 items.',
        items: { type: 'object', properties: { label: { type: 'string' }, detail: { type: 'string' }, url: { type: 'string' } }, required: ['label', 'detail', 'url'], additionalProperties: false },
      },
      news: {
        type: 'array', description: 'Up to 4 items.',
        items: { type: 'object', properties: { label: { type: 'string' }, url: { type: 'string' } }, required: ['label', 'url'], additionalProperties: false },
      },
      exotic: {
        type: 'array', description: 'Up to 3 items.',
        items: { type: 'object', properties: { label: { type: 'string' }, detail: { type: 'string' }, url: { type: 'string' } }, required: ['label', 'detail', 'url'], additionalProperties: false },
      },
      content_ideas: {
        type: 'array', description: 'Exactly 3 items — no more, no fewer.',
        items: {
          type: 'object',
          properties: { tag: { type: 'string', enum: ['newsletter', 'social'] }, hook: { type: 'string' } },
          required: ['tag', 'hook'], additionalProperties: false,
        },
      },
      one_thing: { type: 'string', description: '2-3 sentence piece of car-market education (holdback, money factor, model-year changeover timing, auction fees, etc.) not already covered recently.' },
      one_thing_topic: { type: 'string', description: 'Short topic label for this one_thing (e.g. "holdback"), used to avoid repeating topics on future days.' },
    },
    required: ['tape', 'headline', 'movers', 'incentives', 'recalls', 'news', 'exotic', 'content_ideas', 'one_thing', 'one_thing_topic'],
    additionalProperties: false,
  },
};

function marketItemSummaryLine(i) {
  return `[${i.hot ? 'HOT ' : ''}${i.region}] ${i.brand || ''} ${i.model || ''} — ${i.title}${i.detail ? `: ${i.detail}` : ''}${i.source_url ? ` (${i.source_url})` : ''}`.replace(/\s+/g, ' ').trim();
}

async function synthesizeMarketBrief(env) {
  const today = new Date().toISOString().slice(0, 10);

  const { results: topItems } = await env.DB.prepare(`
    SELECT * FROM market_items WHERE expires_at IS NULL OR expires_at > datetime('now')
    ORDER BY score DESC LIMIT 60
  `).all();

  const dayRow = await env.DB.prepare(`SELECT * FROM market_daily WHERE day = ?`).bind(today).first();
  const { results: coveredTopics } = await env.DB.prepare(
    `SELECT DISTINCT topic FROM market_one_thing_log WHERE day > date('now', '-45 days')`
  ).all();

  const txIncentiveCount = topItems.filter(i => i.type === 'incentive' && ['tx', 'houston', 'austin'].includes(i.region)).length;

  const itemsByType = {};
  for (const item of topItems) (itemsByType[item.type] ||= []).push(item);

  const prompt = `You are writing "The Tape" — a private, internal daily used-car market brief for a Texas dealer/broker (TheExactMatch), read on a phone first thing in the morning. Plain English, no hype, no manufactured drama. If the day was quiet, say so plainly in the headline — never invent excitement that isn't there. Respond only via the record_market_brief tool.

Today's computed stats:
- Manheim Used Vehicle Value Index: ${dayRow?.used_index ?? 'not yet available'} (as of ${dayRow?.used_index_asof ?? 'n/a'})
- Houston avg days-on-market: ${dayRow?.hou_avg_dom ?? 'n/a'}
- Austin avg days-on-market: ${dayRow?.atx_avg_dom ?? 'n/a'}
- Active TX-region incentives: ${txIncentiveCount}

Recent "one thing" topics already covered (last 45 days) — pick a different topic: ${coveredTopics.map(t => t.topic).join(', ') || 'none yet'}

Incentives (highest score first, HOT = matches an open deal in the pipeline — always lead with these):
${(itemsByType.incentive || []).map(marketItemSummaryLine).join('\n') || 'None ingested today.'}

Market moves / inventory signals:
${[...(itemsByType.market_move || []), ...(itemsByType.inventory_signal || [])].map(marketItemSummaryLine).join('\n') || 'No notable moves today.'}

Recalls:
${(itemsByType.recall || []).map(marketItemSummaryLine).join('\n') || 'None this week.'}

News:
${(itemsByType.news || []).map(marketItemSummaryLine).join('\n') || 'Nothing notable.'}

Exotic/auction corner:
${(itemsByType.auction || []).map(marketItemSummaryLine).join('\n') || 'No results to report.'}

Build the tape (5-6 tickers covering the index, Houston DOM, Austin DOM, TX incentive count, and 1-2 of the day's biggest movers), the headline, top movers with why, ranked incentives (HOT ones first), up to 3 recalls, up to 4 news one-liners, up to 3 exotic auction results, exactly 3 content ideas (draft hooks only — nothing publishes automatically), and one_thing (a fresh education topic).`;

  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({
      model: 'claude-sonnet-4-6', max_tokens: 3000,
      tools: [MARKET_BRIEF_TOOL], tool_choice: { type: 'tool', name: 'record_market_brief' },
      messages: [{ role: 'user', content: prompt }],
    }),
  });
  if (!res.ok) {
    const errBody = await res.text().catch(() => '');
    throw new Error(`Claude API error (market brief synthesis): HTTP ${res.status} — ${errBody}`);
  }
  const data = await res.json();
  if (data.stop_reason === 'refusal') throw new Error('Claude declined the market brief synthesis request');
  const brief = (data.content || []).find(b => b.type === 'tool_use')?.input;
  if (!brief) throw new Error('No brief returned from synthesis call');

  // Array-length caps can no longer be enforced in the tool schema itself
  // (Anthropic's strict mode rejects minItems/maxItems > 1 — confirmed live,
  // HTTP 400 "'minItems' values other than 0 or 1 are not supported") so
  // they're enforced here instead.
  brief.tape = (brief.tape || []).slice(0, 6);
  brief.movers = (brief.movers || []).slice(0, 5);
  brief.incentives = (brief.incentives || []).slice(0, 8);
  brief.recalls = (brief.recalls || []).slice(0, 3);
  brief.news = (brief.news || []).slice(0, 4);
  brief.exotic = (brief.exotic || []).slice(0, 3);
  brief.content_ideas = (brief.content_ideas || []).slice(0, 3);

  await env.DB.prepare(`
    INSERT INTO market_daily (day, brief_json, one_thing, synthesis_ok, tx_incentive_count)
    VALUES (?, ?, ?, 1, ?)
    ON CONFLICT(day) DO UPDATE SET brief_json = excluded.brief_json, one_thing = excluded.one_thing, synthesis_ok = 1, tx_incentive_count = excluded.tx_incentive_count
  `).bind(today, JSON.stringify(brief), brief.one_thing, txIncentiveCount).run();

  await env.DB.prepare(`INSERT INTO market_one_thing_log (day, topic) VALUES (?, ?)`).bind(today, brief.one_thing_topic).run();

  return brief;
}

// ── Reminder email + failure alert ──────────────────────────────────
const MARKET_ADMIN_EMAIL = 'theexactmatch@gmail.com'; // same inbox every other admin alert in this file uses

function marketWeekdayName(date) {
  return date.toLocaleDateString('en-US', { weekday: 'long', timeZone: 'America/Chicago' });
}

async function sendMarketReminderEmail(env, brief, hotMatches, listingsSummary) {
  const weekday = marketWeekdayName(new Date());
  const biggestMoves = (brief.movers || []).slice(0, 3);
  const nearCloseHot = hotMatches.find(m => m.nearClose);

  await sendBrevoEmail(env, {
    to: MARKET_ADMIN_EMAIL,
    subject: `The Tape · ${weekday}: ${brief.headline}`,
    html: brandedEmailHtml(`
      <p style="font-size:1.05rem;"><strong>${escapeHtml(brief.headline)}</strong></p>
      ${biggestMoves.length ? `<ul>${biggestMoves.map(m => `<li>${escapeHtml(m.label)} — ${escapeHtml(m.why)}</li>`).join('')}</ul>` : ''}
      ${nearCloseHot ? `<p><strong>⚡ ${escapeHtml(nearCloseHot.brand)} ${escapeHtml(nearCloseHot.model)} incentive matches an active deal in negotiations/test-drive stage — check the pipeline.</strong></p>` : ''}
      ${listingsSummary && (listingsSummary.soldCount || listingsSummary.disappearedCount) ? `<p>Watchlist: ${listingsSummary.soldCount} car${listingsSummary.soldCount === 1 ? '' : 's'} sold this week, ${listingsSummary.disappearedCount} disappeared — needs your review.</p>` : ''}
      <p style="text-align:center;margin-top:1.5rem;">
        <a href="https://theexactmatch.com/market" style="display:inline-block;padding:.85rem 2rem;background:#0C1C33;color:#F5F0E8;text-decoration:none;border-radius:2px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;font-size:.8rem;">Open The Tape</a>
      </p>
    `),
  });
}

async function sendMarketFailureAlert(env, err) {
  await sendBrevoEmail(env, {
    to: MARKET_ADMIN_EMAIL,
    subject: "The Tape didn't run this morning",
    html: brandedEmailHtml(`
      <p>The Tape's daily synthesis failed this morning — check ingestion logs (Cloudflare dashboard → Workers Logs → theexactmatch-dealer-api) around this time.</p>
      <p><strong>Error:</strong> ${escapeHtml(err?.message || String(err))}</p>
    `),
  });
}

// ── Daily orchestration (runs on the new 0 11 * * * UTC cron) ───────
async function runMarketIngestion(env) {
  await runIngestionSource(env, 'nhtsa', () => ingestNhtsaRecalls(env));
  await runIngestionSource(env, 'autodev', () => ingestAutodevInventorySignals(env));
  await runIngestionSource(env, 'manheim', () => ingestManheimIndex(env));
  await runIngestionSource(env, 'carsdirect', () => ingestIncentives(env));
  await runIngestionSource(env, 'bat', () => ingestAuctionResults(env));
  await runIngestionSource(env, 'pcarmarket', () => ingestPCarMarketResults(env));
  await runIngestionSource(env, 'collectingcars', () => ingestCollectingCarsResults(env));
  await runIngestionSource(env, 'news', () => ingestNews(env));

  // Active-listing tracker (Update 4) — daily refresh of what's currently
  // for sale against the watchlist, then resolve anything that's gone
  // quiet for a week. The web_search sweep (Classic.com/Autotrader/Cars.com)
  // is on-demand only via "Search the market" — not run on this cron, so
  // its cost scales per click rather than per day.
  await runIngestionSource(env, 'bat_active', () => ingestBatActiveListings(env));
  await runIngestionSource(env, 'pcarmarket_active', () => ingestPCarMarketActiveListings(env));
  await runIngestionSource(env, 'collectingcars_active', () => ingestCollectingCarsActiveListings(env));
  await resolveStaleActiveListings(env).catch(err => console.error('[market] stale-listing resolution failed', err));

  await cleanupExpiredMarketItems(env).catch(err => console.error('[market] cleanup failed', err));

  const hotMatches = await crossCheckPipelineMatches(env).catch(err => { console.error('[market] safety net failed', err); return []; });
  await scoreMarketItems(env).catch(err => console.error('[market] scoring failed', err));

  const soldWeekRow = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM active_listings WHERE status = 'confirmed_sold' AND resolved_at > datetime('now', '-7 days')`
  ).first().catch(() => null);
  const disappearedRow = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM active_listings WHERE status = 'disappeared_unconfirmed'`
  ).first().catch(() => null);
  const listingsSummary = { soldCount: soldWeekRow?.n ?? 0, disappearedCount: disappearedRow?.n ?? 0 };

  try {
    const brief = await synthesizeMarketBrief(env);
    await sendMarketReminderEmail(env, brief, hotMatches, listingsSummary);
  } catch (err) {
    console.error('[market] synthesis failed', err?.stack || err);
    const today = new Date().toISOString().slice(0, 10);
    await env.DB.prepare(`
      INSERT INTO market_daily (day, synthesis_ok) VALUES (?, 0)
      ON CONFLICT(day) DO UPDATE SET synthesis_ok = 0
    `).bind(today).run();
    await sendMarketFailureAlert(env, err);
  }
}

// ── The Tape: admin API ─────────────────────────────────────────────
async function adminMarketToday(request, env) {
  const today = new Date().toISOString().slice(0, 10);
  const row = await env.DB.prepare(`SELECT * FROM market_daily WHERE day = ?`).bind(today).first();
  const pipelineRow = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM partner_leads WHERE status NOT IN ('won_delivered', 'lost')`
  ).first();
  const openPipelineCount = pipelineRow?.n ?? 0;

  if (!row) return json({ day: today, brief: null, synthesis_ok: null, open_pipeline_count: openPipelineCount });
  return json({
    day: row.day,
    used_index: row.used_index, used_index_asof: row.used_index_asof,
    hou_avg_dom: row.hou_avg_dom, atx_avg_dom: row.atx_avg_dom,
    dom_by_segment: row.dom_by_segment ? JSON.parse(row.dom_by_segment) : [],
    tx_incentive_count: row.tx_incentive_count,
    open_pipeline_count: openPipelineCount,
    synthesis_ok: !!row.synthesis_ok,
    brief: row.brief_json ? JSON.parse(row.brief_json) : null,
  });
}

async function adminMarketHistory(request, env) {
  const { results } = await env.DB.prepare(
    `SELECT day, used_index, used_index_asof, hou_avg_dom, atx_avg_dom FROM market_daily
     WHERE day > date('now', '-90 days') ORDER BY day ASC`
  ).all();
  return json({ history: results });
}

// Manual entry is a first-class source for Tier 1 exotics — those trade
// privately/through dealer networks as much as at auction, so this is the
// intended path for Jeff to log pricing intel heard through dealer
// relationships (see exotic_watchlist notes). Runs the same watchlist match
// as automated auction ingestion whenever brand/model/title looks exotic.
async function adminCreateMarketItem(request, env) {
  const body = await request.json().catch(() => ({}));
  if (!body.title || !body.type) return json({ error: 'title and type are required.' }, 400);

  const taxonomy = taxonomyLookup(body.brand, body.model);
  const year = body.year != null && body.year !== '' ? parseInt(body.year, 10) : extractYearFromTitle(body.title);
  const mileage = body.mileage != null && body.mileage !== '' ? parseInt(body.mileage, 10) : extractMileageFromTitle(body.title);

  let wlMatch = null, belowThreshold = null;
  if (body.type === 'auction' || body.type === 'market_move') {
    const watchlistRows = await loadActiveWatchlist(env);
    wlMatch = matchExoticWatchlistRow(watchlistRows, { title: body.title, brand: body.brand, model: body.model, year });
    belowThreshold = wlMatch ? computeBelowMileageThreshold(wlMatch, mileage) : null;
  }

  const result = await env.DB.prepare(`
    INSERT INTO market_items (type, title, detail, source, source_url, brand, model, body_style, size, tier, electrified, region, direction, magnitude, ends_at, ingested_at, expires_at, mileage, watchlist_id, watchlist_tier, below_mileage_threshold)
    VALUES (?, ?, ?, 'manual', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), ?, ?, ?, ?, ?)
  `).bind(
    body.type, body.title, body.detail || null, body.source_url || null,
    body.brand || wlMatch?.brand || null, body.model || wlMatch?.model || null,
    body.body_style || taxonomy?.body_style || null, body.size || taxonomy?.size || null,
    body.tier || taxonomy?.tier || null, body.electrified || 'none',
    body.region || 'national', body.direction || 'neutral', body.magnitude ?? null,
    body.ends_at || null, body.expires_at || toSqliteDatetime(new Date(Date.now() + 30 * 24 * 3600 * 1000)),
    mileage, wlMatch?.id ?? null, wlMatch?.tier ?? null, belowThreshold
  ).run();

  return json({ success: true, id: result.meta.last_row_id, watchlist_match: wlMatch ? { id: wlMatch.id, tier: wlMatch.tier, brand: wlMatch.brand, model: wlMatch.model, trim: wlMatch.trim } : null });
}

// Ingested brand/model combos that fell through taxonomy.json with no
// mapping — surfaced so an admin can quick-map them from real ingested
// data instead of guessing at ~200 models up front.
async function adminMarketUnmapped(request, env) {
  const { results } = await env.DB.prepare(`
    SELECT DISTINCT brand, model FROM market_items
    WHERE brand IS NOT NULL AND model IS NOT NULL AND body_style IS NULL
    ORDER BY brand, model
  `).all();
  return json({ unmapped: results });
}

// Maps every ingested market_items row for this brand/model (case-
// insensitive) to the given taxonomy — not a persistent override table
// (taxonomy.json stays the source of truth for future ingestion runs),
// just a quick fix-up for what's already on the board today.
async function adminMapMarketTaxonomy(request, env) {
  const body = await request.json().catch(() => ({}));
  const { brand, model, body_style, size, tier } = body;
  if (!brand || !model || !body_style || !size || !tier) {
    return json({ error: 'brand, model, body_style, size, and tier are all required.' }, 400);
  }
  const result = await env.DB.prepare(`
    UPDATE market_items SET body_style = ?, size = ?, tier = ?
    WHERE LOWER(brand) = LOWER(?) AND LOWER(model) = LOWER(?)
  `).bind(body_style, size, tier, brand, model).run();
  return json({ success: true, updated: result.meta.changes });
}

async function adminMarketSources(request, env) {
  const { results } = await env.DB.prepare(`SELECT * FROM market_source_status ORDER BY source`).all();
  return json({ sources: results });
}

// ── Saved Searches (admin: save criteria, get emailed on new matches) ──
// Reuses searchAutodevListings (no partnerDealers — this is Jeff's own
// search, not a customer match) rather than a new data source. Dedupe is
// keyed on vdp_url, not vin, since a relist under a new url should still
// notify even for a vin already seen once.
async function checkOneSavedSearch(env, search) {
  const { listings } = await searchAutodevListings(env, {
    make: search.make, model: search.model, trim: search.trim,
    zip: search.zip, yearMin: search.year_min, yearMax: search.year_max,
    priceMax: search.price_max, maxMileage: search.max_mileage,
    used: search.used == null ? undefined : !!search.used,
  });

  const newMatches = [];
  for (const l of listings) {
    if (!l.vdp_url) continue;
    const result = await env.DB.prepare(`
      INSERT INTO saved_search_matches (saved_search_id, vin, vdp_url, year, make, model, trim, price, mileage, dealer_name, dealer_city, dealer_state)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(saved_search_id, vdp_url) DO NOTHING
    `).bind(
      search.id, l.vin || null, l.vdp_url, l.year ?? null, l.make || null, l.model || null, l.trim || null,
      l.price ?? null, l.mileage ?? null, l.dealer_name || null, l.dealer_city || null, l.dealer_state || null
    ).run();
    if (result.meta.changes > 0) newMatches.push(l);
  }

  await env.DB.prepare(`UPDATE saved_searches SET last_checked_at = datetime('now') WHERE id = ?`).bind(search.id).run();

  if (newMatches.length) {
    await sendSavedSearchAlertEmail(env, search, newMatches);
    await env.DB.prepare(`
      UPDATE saved_search_matches SET notified_at = datetime('now')
      WHERE saved_search_id = ? AND vdp_url IN (${newMatches.map(() => '?').join(',')}) AND notified_at IS NULL
    `).bind(search.id, ...newMatches.map(l => l.vdp_url)).run();
  }

  return newMatches;
}

async function sendSavedSearchAlertEmail(env, search, newMatches) {
  const rows = newMatches.slice(0, 5).map(l => `
    <li>
      <strong>${escapeHtml([l.year, l.make, l.model, l.trim].filter(Boolean).join(' '))}</strong>
      ${l.price ? ` — $${Number(l.price).toLocaleString()}` : ''}${l.mileage ? ` — ${Number(l.mileage).toLocaleString()} mi` : ''}<br/>
      ${escapeHtml([l.dealer_name, l.dealer_city, l.dealer_state].filter(Boolean).join(', '))}
      ${l.vdp_url ? ` — <a href="${escapeHtml(l.vdp_url)}">View listing</a>` : ''}
    </li>`).join('');
  const more = newMatches.length > 5 ? `<p>+ ${newMatches.length - 5} more in the portal.</p>` : '';

  await sendBrevoEmail(env, {
    to: search.alert_email || MARKET_ADMIN_EMAIL,
    subject: `${newMatches.length} new match${newMatches.length === 1 ? '' : 'es'}: ${search.label}`,
    html: brandedEmailHtml(`
      <p style="font-size:1.05rem;"><strong>${escapeHtml(search.label)}</strong> — ${newMatches.length} new match${newMatches.length === 1 ? '' : 'es'}</p>
      <ul>${rows}</ul>
      ${more}
      <p style="text-align:center;margin-top:1.5rem;">
        <a href="https://theexactmatch.com/Dealerportal.html?ss=${search.id}" style="display:inline-block;padding:.85rem 2rem;background:#0C1C33;color:#F5F0E8;text-decoration:none;border-radius:2px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;font-size:.8rem;">View Matches</a>
      </p>
    `),
  });
}

// Runs on the daily 0 13 * * * UTC cron.
async function checkSavedSearches(env) {
  const { results: searches } = await env.DB.prepare(`SELECT * FROM saved_searches WHERE active = 1`).all();
  for (const search of searches) {
    try {
      await checkOneSavedSearch(env, search);
    } catch (err) {
      console.error('[saved-search] check failed', search.id, search.label, err);
    }
  }
}

async function adminListSavedSearches(request, env) {
  const { results } = await env.DB.prepare(`
    SELECT s.*, (SELECT COUNT(*) FROM saved_search_matches m WHERE m.saved_search_id = s.id) AS match_count
    FROM saved_searches s ORDER BY s.created_at DESC
  `).all();
  return json({ searches: results });
}

async function adminCreateSavedSearch(request, env) {
  const body = await request.json().catch(() => ({}));
  if (!body.label || !body.label.trim()) return json({ error: 'label is required.' }, 400);
  if (!body.make && !body.model) return json({ error: 'At least make or model is required.' }, 400);

  const result = await env.DB.prepare(`
    INSERT INTO saved_searches (label, make, model, trim, year_min, year_max, price_max, max_mileage, zip, used, alert_email, active)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
  `).bind(
    body.label.trim(),
    body.make?.trim() || null, body.model?.trim() || null, body.trim_level?.trim() || null,
    body.year_min != null && body.year_min !== '' ? parseInt(body.year_min, 10) : null,
    body.year_max != null && body.year_max !== '' ? parseInt(body.year_max, 10) : null,
    body.price_max != null && body.price_max !== '' ? parseInt(body.price_max, 10) : null,
    body.max_mileage != null && body.max_mileage !== '' ? parseInt(body.max_mileage, 10) : null,
    body.zip?.trim() || null,
    body.used === true ? 1 : (body.used === false ? 0 : null),
    body.alert_email?.trim() || MARKET_ADMIN_EMAIL
  ).run();

  return json({ success: true, id: result.meta.last_row_id });
}

async function adminUpdateSavedSearch(request, env, params) {
  const id = params.id;
  const body = await request.json().catch(() => ({}));
  const existing = await env.DB.prepare(`SELECT * FROM saved_searches WHERE id = ?`).bind(id).first();
  if (!existing) return json({ error: 'Saved search not found.' }, 404);

  await env.DB.prepare(`
    UPDATE saved_searches SET
      label = ?, make = ?, model = ?, trim = ?, year_min = ?, year_max = ?, price_max = ?, max_mileage = ?, zip = ?, used = ?, alert_email = ?, active = ?
    WHERE id = ?
  `).bind(
    body.label !== undefined ? body.label.trim() : existing.label,
    body.make !== undefined ? (body.make?.trim() || null) : existing.make,
    body.model !== undefined ? (body.model?.trim() || null) : existing.model,
    body.trim_level !== undefined ? (body.trim_level?.trim() || null) : existing.trim,
    body.year_min !== undefined ? (body.year_min !== '' && body.year_min != null ? parseInt(body.year_min, 10) : null) : existing.year_min,
    body.year_max !== undefined ? (body.year_max !== '' && body.year_max != null ? parseInt(body.year_max, 10) : null) : existing.year_max,
    body.price_max !== undefined ? (body.price_max !== '' && body.price_max != null ? parseInt(body.price_max, 10) : null) : existing.price_max,
    body.max_mileage !== undefined ? (body.max_mileage !== '' && body.max_mileage != null ? parseInt(body.max_mileage, 10) : null) : existing.max_mileage,
    body.zip !== undefined ? (body.zip?.trim() || null) : existing.zip,
    body.used !== undefined ? (body.used === true ? 1 : (body.used === false ? 0 : null)) : existing.used,
    body.alert_email !== undefined ? (body.alert_email?.trim() || MARKET_ADMIN_EMAIL) : existing.alert_email,
    body.active != null ? (body.active ? 1 : 0) : existing.active,
    id
  ).run();

  return json({ success: true });
}

async function adminDeleteSavedSearch(request, env, params) {
  const existing = await env.DB.prepare(`SELECT id FROM saved_searches WHERE id = ?`).bind(params.id).first();
  if (!existing) return json({ error: 'Saved search not found.' }, 404);
  await env.DB.prepare(`DELETE FROM saved_searches WHERE id = ?`).bind(params.id).run();
  return json({ success: true });
}

async function adminListSavedSearchMatches(request, env, params) {
  const existing = await env.DB.prepare(`SELECT id FROM saved_searches WHERE id = ?`).bind(params.id).first();
  if (!existing) return json({ error: 'Saved search not found.' }, 404);
  const { results } = await env.DB.prepare(
    `SELECT * FROM saved_search_matches WHERE saved_search_id = ? ORDER BY first_seen DESC`
  ).bind(params.id).all();
  return json({ matches: results });
}

// On-demand check, for testing a new search or not waiting for the daily cron.
async function adminCheckSavedSearchNow(request, env, params) {
  const search = await env.DB.prepare(`SELECT * FROM saved_searches WHERE id = ?`).bind(params.id).first();
  if (!search) return json({ error: 'Saved search not found.' }, 404);
  const newMatches = await checkOneSavedSearch(env, search);
  return json({ success: true, new_match_count: newMatches.length });
}

// ── Exotic watchlist admin (market/watchlist.html) ──────────────────
// Runtime CRUD — no deploy/migration needed to add, edit, or retire a
// watchlist entry (spec: self-service watchlist management). Deactivate
// rather than hard-delete so history isn't lost.
async function adminListWatchlist(request, env) {
  const { results } = await env.DB.prepare(
    `SELECT * FROM exotic_watchlist ORDER BY tier ASC, brand ASC, model ASC, trim ASC`
  ).all();
  const activeCount = results.filter(r => r.active).length;
  return json({ entries: results, active_count: activeCount });
}

async function adminCreateWatchlistEntry(request, env) {
  const body = await request.json().catch(() => ({}));
  if (!body.brand || !body.model || !body.tier) return json({ error: 'brand, model, and tier are required.' }, 400);
  const tier = parseInt(body.tier, 10);
  if (![1, 2, 3].includes(tier)) return json({ error: 'tier must be 1, 2, or 3.' }, 400);

  const result = await env.DB.prepare(`
    INSERT INTO exotic_watchlist (brand, model, trim, year_start, year_end, tier, max_mileage, notes, active)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
  `).bind(
    body.brand.trim(), body.model.trim(), body.trim_level?.trim() || null,
    body.year_start != null && body.year_start !== '' ? parseInt(body.year_start, 10) : null,
    body.year_end != null && body.year_end !== '' ? parseInt(body.year_end, 10) : null,
    tier,
    body.max_mileage != null && body.max_mileage !== '' ? parseInt(body.max_mileage, 10) : null,
    body.notes?.trim() || null
  ).run();

  return json({ success: true, id: result.meta.last_row_id });
}

async function adminUpdateWatchlistEntry(request, env, params) {
  const id = params.id;
  const body = await request.json().catch(() => ({}));
  const existing = await env.DB.prepare(`SELECT * FROM exotic_watchlist WHERE id = ?`).bind(id).first();
  if (!existing) return json({ error: 'Watchlist entry not found.' }, 404);

  const tier = body.tier != null ? parseInt(body.tier, 10) : existing.tier;
  if (![1, 2, 3].includes(tier)) return json({ error: 'tier must be 1, 2, or 3.' }, 400);

  await env.DB.prepare(`
    UPDATE exotic_watchlist SET
      brand = ?, model = ?, trim = ?, year_start = ?, year_end = ?, tier = ?, max_mileage = ?, notes = ?, active = ?
    WHERE id = ?
  `).bind(
    body.brand?.trim() || existing.brand,
    body.model?.trim() || existing.model,
    body.trim_level !== undefined ? (body.trim_level?.trim() || null) : existing.trim,
    body.year_start !== undefined ? (body.year_start !== '' && body.year_start != null ? parseInt(body.year_start, 10) : null) : existing.year_start,
    body.year_end !== undefined ? (body.year_end !== '' && body.year_end != null ? parseInt(body.year_end, 10) : null) : existing.year_end,
    tier,
    body.max_mileage !== undefined ? (body.max_mileage !== '' && body.max_mileage != null ? parseInt(body.max_mileage, 10) : null) : existing.max_mileage,
    body.notes !== undefined ? (body.notes?.trim() || null) : existing.notes,
    body.active != null ? (body.active ? 1 : 0) : existing.active,
    id
  ).run();

  return json({ success: true });
}

// Distinct brand/model pairs already entered, for the admin form's
// autocomplete (free-text fields, not a locked dropdown — new brands/models
// should stay addable on the fly).
// Suggestions only, never blocking — the add-entry form's autocomplete is
// seeded from both what's already on the watchlist and the broader
// vehicle_reference table (spec: Update 2), but any typed brand/model can
// still be saved even if it's in neither.
async function adminWatchlistBrands(request, env) {
  const { results: watchlistPairs } = await env.DB.prepare(
    `SELECT DISTINCT brand, model FROM exotic_watchlist ORDER BY brand, model`
  ).all();
  const { results: referencePairs } = await env.DB.prepare(
    `SELECT DISTINCT brand, model FROM vehicle_reference ORDER BY brand, model`
  ).all();
  const pairs = [...watchlistPairs, ...referencePairs];
  const brands = [...new Set(pairs.map(r => r.brand))].sort();
  const models = [...new Set(pairs.map(r => r.model))].sort();
  // `pairs` is the full brand+model union (not just watchlist) so the
  // add-entry form can filter the Model datalist down to whatever's valid
  // for the selected Make.
  return json({ brands, models, pairs });
}

// Grouped-by-tier view for the /market exotic corner panel — joins matched
// auction items to their watchlist row so the frontend can show tier
// headers and a "clean example" badge for below-threshold Tier 1 matches,
// plus a short list of recent unmatched auction activity for context.
async function adminMarketExotic(request, env) {
  const { results: matched } = await env.DB.prepare(`
    SELECT mi.id, mi.title, mi.detail, mi.source, mi.source_url, mi.brand, mi.model, mi.mileage,
           mi.below_mileage_threshold, mi.ingested_at,
           ew.tier AS watchlist_tier, ew.trim AS watchlist_trim, ew.notes AS watchlist_notes
    FROM market_items mi
    JOIN exotic_watchlist ew ON mi.watchlist_id = ew.id
    WHERE mi.type = 'auction' AND (mi.expires_at IS NULL OR mi.expires_at > datetime('now'))
    ORDER BY ew.tier ASC, mi.below_mileage_threshold DESC, mi.ingested_at DESC
  `).all();

  const tiers = [1, 2, 3].map(tier => ({
    tier,
    entries: matched.filter(m => m.watchlist_tier === tier),
  }));

  // Since ingestion now hard-filters to watchlist-or-vehicle_reference
  // matches only, everything reaching this table with no watchlist_id is
  // by construction a vehicle_reference-only match — the "broader net"
  // default per spec. To tighten this to watchlist matches only, change the
  // hard filter at ingestion time (drop `|| refMatch` in each ingest*
  // function) rather than this query — nothing not already stored can show
  // up here regardless of what this SELECT does.
  const { results: unmatched } = await env.DB.prepare(`
    SELECT id, title, detail, source, source_url, brand, model, mileage, ingested_at
    FROM market_items
    WHERE type = 'auction' AND watchlist_id IS NULL AND (expires_at IS NULL OR expires_at > datetime('now'))
    ORDER BY ingested_at DESC LIMIT 10
  `).all();

  return json({ tiers, unmatched });
}

// One-time (re-runnable) cleanup for auction junk stored before the hard
// ingestion filter existed — re-checks every stored auction item against
// the same watchlist-or-vehicle_reference filter now applied at ingestion
// time, and deletes anything that matches neither, so the exotic corner
// clears immediately instead of waiting out the 14-day expiry.
async function adminMarketCleanupJunkAuctions(request, env) {
  const watchlistRows = await loadActiveWatchlist(env);
  const referenceRows = await loadVehicleReference(env);
  const exclusionRows = await loadActiveExclusions(env);

  const { results: items } = await env.DB.prepare(
    `SELECT id, title, brand, model FROM market_items WHERE type = 'auction'`
  ).all();

  let deleted = 0;
  const removedTitles = [];
  for (const item of items) {
    const wlMatch = matchExoticWatchlistRow(watchlistRows, { title: item.title, brand: item.brand, model: item.model });
    const refMatch = wlMatch ? null : matchVehicleReference(referenceRows, { title: item.title, brand: item.brand, model: item.model });
    const isJunk = (!wlMatch && !refMatch) || isExcludedByRules(exclusionRows, { title: item.title, brand: item.brand, model: item.model });
    if (!isJunk) continue;

    await env.DB.prepare(`DELETE FROM market_items WHERE id = ?`).bind(item.id).run();
    deleted++;
    if (removedTitles.length < 25) removedTitles.push(item.title);
  }

  return json({ checked: items.length, deleted, kept: items.length - deleted, removed_titles: removedTitles });
}

// "Not relevant" action (spec: Update 3 self-service feedback loop) — hides
// the flagged item immediately and, where the reason gives enough to work
// with, logs a durable market_exclusions rule so the same kind of listing
// is filtered at ingestion time going forward without a coding session.
async function adminMarketItemNotRelevant(request, env, params) {
  const id = params.id;
  const body = await request.json().catch(() => ({}));
  const reason = body.reason; // 'mismatch' | 'wrong_trim' | 'parts_project' | 'other'
  const note = body.note?.trim() || null;

  const item = await env.DB.prepare(`SELECT * FROM market_items WHERE id = ?`).bind(id).first();
  if (!item) return json({ error: 'Item not found.' }, 404);

  // Hide immediately regardless of reason — this is the one part of the
  // action that always happens.
  await env.DB.prepare(`UPDATE market_items SET expires_at = datetime('now') WHERE id = ?`).bind(id).run();

  const exclusionsCreated = [];

  if (reason === 'mismatch' && item.brand && item.model) {
    const result = await env.DB.prepare(`
      INSERT INTO market_exclusions (scope, brand, model, reason) VALUES ('brand_model', ?, ?, ?)
    `).bind(item.brand, item.model, note || 'Flagged: not actually this car').run();
    exclusionsCreated.push(result.meta.last_row_id);

  } else if (reason === 'wrong_trim' && item.brand && item.model) {
    // Trim isn't a column on market_items itself — only reachable via the
    // matched watchlist row, if there is one. Without a trim to key off,
    // a scope=brand_model_trim rule would have nothing to match against,
    // so fall back to excluding at brand+model level instead.
    let trim = null;
    if (item.watchlist_id) {
      const wl = await env.DB.prepare(`SELECT trim FROM exotic_watchlist WHERE id = ?`).bind(item.watchlist_id).first();
      trim = wl?.trim || null;
    }
    if (trim) {
      const result = await env.DB.prepare(`
        INSERT INTO market_exclusions (scope, brand, model, trim, reason) VALUES ('brand_model_trim', ?, ?, ?, ?)
      `).bind(item.brand, item.model, trim, note || 'Flagged: wrong trim/spec').run();
      exclusionsCreated.push(result.meta.last_row_id);
    } else {
      const result = await env.DB.prepare(`
        INSERT INTO market_exclusions (scope, brand, model, reason) VALUES ('brand_model', ?, ?, ?)
      `).bind(item.brand, item.model, note || 'Flagged: wrong trim/spec (trim unknown, excluded at brand+model level)').run();
      exclusionsCreated.push(result.meta.last_row_id);
    }

  } else if (reason === 'parts_project') {
    const titleLower = (item.title || '').toLowerCase();
    const detected = NOT_RELEVANT_KEYWORD_CANDIDATES.filter(k => titleLower.includes(k));
    for (const kw of detected) {
      const existingRule = await env.DB.prepare(
        `SELECT id FROM market_exclusions WHERE scope = 'listing_keyword' AND keyword = ? AND active = 1`
      ).bind(kw).first();
      if (existingRule) continue; // already covered, no need for a duplicate row
      const result = await env.DB.prepare(`
        INSERT INTO market_exclusions (scope, keyword, reason) VALUES ('listing_keyword', ?, ?)
      `).bind(kw, note || 'Flagged: parts/chassis/project only, not a complete vehicle').run();
      exclusionsCreated.push(result.meta.last_row_id);
    }

  } else if (note) {
    // 'other' (or an unrecognized reason) — nothing structured enough to
    // assert an automated rule from free text, but keep the note visible in
    // the exclusions admin list (inactive: it never gets applied at
    // ingestion, isJunkListingTitle-equivalent checks skip keyword-less rows).
    await env.DB.prepare(`
      INSERT INTO market_exclusions (scope, reason, active) VALUES ('listing_keyword', ?, 0)
    `).bind(note).run();
  }

  return json({ success: true, hidden_item_id: Number(id), exclusions_created: exclusionsCreated });
}

// ── Exclusions admin (market/exclusions.html) ───────────────────────
async function adminListExclusions(request, env) {
  const { results } = await env.DB.prepare(
    `SELECT * FROM market_exclusions ORDER BY scope ASC, created_at DESC`
  ).all();
  return json({ exclusions: results, active_count: results.filter(r => r.active).length });
}

async function adminUpdateExclusion(request, env, params) {
  const id = params.id;
  const body = await request.json().catch(() => ({}));
  const existing = await env.DB.prepare(`SELECT id FROM market_exclusions WHERE id = ?`).bind(id).first();
  if (!existing) return json({ error: 'Exclusion rule not found.' }, 404);

  await env.DB.prepare(`UPDATE market_exclusions SET active = ? WHERE id = ?`)
    .bind(body.active ? 1 : 0, id).run();
  return json({ success: true });
}

// ── Active listings admin (market/listings.html) ────────────────────
async function adminListActiveListings(request, env) {
  const url = new URL(request.url);
  const watchlistId = url.searchParams.get('watchlist_id');
  const status = url.searchParams.get('status');
  const source = url.searchParams.get('source');

  const clauses = [];
  const binds = [];
  if (watchlistId) { clauses.push('al.watchlist_id = ?'); binds.push(watchlistId); }
  if (status) { clauses.push('al.status = ?'); binds.push(status); }
  if (source) { clauses.push('al.source = ?'); binds.push(source); }
  const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';

  const { results } = await env.DB.prepare(`
    SELECT al.*, ew.tier AS watchlist_tier, ew.trim AS watchlist_trim, ew.notes AS watchlist_notes
    FROM active_listings al
    JOIN exotic_watchlist ew ON al.watchlist_id = ew.id
    ${where}
    ORDER BY al.status ASC, al.last_seen DESC
  `).bind(...binds).all();

  return json({ listings: results });
}

// On-demand trigger for the "Search the market" button — runs the three
// direct-scrape sources plus the web_search sweep immediately (rather than
// waiting for the daily cron), then resolves anything already stale.
async function adminMarketListingsSearch(request, env) {
  const results = { bat: null, pcarmarket: null, collectingcars: null, web_search: null, resolution: null };

  await runIngestionSource(env, 'bat_active', () => ingestBatActiveListings(env));
  await runIngestionSource(env, 'pcarmarket_active', () => ingestPCarMarketActiveListings(env));
  await runIngestionSource(env, 'collectingcars_active', () => ingestCollectingCarsActiveListings(env));
  try {
    results.web_search = await ingestWebSearchActiveListings(env);
  } catch (err) {
    console.error('[market] web-search sweep failed', err?.stack || err);
  }
  await resolveStaleActiveListings(env).catch(err => console.error('[market] stale-listing resolution failed', err));

  const { results: counts } = await env.DB.prepare(
    `SELECT status, COUNT(*) as count FROM active_listings GROUP BY status`
  ).all();
  return json({ success: true, status_counts: counts, web_search: results.web_search });
}

// Manual resolve — the form Jeff uses on a disappeared_unconfirmed row once
// he finds out what actually happened (sold elsewhere, pulled, relisted).
async function adminResolveActiveListing(request, env, params) {
  const id = params.id;
  const body = await request.json().catch(() => ({}));
  const existing = await env.DB.prepare(`SELECT id FROM active_listings WHERE id = ?`).bind(id).first();
  if (!existing) return json({ error: 'Listing not found.' }, 404);
  if (!body.status) return json({ error: 'status is required.' }, 400);

  await env.DB.prepare(`
    UPDATE active_listings SET status = ?, sold_price = ?, resolution_note = ?, resolved_at = datetime('now') WHERE id = ?
  `).bind(body.status, body.sold_price ?? null, body.resolution_note || null, id).run();

  return json({ success: true });
}

// Weekly report: confirmed sales in the trailing 7 days (real comp data —
// feed it back into the exotic corner narrative) and anything currently
// sitting in disappeared_unconfirmed (the bucket Jeff needs to manually
// check on).
async function adminActiveListingsReport(request, env) {
  const { results: soldThisWeek } = await env.DB.prepare(`
    SELECT al.*, ew.tier AS watchlist_tier, ew.trim AS watchlist_trim
    FROM active_listings al JOIN exotic_watchlist ew ON al.watchlist_id = ew.id
    WHERE al.status = 'confirmed_sold' AND al.resolved_at > datetime('now', '-7 days')
    ORDER BY al.resolved_at DESC
  `).all();

  const { results: disappeared } = await env.DB.prepare(`
    SELECT al.*, ew.tier AS watchlist_tier, ew.trim AS watchlist_trim
    FROM active_listings al JOIN exotic_watchlist ew ON al.watchlist_id = ew.id
    WHERE al.status = 'disappeared_unconfirmed'
    ORDER BY al.last_seen DESC
  `).all();

  return json({ sold_this_week: soldThisWeek, disappeared_needs_review: disappeared });
}

// ── Price history by car (Update 5) — shared between the watchlist page's
// expandable history panel and the calls-log auto-link evidence ─────────
async function getConfirmedSoldSalesForCar(env, { brand, model, trim, yearStart, yearEnd }) {
  const clauses = [`al.status = 'confirmed_sold'`, `LOWER(al.brand) = LOWER(?)`, `LOWER(al.model) = LOWER(?)`];
  const binds = [brand, model];
  if (trim) { clauses.push(`LOWER(al.trim) = LOWER(?)`); binds.push(trim); }
  if (yearStart != null) { clauses.push(`(al.year IS NULL OR al.year >= ?)`); binds.push(yearStart); }
  if (yearEnd != null) { clauses.push(`(al.year IS NULL OR al.year <= ?)`); binds.push(yearEnd); }

  const { results } = await env.DB.prepare(`
    SELECT al.* FROM active_listings al WHERE ${clauses.join(' AND ')} ORDER BY al.resolved_at ASC
  `).bind(...binds).all();
  return results;
}

function average(arr) {
  const nums = arr.filter(p => p != null);
  return nums.length ? nums.reduce((a, c) => a + c, 0) / nums.length : null;
}

// Per-car sold-comp datasets are inherently small (a handful of sales a
// year even for actively-traded Tier 1 cars), so this is a lower bar than
// the DOM fix's 15/8 segment-wide thresholds — but the same principle:
// don't say "up" or "down" off 2-3 data points. First-half-vs-second-half
// average (chronological) is a simple, honest trend signal that doesn't
// overreact to one noisy outlier sale.
const CAR_TREND_MIN_N = 5;
function computeSalesStats(sales) {
  const n = sales.length;
  const prices = sales.map(s => s.sold_price).filter(p => p != null);
  if (!n || !prices.length) return { n, avg: null, min: null, max: null, trend: null };

  const avg = Math.round(average(prices));
  const min = Math.min(...prices);
  const max = Math.max(...prices);

  let trend = null;
  if (n >= CAR_TREND_MIN_N) {
    const mid = Math.floor(n / 2);
    const firstHalfAvg = average(sales.slice(0, mid).map(s => s.sold_price));
    const secondHalfAvg = average(sales.slice(mid).map(s => s.sold_price));
    if (firstHalfAvg != null && secondHalfAvg != null) {
      const pctChange = (secondHalfAvg - firstHalfAvg) / firstHalfAvg;
      trend = Math.abs(pctChange) < 0.03 ? 'flat' : (pctChange > 0 ? 'up' : 'down');
    }
  }
  return { n, avg, min, max, trend };
}

async function adminMarketHistoryByCar(request, env) {
  const url = new URL(request.url);
  const brand = url.searchParams.get('brand');
  const model = url.searchParams.get('model');
  const trim = url.searchParams.get('trim') || null;
  const yearStart = url.searchParams.get('year_start') ? parseInt(url.searchParams.get('year_start'), 10) : null;
  const yearEnd = url.searchParams.get('year_end') ? parseInt(url.searchParams.get('year_end'), 10) : null;
  if (!brand || !model) return json({ error: 'brand and model are required.' }, 400);

  const sales = await getConfirmedSoldSalesForCar(env, { brand, model, trim, yearStart, yearEnd });
  const stats = computeSalesStats(sales);
  return json({ sales, stats });
}

// ── Calls log (market/calls.html) ───────────────────────────────────
async function adminListMarketCalls(request, env) {
  const url = new URL(request.url);
  const pending = url.searchParams.get('pending');
  const where = pending === '1' ? 'WHERE resolution IS NULL' : '';
  const { results } = await env.DB.prepare(
    `SELECT * FROM market_calls ${where} ORDER BY called_at DESC`
  ).all();
  return json({ calls: results });
}

async function adminCreateMarketCall(request, env) {
  const body = await request.json().catch(() => ({}));
  if (!body.brand || !body.model || !body.call_text) return json({ error: 'brand, model, and call_text are required.' }, 400);

  const result = await env.DB.prepare(`
    INSERT INTO market_calls (brand, model, trim, year_start, year_end, call_text, called_at, review_date)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).bind(
    body.brand.trim(), body.model.trim(), body.trim_level?.trim() || null,
    body.year_start != null && body.year_start !== '' ? parseInt(body.year_start, 10) : null,
    body.year_end != null && body.year_end !== '' ? parseInt(body.year_end, 10) : null,
    body.call_text.trim(),
    body.called_at || toSqliteDatetime(new Date()),
    body.review_date || null
  ).run();

  return json({ success: true, id: result.meta.last_row_id });
}

// Single-call detail, WITH the auto-linked evidence (Update 5) — confirmed
// sales for this call's brand/model/trim that happened after called_at, so
// resolving a call is "look at the real data" instead of manual digging.
// Never auto-resolves anything; correct/incorrect/early/unclear stays
// Jeff's judgment call via adminResolveMarketCall.
async function adminGetMarketCall(request, env, params) {
  const call = await env.DB.prepare(`SELECT * FROM market_calls WHERE id = ?`).bind(params.id).first();
  if (!call) return json({ error: 'Call not found.' }, 404);

  const allSales = await getConfirmedSoldSalesForCar(env, {
    brand: call.brand, model: call.model, trim: call.trim, yearStart: call.year_start, yearEnd: call.year_end,
  });
  const calledAtMs = new Date(call.called_at.replace(' ', 'T') + 'Z').getTime();
  const salesAfterCall = allSales.filter(s => new Date(s.resolved_at.replace(' ', 'T') + 'Z').getTime() >= calledAtMs);
  const salesBeforeCall = allSales.filter(s => new Date(s.resolved_at.replace(' ', 'T') + 'Z').getTime() < calledAtMs);

  return json({
    call,
    evidence: {
      sales_before: salesBeforeCall,
      sales_after: salesAfterCall,
      stats_before: computeSalesStats(salesBeforeCall),
      stats_after: computeSalesStats(salesAfterCall),
    },
  });
}

async function adminResolveMarketCall(request, env, params) {
  const id = params.id;
  const body = await request.json().catch(() => ({}));
  const existing = await env.DB.prepare(`SELECT * FROM market_calls WHERE id = ?`).bind(id).first();
  if (!existing) return json({ error: 'Call not found.' }, 404);

  if (body.resolution != null) {
    const validResolutions = ['correct', 'incorrect', 'early', 'unclear'];
    if (!validResolutions.includes(body.resolution)) return json({ error: 'resolution must be one of correct/incorrect/early/unclear.' }, 400);
    await env.DB.prepare(`
      UPDATE market_calls SET resolution = ?, resolution_note = ?, resolved_at = datetime('now') WHERE id = ?
    `).bind(body.resolution, body.resolution_note || null, id).run();
  } else {
    await env.DB.prepare(`
      UPDATE market_calls SET
        brand = COALESCE(?, brand), model = COALESCE(?, model), trim = ?, review_date = ?, call_text = COALESCE(?, call_text)
      WHERE id = ?
    `).bind(
      body.brand?.trim() || null, body.model?.trim() || null,
      body.trim_level !== undefined ? (body.trim_level?.trim() || null) : existing.trim,
      body.review_date !== undefined ? (body.review_date || null) : existing.review_date,
      body.call_text?.trim() || null, id
    ).run();
  }

  return json({ success: true });
}

// ── Car detail pages (Update 6) — /market/cars/:brand/:model/:trim? ────
// Scoped per model (brand+model+trim), not per watchlist row, so every
// watchlist entry sharing the same car shares one page.
async function getOrCreateCarProfile(env, brand, model, trim) {
  const trimKey = trim || ''; // never store NULL — see migration comment
  let row = await env.DB.prepare(
    `SELECT * FROM car_profiles WHERE LOWER(brand) = LOWER(?) AND LOWER(model) = LOWER(?) AND trim = ?`
  ).bind(brand, model, trimKey).first();
  if (!row) {
    const result = await env.DB.prepare(`INSERT INTO car_profiles (brand, model, trim) VALUES (?, ?, ?)`).bind(brand, model, trimKey).run();
    row = await env.DB.prepare(`SELECT * FROM car_profiles WHERE id = ?`).bind(result.meta.last_row_id).first();
  }
  return row;
}

async function getMarketItemsSalesForCar(env, { brand, model }) {
  const { results } = await env.DB.prepare(`
    SELECT title, detail, source, source_url, magnitude AS sold_price, mileage, ingested_at AS resolved_at
    FROM market_items WHERE type = 'auction' AND LOWER(brand) = LOWER(?) AND LOWER(model) = LOWER(?)
  `).bind(brand, model).all();
  return results;
}

async function adminGetCarProfile(request, env) {
  const url = new URL(request.url);
  const brand = url.searchParams.get('brand');
  const model = url.searchParams.get('model');
  const trim = url.searchParams.get('trim') || '';
  if (!brand || !model) return json({ error: 'brand and model are required.' }, 400);

  const profile = await getOrCreateCarProfile(env, brand, model, trim);
  const activeListingsSales = await getConfirmedSoldSalesForCar(env, { brand, model, trim: trim || null });
  const marketItemSales = await getMarketItemsSalesForCar(env, { brand, model });

  return json({
    profile: {
      ...profile,
      about_sources: profile.about_sources ? JSON.parse(profile.about_sources) : [],
      msrp_by_year: profile.msrp_by_year ? JSON.parse(profile.msrp_by_year) : [],
      published_price_points: profile.published_price_points ? JSON.parse(profile.published_price_points) : [],
    },
    internal_data: { active_listings_sales: activeListingsSales, market_item_sales: marketItemSales },
  });
}

// Shared streaming helper for a single Claude call that can use the
// server-side web_search tool and then report structured findings via a
// second tool — same pattern as ingestWebSearchActiveListings's sweep,
// factored out since car-profile refreshes need it twice more.
async function callClaudeWebSearchTool(env, { prompt, tool, maxUses = 10, maxTokens = 4000 }) {
  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({
      model: 'claude-sonnet-4-6', max_tokens: maxTokens,
      tools: [{ type: 'web_search_20260209', name: 'web_search', max_uses: maxUses }, tool],
      tool_choice: { type: 'auto' },
      messages: [{ role: 'user', content: prompt }],
      stream: true,
    }),
  });
  if (!res.ok) throw new Error(`Claude web-search call HTTP ${res.status}`);

  const blocks = [];
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split('\n');
    buffer = lines.pop();
    for (const line of lines) {
      if (!line.startsWith('data: ')) continue;
      let evt;
      try { evt = JSON.parse(line.slice(6)); } catch { continue; }
      if (evt.type === 'content_block_start') {
        blocks[evt.index] = { type: evt.content_block.type, text: '', json: '', name: evt.content_block.name };
      } else if (evt.type === 'content_block_delta') {
        if (evt.delta?.type === 'text_delta' && blocks[evt.index]) blocks[evt.index].text += evt.delta.text;
        else if (evt.delta?.type === 'input_json_delta' && blocks[evt.index]) blocks[evt.index].json += evt.delta.partial_json;
      }
    }
  }

  const toolBlock = blocks.filter(b => b?.type === 'tool_use' && b.name === tool.name).pop();
  if (!toolBlock) return null;
  try { return JSON.parse(toolBlock.json); } catch { return null; }
}

const CAR_ABOUT_TOOL = {
  name: 'record_car_about',
  description: 'Record a paraphrased summary of what this car is and what reviewers/enthusiasts say about it.',
  input_schema: {
    type: 'object',
    properties: {
      about_text: { type: 'string', description: '3-5 sentences, entirely in your own words — no quoted text from any source, no close paraphrase of a specific source\'s sentence structure.' },
      sources: {
        type: 'array',
        items: {
          type: 'object',
          properties: { title: { type: 'string' }, url: { type: 'string' }, publisher: { type: 'string' } },
          required: ['title', 'url', 'publisher'], additionalProperties: false,
        },
      },
      thin_results: { type: 'boolean', description: 'true if search results were too thin/sparse to write a confident summary' },
    },
    required: ['about_text', 'sources', 'thin_results'],
    additionalProperties: false,
  },
};

// Refresh-on-demand only, per Jeff's stated preference — never auto-run.
// Copyright discipline here is stricter than the one-off comp-search tool:
// this is a STORED, reusable page, so the prompt explicitly forbids
// quoting or closely mirroring any source's wording/structure, not just
// "don't copy-paste."
async function adminRefreshCarAbout(request, env) {
  const body = await request.json().catch(() => ({}));
  const { brand, model } = body;
  const trim = body.trim || '';
  if (!brand || !model) return json({ error: 'brand and model are required.' }, 400);

  const vehicleDesc = `${brand} ${model}${trim ? ' ' + trim : ''}`;
  const prompt = `Research this vehicle: ${vehicleDesc}.

Search enthusiast and editorial sources — Car and Driver, Road & Track, Motor Trend, and model-specific forums where relevant (Rennlist for Porsche, FerrariChat, LamborghiniTalk, etc.) — for what this car is and what reviewers/enthusiasts say about it: driving character, reliability notes, known issues, why it's collectible (or not).

Write a short (3-5 sentence) plain-language summary ENTIRELY IN YOUR OWN WORDS. Do not quote or closely paraphrase any source's specific sentences or structure — this is a stored, reusable summary, not a one-off answer, so paraphrase discipline matters even more than usual. If search results are thin for this model, say so plainly in the summary rather than padding it out with generic filler.

Record your findings with the record_car_about tool, including a source list (title/publisher/url) so the reader can click through to the original if they want the full read.`;

  const result = await callClaudeWebSearchTool(env, { prompt, tool: CAR_ABOUT_TOOL, maxUses: 10 });
  if (!result) return json({ error: 'No summary returned — try again.' }, 502);

  const profile = await getOrCreateCarProfile(env, brand, model, trim);
  await env.DB.prepare(`
    UPDATE car_profiles SET about_text = ?, about_sources = ?, about_refreshed_at = datetime('now') WHERE id = ?
  `).bind(result.about_text, JSON.stringify(result.sources || []), profile.id).run();

  return json({ success: true });
}

const CAR_PRICE_CURVE_TOOL = {
  name: 'record_price_curve',
  description: 'Record MSRP-by-year and historical resale price data found for this vehicle.',
  input_schema: {
    type: 'object',
    properties: {
      msrp_by_year: {
        type: 'array',
        items: { type: 'object', properties: { year: { type: 'number' }, msrp: { type: 'number' } }, required: ['year', 'msrp'], additionalProperties: false },
      },
      resale_price_points: {
        type: 'array',
        description: 'Historical resale/auction price data by year from Classic.com, Hagerty Valuation Tools, or similar.',
        items: {
          type: 'object',
          properties: { year: { type: 'number' }, avg_price: { type: 'number' }, source: { type: 'string' } },
          required: ['year', 'avg_price', 'source'], additionalProperties: false,
        },
      },
    },
    required: ['msrp_by_year', 'resale_price_points'],
    additionalProperties: false,
  },
};

// Also refresh-on-demand only. Most Tier 1 watchlist cars already have
// years of published sale-price history on Classic.com/Hagerty — direct
// scraping of those sites is confirmed blocked (Classic.com sits behind an
// active Cloudflare challenge widget even on 200-status responses; Hagerty
// redirect-loops) so this uses the same web_search route as the Update 4
// sweep instead of trying to fetch them directly.
async function adminRefreshCarPriceCurve(request, env) {
  const body = await request.json().catch(() => ({}));
  const { brand, model } = body;
  const trim = body.trim || '';
  if (!brand || !model) return json({ error: 'brand and model are required.' }, 400);

  const vehicleDesc = `${brand} ${model}${trim ? ' ' + trim : ''}`;
  const prompt = `Research pricing history for this vehicle: ${vehicleDesc}.

1. Original MSRP by model year — source from manufacturer archives, KBB historical pricing, or period reviews stating list price.
2. Historical resale/auction price data by year — Classic.com's per-model market pages are the PRIMARY source (they publish average/high/low sale prices by year for most established collector/exotic models); Hagerty's Valuation Tools is a secondary/cross-check source, useful where Classic.com is thin for an older or rarer model.

For any model year where you can't find real data from either source, just omit that year entirely — do not estimate or interpolate a value.

Record findings with the record_price_curve tool.`;

  const result = await callClaudeWebSearchTool(env, { prompt, tool: CAR_PRICE_CURVE_TOOL, maxUses: 12 });
  if (!result) return json({ error: 'No pricing data returned — try again.' }, 502);

  const profile = await getOrCreateCarProfile(env, brand, model, trim);
  await env.DB.prepare(`
    UPDATE car_profiles SET msrp_by_year = ?, published_price_points = ?, price_curve_refreshed_at = datetime('now') WHERE id = ?
  `).bind(JSON.stringify(result.msrp_by_year || []), JSON.stringify(result.resale_price_points || []), profile.id).run();

  return json({ success: true });
}

// Manual "run it now" trigger, same debug-route convention as
// debugAutodevTest — lets ingestion/synthesis be verified end-to-end
// without waiting for the 11:00 UTC cron.
async function debugMarketTest(request, env) {
  await runMarketIngestion(env);
  const today = new Date().toISOString().slice(0, 10);
  const dayRow = await env.DB.prepare(`SELECT * FROM market_daily WHERE day = ?`).bind(today).first();
  const { results: counts } = await env.DB.prepare(
    `SELECT type, COUNT(*) as count FROM market_items WHERE expires_at IS NULL OR expires_at > datetime('now') GROUP BY type`
  ).all();
  return json({
    day: dayRow?.day, synthesis_ok: !!dayRow?.synthesis_ok,
    brief: dayRow?.brief_json ? JSON.parse(dayRow.brief_json) : null,
    item_counts: counts,
  });
}

// ── Exotic-car comp search (admin, on-demand) ───────────────────────
// Single Anthropic call with the server-side web_search tool — Claude
// searches and reads results itself, no client-side scraping needed. This
// replaced an earlier plan to hand-build scrapers per comp site (Classic.com
// sits behind a Cloudflare bot-challenge, CarGurus/DupontRegistry/JD Power
// block direct fetches — general web search sidesteps all of that). Not part
// of The Tape's automated daily pipeline; stateless, nothing persisted.
async function adminCompSearch(request, env) {
  const body = await request.json().catch(() => ({}));
  const vin = (body.vin || '').trim().toUpperCase();
  let year = body.year, make = (body.make || '').trim(), model = (body.model || '').trim(), trim = (body.trim || '').trim();
  const mileage = body.mileage != null && body.mileage !== '' ? +body.mileage : null;

  if (vin) {
    const decoded = await decodeVin(env, vin);
    if (decoded) {
      year = decoded.year || year;
      make = decoded.make || make;
      model = decoded.model || model;
      trim = decoded.trim || trim;
    }
  }

  if (!year || !make || !model) return json({ error: 'Year, make, and model are required (or a decodable VIN).' }, 400);

  const vehicleDesc = `${year} ${make} ${model}${trim ? ' ' + trim : ''}${mileage ? `, approximately ${mileage.toLocaleString()} miles` : ''}${vin ? ` (VIN ${vin})` : ''}`;

  const prompt = `Research the current market value for this vehicle: ${vehicleDesc}.

Search for:
1. Completed/sold auction results (Bring a Trailer, Cars & Bids, and similar) — actual hammer prices, not "bid to" unsold reserve-not-met results.
2. Current active retail listings/asking prices (dealer sites, Classic.com, CarGurus, etc).
3. Any aggregator benchmark values (e.g. Classic.com Market Benchmark) if this is a collectible/enthusiast vehicle.

If this vehicle has known distinct trim/special-edition variants (e.g. a performance variant like an SV/S/Anniversario/Competition package) that command meaningfully different values, call that out explicitly and do NOT blend them into one number — note which comps are for the exact spec requested versus a different variant.

Respond in plain text with:
- A short comp table (source, year/trim, mileage, price, sold vs asking)
- A clear final price recommendation with a range for both wholesale/auction value and retail/private-sale value
- Any caveats (color/options/condition/service-history factors you can't verify remotely)

Be direct and concise — no hedging filler, no repeating the question back.`;

  // Streamed (stream: true) even though nothing is proxied to the client —
  // a real multi-round web_search research call can run past Cloudflare's
  // idle-connection timeout on a plain blocking request (confirmed live:
  // HTTP 524 from api.anthropic.com after ~2 min with max_uses:10). Keeping
  // the connection actively streaming avoids that; we just accumulate it
  // server-side and return one JSON response as before.
  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({
      model: 'claude-sonnet-4-6', max_tokens: 3000,
      tools: [{ type: 'web_search_20260209', name: 'web_search', max_uses: 10 }],
      messages: [{ role: 'user', content: prompt }],
      stream: true,
    }),
  });
  if (!res.ok) {
    const errBody = await res.text().catch(() => '');
    return json({ error: `Claude API error: HTTP ${res.status} — ${errBody}` }, 502);
  }

  const blocks = []; // index -> { type, text }
  let stopReason = null;
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split('\n');
    buffer = lines.pop();
    for (const line of lines) {
      if (!line.startsWith('data: ')) continue;
      let evt;
      try { evt = JSON.parse(line.slice(6)); } catch { continue; }
      if (evt.type === 'content_block_start') {
        blocks[evt.index] = { type: evt.content_block.type, text: '' };
      } else if (evt.type === 'content_block_delta' && evt.delta?.type === 'text_delta') {
        if (blocks[evt.index]) blocks[evt.index].text += evt.delta.text;
      } else if (evt.type === 'message_delta' && evt.delta?.stop_reason) {
        stopReason = evt.delta.stop_reason;
      }
    }
  }

  if (stopReason === 'refusal') return json({ error: 'The research request was declined.' }, 502);

  // Take the last text block (the final synthesized answer after any
  // searches), not every text block — interleaved commentary before/between
  // searches ("I'll look for...") isn't part of the report.
  const textBlocks = blocks.filter(b => b?.type === 'text').map(b => b.text);
  const report = textBlocks[textBlocks.length - 1]?.trim();
  if (!report) return json({ error: 'No report returned — try again.' }, 502);

  return json({ report, vehicle: { year, make, model, trim: trim || null, mileage, vin: vin || null } });
}

// ── Recent Matches (success-story cards + detail pages) ────────────────
// Admin manages these here; the site worker (theexactmatch, a separate
// Worker) calls the two public endpoints below over a service binding to
// render the Find My Car teaser and the /recent-matches* pages, so a new
// match goes live with no code deploy. Photos live in the same R2 bucket
// as report vehicle photos, under their own key prefix, and are served
// from theexactmatch.com/recent-matches/photos/:slug (see the routes list
// in wrangler.jsonc and the GET dispatch below).
function parseJsonArray(raw) {
  try {
    const arr = JSON.parse(raw || '[]');
    return Array.isArray(arr) ? arr.filter(t => typeof t === 'string') : [];
  } catch {
    return [];
  }
}

function serializeRecentMatch(row) {
  return {
    id: row.id,
    slug: row.slug,
    first_name: row.first_name,
    vehicle: row.vehicle,
    card_title: row.card_title,
    photo_url: row.photo_key ? `https://theexactmatch.com/recent-matches/photos/${row.slug}` : null,
    savings_amount: row.savings_amount,
    tags: parseJsonArray(row.tags),
    featured: !!row.featured,
    status: row.status,
    published_at: row.published_at,
  };
}

async function adminListRecentMatches(request, env) {
  const { results } = await env.DB.prepare('SELECT * FROM recent_matches ORDER BY created_at DESC').all();
  return json({ matches: results.map(serializeRecentMatch) });
}

async function adminCreateRecentMatch(request, env) {
  const body = await request.json().catch(() => ({}));
  const first_name = (body.first_name || '').trim();
  const vehicle = (body.vehicle || '').trim();
  const card_title = (body.card_title || '').trim();
  const slug = slugify(body.slug || card_title);
  const savingsAmount = parseInt(body.savings_amount, 10);

  if (!first_name || !vehicle || !card_title || !slug) {
    return json({ error: 'First name, vehicle, card title, and URL slug are all required.' }, 400);
  }
  if (!Number.isFinite(savingsAmount) || savingsAmount < 0) {
    return json({ error: 'A valid savings amount is required.' }, 400);
  }

  const clash = await env.DB.prepare('SELECT id FROM recent_matches WHERE slug = ?').bind(slug).first();
  if (clash) return json({ error: 'That URL slug is already in use.' }, 400);

  const tags = Array.isArray(body.tags) ? body.tags.filter(t => typeof t === 'string' && t.trim()).map(t => t.trim()) : [];
  const featured = body.featured ? 1 : 0;
  const status = body.status === 'published' ? 'published' : 'draft';

  const result = await env.DB.prepare(`
    INSERT INTO recent_matches (slug, first_name, vehicle, card_title, savings_amount, tags, featured, status, published_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).bind(
    slug, first_name, vehicle, card_title, savingsAmount, JSON.stringify(tags), featured, status,
    status === 'published' ? new Date().toISOString() : null
  ).run();

  return json({ success: true, id: result.meta.last_row_id, slug });
}

async function adminUpdateRecentMatch(request, env, params) {
  const match = await env.DB.prepare('SELECT * FROM recent_matches WHERE id = ?').bind(+params.id).first();
  if (!match) return json({ error: 'Match not found.' }, 404);
  const body = await request.json().catch(() => ({}));

  const sets = [];
  const values = [];

  if (body.first_name !== undefined) { sets.push('first_name = ?'); values.push(String(body.first_name).trim()); }
  if (body.vehicle !== undefined) { sets.push('vehicle = ?'); values.push(String(body.vehicle).trim()); }
  if (body.card_title !== undefined) { sets.push('card_title = ?'); values.push(String(body.card_title).trim()); }

  if (body.savings_amount !== undefined) {
    const amount = parseInt(body.savings_amount, 10);
    if (!Number.isFinite(amount) || amount < 0) return json({ error: 'A valid savings amount is required.' }, 400);
    sets.push('savings_amount = ?'); values.push(amount);
  }

  if (body.tags !== undefined) {
    const tags = Array.isArray(body.tags) ? body.tags.filter(t => typeof t === 'string' && t.trim()).map(t => t.trim()) : [];
    sets.push('tags = ?'); values.push(JSON.stringify(tags));
  }

  if (body.featured !== undefined) { sets.push('featured = ?'); values.push(body.featured ? 1 : 0); }

  if (body.status !== undefined) {
    const status = body.status === 'published' ? 'published' : 'draft';
    sets.push('status = ?'); values.push(status);
    if (status === 'published' && match.status !== 'published') {
      sets.push('published_at = ?'); values.push(new Date().toISOString());
    }
  }

  if (body.slug !== undefined) {
    const slug = slugify(body.slug);
    if (!slug) return json({ error: 'Invalid URL slug.' }, 400);
    const clash = await env.DB.prepare('SELECT id FROM recent_matches WHERE slug = ? AND id != ?').bind(slug, match.id).first();
    if (clash) return json({ error: 'That URL slug is already in use.' }, 400);
    sets.push('slug = ?'); values.push(slug);
  }

  if (!sets.length) return json({ success: true });
  values.push(match.id);
  await env.DB.prepare(`UPDATE recent_matches SET ${sets.join(', ')} WHERE id = ?`).bind(...values).run();
  return json({ success: true });
}

async function adminDeleteRecentMatch(request, env, params) {
  const match = await env.DB.prepare('SELECT id, photo_key FROM recent_matches WHERE id = ?').bind(+params.id).first();
  if (!match) return json({ error: 'Match not found.' }, 404);
  if (match.photo_key) await env.PHOTOS.delete(match.photo_key).catch(() => {});
  await env.DB.prepare('DELETE FROM recent_matches WHERE id = ?').bind(match.id).run();
  return json({ success: true });
}

// Caps width at 900px (comfortably retina for the 4:3 teaser cards this
// feeds — .rm-photo — which never render wider than ~380 CSS px in a
// 3-column grid) and re-encodes as JPEG at quality 82. Never upscales: a
// source narrower than the cap is returned unresized, just re-encoded, so
// the quality pass alone still helps an already-small but poorly-compressed
// upload. On any processing failure, returns the original bytes rather than
// failing the upload — a slightly heavier photo beats a broken admin flow.
async function resizeForWeb(bytes, maxWidth = 900, quality = 82) {
  // Workers cap memory around 128MB, and decoding to raw pixels costs far
  // more than the compressed size — an admin-only endpoint doesn't need to
  // handle an arbitrarily large upload, so skip processing outright above a
  // generous cap rather than risk exhausting it.
  if (bytes.byteLength > 20 * 1024 * 1024) return bytes;
  let inputImage, outputImage;
  try {
    inputImage = PhotonImage.new_from_byteslice(bytes);
    const w = inputImage.get_width();
    const h = inputImage.get_height();
    const scale = Math.min(1, maxWidth / w);
    const outW = Math.round(w * scale);
    const outH = Math.round(h * scale);
    outputImage = scale < 1 ? photonResize(inputImage, outW, outH, SamplingFilter.Lanczos3) : inputImage;
    return outputImage.get_bytes_jpeg(quality);
  } catch (err) {
    console.error('[resizeForWeb] falling back to original bytes:', err);
    return bytes;
  } finally {
    inputImage?.free();
    if (outputImage && outputImage !== inputImage) outputImage.free();
  }
}

async function adminUploadRecentMatchPhoto(request, env, params) {
  const match = await env.DB.prepare('SELECT id, slug FROM recent_matches WHERE id = ?').bind(+params.id).first();
  if (!match) return json({ error: 'Match not found.' }, 404);

  const formData = await request.formData().catch(() => null);
  const file = formData?.get('photo');
  if (!file || typeof file === 'string') return json({ error: 'No photo file provided.' }, 400);

  const originalBytes = new Uint8Array(await file.arrayBuffer());
  const resizedBytes = await resizeForWeb(originalBytes);

  const key = `recent-matches/${match.slug}`;
  await env.PHOTOS.put(key, resizedBytes, { httpMetadata: { contentType: 'image/jpeg' } });
  await env.DB.prepare('UPDATE recent_matches SET photo_key = ? WHERE id = ?').bind(key, match.id).run();

  return json({ success: true, photo_url: `https://theexactmatch.com/recent-matches/photos/${match.slug}` });
}

async function serveRecentMatchPhoto(env, params, method) {
  const match = await env.DB.prepare('SELECT photo_key FROM recent_matches WHERE slug = ?').bind(params.slug).first();
  const key = match?.photo_key;
  if (!key) return new Response(method === 'HEAD' ? null : 'Not found', { status: 404 });
  const object = method === 'HEAD' ? await env.PHOTOS.head(key) : await env.PHOTOS.get(key);
  if (!object) return new Response(method === 'HEAD' ? null : 'Not found', { status: 404 });
  return new Response(method === 'HEAD' ? null : object.body, {
    headers: { 'Content-Type': object.httpMetadata?.contentType || 'image/jpeg', 'Cache-Control': 'public, max-age=86400' },
  });
}

async function publicListRecentMatches(request, env) {
  const { results } = await env.DB.prepare(
    "SELECT * FROM recent_matches WHERE status = 'published' ORDER BY published_at DESC"
  ).all();
  return json({ matches: results.map(serializeRecentMatch) });
}

async function publicGetRecentMatch(request, env, params) {
  const match = await env.DB.prepare(
    "SELECT * FROM recent_matches WHERE slug = ? AND status = 'published'"
  ).bind(params.slug).first();
  if (!match) return json({ error: 'Not found.' }, 404);
  return json({ match: serializeRecentMatch(match) });
}

// ── Free Deal Review (/review-my-deal) ────────────────────────────
// Visitor submits a deal (photo of the buyer's order, or the step-by-step
// form) -> a draft report is generated (queue job 'deal_review_draft') ->
// a team member edits/approves it in the admin "Deal Reviews" tab ->
// Approve & Send emails it. Nothing reaches the visitor unreviewed.
//
// The arithmetic and reference tables (verdict, fee X-ray, doc-fee caps,
// payment math) live in src/deal-review.js. Claude is used for exactly two
// things: reading the buyer's-order photo, and drafting the top-3 push-back
// items. Both are draft input a person checks before anything sends.
//
// Market comparison (report sections 2 and 4): average *asking* price of
// comparable active dealer listings from Marketcheck's
// GET /v2/search/car/active, called only from here with the
// MARKETCHECK_API_KEY secret (the same key Sell My Car uses). The window,
// ranking and average are plain code in src/deal-review.js; Claude only
// writes sentences around numbers it's given. State first, nationwide if
// fewer than 3 comps; still fewer than 3 -> "Not enough comparable
// listings found" and the verdict falls back to fees/payment math. Raw
// listings are cached 24h in D1 so a review costs one or two API calls.
// No scraping of classic.com or AutoTempest: when results are thin, admin
// gets a plain AutoTempest search link to check by hand.
//
// Secrets/vars: ANTHROPIC_API_KEY, BREVO_API_KEY (both already set);
// BREVO_NEWSLETTER_LIST_ID — numeric Brevo list for "Also send me deal
// alerts and updates" opt-ins. If unset, opt-ins are still recorded on the
// row (newsletter_opt_in = 1, newsletter_added = 0) so nobody who opted in
// is lost; set the var and add them from the admin list.
const DEAL_REVIEW_MODEL = 'claude-opus-5-5';
const DEAL_REVIEW_PHOTO_MAX_BYTES = 5 * 1024 * 1024;
const DEAL_REVIEW_PHOTO_TYPES = ['image/jpeg', 'image/png', 'image/webp'];
const DEAL_REVIEW_UPLOADS_PER_IP_PER_HOUR = 10;

// Creates the Deal Review tables if they don't exist yet (same SQL as
// migrate-deal-reviews.sql, made idempotent). Runs once per Worker instance,
// before the first Deal Review read or write, so the feature never depends
// on someone remembering to run the migration by hand. If it fails, the
// next request retries.
const DEAL_REVIEW_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS deal_reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    status TEXT NOT NULL DEFAULT 'pending',
    source TEXT NOT NULL DEFAULT 'manual',
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT,
    state TEXT,
    newsletter_opt_in INTEGER NOT NULL DEFAULT 0,
    newsletter_added INTEGER NOT NULL DEFAULT 0,
    deal_json TEXT NOT NULL,
    draft_json TEXT,
    draft_error TEXT,
    photo_key TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    sent_at TEXT,
    rejected_at TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS idx_deal_reviews_status ON deal_reviews (status, created_at)`,
  `CREATE TABLE IF NOT EXISTS deal_review_uploads (
    token TEXT PRIMARY KEY,
    photo_key TEXT NOT NULL,
    ip_hash TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  )`,
  `CREATE INDEX IF NOT EXISTS idx_deal_review_uploads_ip ON deal_review_uploads (ip_hash, created_at)`,
  `CREATE TABLE IF NOT EXISTS deal_review_comps_cache (
    cache_key TEXT PRIMARY KEY,
    listings_json TEXT NOT NULL,
    num_found INTEGER,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  )`,
];
let dealReviewSchemaReady = null;
function ensureDealReviewTables(env) {
  if (!dealReviewSchemaReady) {
    dealReviewSchemaReady = env.DB.batch(DEAL_REVIEW_SCHEMA.map(sql => env.DB.prepare(sql)))
      .catch(err => { dealReviewSchemaReady = null; throw err; });
  }
  return dealReviewSchemaReady;
}

// Admin "Check Marketcheck plan" (Deal Reviews tab). Before building the
// live-listings market comparison we need to know whether this account's
// Marketcheck plan allows state-wide and nationwide active-listing searches
// with the filters it uses. The Sell My Car pipeline only ever searches by
// zip + radius, and its notes say radii over 100 miles are rejected (422)
// on this plan. This runs one test query per scope with the real key and
// reports what came back. Read-only, a handful of API calls per click; the
// key never appears in the response.
async function adminMarketcheckPlanCheck(request, env) {
  if (!env.MARKETCHECK_API_KEY) return json({ error: 'MARKETCHECK_API_KEY is not set on dealer-api.' }, 500);
  const base = { make: 'Toyota', model: 'Camry', trim: 'SE', rows: '50' };
  const tests = [
    { label: 'Baseline: zip 78701, 100-mile radius (what Sell My Car uses today)', params: { ...base, car_type: 'used', zip: '78701', radius: '100' } },
    { label: 'Used, dealer-only, state=TX, year + mileage range', params: { ...base, car_type: 'used', seller_type: 'dealer', state: 'TX', year_range: '2021-2024', miles_range: '20000-30000' } },
    { label: 'Used, dealer-only, nationwide (no location), year + mileage range', params: { ...base, car_type: 'used', seller_type: 'dealer', year_range: '2021-2024', miles_range: '20000-30000' } },
    { label: 'New, state=TX, year 2025', params: { ...base, car_type: 'new', state: 'TX', year: '2025' } },
  ];
  const results = await Promise.all(tests.map(async (t) => {
    const url = new URL('https://api.marketcheck.com/v2/search/car/active');
    for (const [k, v] of Object.entries(t.params)) url.searchParams.set(k, v);
    const shown = url.toString();
    url.searchParams.set('api_key', env.MARKETCHECK_API_KEY);
    try {
      const res = await fetch(url.toString());
      const text = await res.text();
      let data = null;
      try { data = JSON.parse(text); } catch { /* not JSON */ }
      const first = data?.listings?.[0];
      return {
        label: t.label, query: shown, status: res.status, ok: res.ok,
        num_found: data?.num_found ?? null,
        returned: data?.listings?.length ?? null,
        sample: first ? {
          price: first.price ?? null, miles: first.miles ?? null, year: first.build?.year ?? null, trim: first.build?.trim ?? null,
          seller_type: first.seller_type ?? null, dealer: first.dealer?.name ?? null,
          city: first.dealer?.city ?? null, state: first.dealer?.state ?? null, has_link: !!first.vdp_url,
        } : null,
        error: res.ok ? null : text.replaceAll(env.MARKETCHECK_API_KEY, '***').slice(0, 400),
      };
    } catch (err) {
      return { label: t.label, query: shown, status: null, ok: false, error: String(err).slice(0, 400) };
    }
  }));
  return json({ checked_at: new Date().toISOString(), results });
}

const MARKETCHECK_ACTIVE_URL = 'https://api.marketcheck.com/v2/search/car/active';
const MARKETCHECK_MAX_ROWS = 50;          // confirmed: rows=50 returns 50
const MARKETCHECK_TIMEOUT_MS = 12000;
const COMP_NARROW_MILES = 1500;           // second pass when the window has >50 listings

function toCompListing(l) {
  return {
    id: l.id || l.vdp_url || null,
    year: l.build?.year ?? null,
    trim: l.build?.trim || '',
    miles: typeof l.miles === 'number' ? l.miles : null,
    price: typeof l.price === 'number' ? l.price : null,
    dealer: l.dealer?.name || '',
    city: l.dealer?.city || '',
    state: l.dealer?.state || '',
    url: l.vdp_url || '',
    sellerType: l.seller_type || '',
  };
}

async function marketcheckActive(env, params) {
  // MARKETCHECK_API_BASE only exists for local tests against a mock server.
  const url = new URL(env.MARKETCHECK_API_BASE ? `${env.MARKETCHECK_API_BASE}/v2/search/car/active` : MARKETCHECK_ACTIVE_URL);
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, String(v));
  url.searchParams.set('api_key', env.MARKETCHECK_API_KEY);
  const res = await fetch(url.toString(), { signal: AbortSignal.timeout(MARKETCHECK_TIMEOUT_MS) });
  if (!res.ok) throw new Error(`Marketcheck HTTP ${res.status}`);
  const data = await res.json();
  return { numFound: data.num_found ?? 0, listings: (data.listings || []).map(toCompListing), facets: data.facets || null };
}

// Marketcheck's own trim spellings (with counts) for this year/make/model
// and location, from a facet query. Cached 24h like the listings.
async function trimFacets(env, target, state) {
  const make = normalizeMakeForMarketcheck(target.make);
  const model = normalizeModelForMarketcheck(target.model);
  const cacheKey = ['facets', target.kind, target.year, make, model, state || 'US'].map(v => String(v).toLowerCase().trim()).join('|');
  const hit = await env.DB.prepare(
    `SELECT listings_json FROM deal_review_comps_cache WHERE cache_key = ? AND created_at > datetime('now', '-24 hours')`
  ).bind(cacheKey).first();
  if (hit) return JSON.parse(hit.listings_json);
  const params = { car_type: target.kind === 'new' ? 'new' : 'used', seller_type: 'dealer', make, model, state: state || undefined, rows: 1, facets: 'trim' };
  if (target.kind === 'new') params.year = target.year;
  else { const w = usedCompWindow(target.year, target.miles); params.year_range = `${w.yearMin}-${w.yearMax}`; }
  const { facets } = await marketcheckActive(env, params);
  const available = parseTrimFacets(facets);
  await env.DB.prepare(
    `INSERT OR REPLACE INTO deal_review_comps_cache (cache_key, listings_json, num_found, created_at) VALUES (?, ?, ?, datetime('now'))`
  ).bind(cacheKey, JSON.stringify(available), available.length).run();
  return available;
}

// One location scope (a state, or nationwide), cached 24h on
// kind/year/make/model/trim/mileage bucket/state. selectComps() re-applies
// the exact window, so a cache hit from a nearby mileage in the same
// 1,000-mile bucket can never let an out-of-window listing in.
async function searchCompListings(env, target, state) {
  const make = normalizeMakeForMarketcheck(target.make);
  const model = normalizeModelForMarketcheck(target.model);
  const bucket = target.kind === 'new' ? '' : Math.floor(target.miles / 1000);
  // apiTrim '' means search without a trim filter (admin view of other trims).
  const apiTrim = target.kind === 'trade' ? '' : (target.apiTrim !== undefined ? target.apiTrim : target.trim);
  const cacheKey = [target.kind, target.year, make, model, apiTrim, bucket, state || 'US']
    .map(v => String(v).toLowerCase().trim()).join('|');

  const hit = await env.DB.prepare(
    `SELECT listings_json FROM deal_review_comps_cache WHERE cache_key = ? AND created_at > datetime('now', '-24 hours')`
  ).bind(cacheKey).first();
  if (hit) return JSON.parse(hit.listings_json);

  const params = {
    car_type: target.kind === 'new' ? 'new' : 'used',
    seller_type: 'dealer',
    make, model,
    trim: apiTrim || undefined,
    state: state || undefined,
    rows: MARKETCHECK_MAX_ROWS,
  };
  let listings;
  if (target.kind === 'new') {
    ({ listings } = await marketcheckActive(env, { ...params, year: target.year }));
  } else {
    const win = usedCompWindow(target.year, target.miles);
    const base = { ...params, year_range: `${win.yearMin}-${win.yearMax}` };
    const wide = await marketcheckActive(env, { ...base, miles_range: `${win.milesMin}-${win.milesMax}` });
    listings = wide.listings;
    // More listings in the window than one page returns: the 10 closest by
    // mileage may not be on that page, so add a tight pass around the
    // visitor's miles (still inside the window).
    if (wide.numFound > wide.listings.length) {
      const narrow = await marketcheckActive(env, {
        ...base, miles_range: `${Math.max(0, target.miles - COMP_NARROW_MILES)}-${target.miles + COMP_NARROW_MILES}`,
      });
      listings = [...narrow.listings, ...wide.listings];
    }
  }
  await env.DB.prepare(
    `INSERT OR REPLACE INTO deal_review_comps_cache (cache_key, listings_json, num_found, created_at) VALUES (?, ?, ?, datetime('now'))`
  ).bind(cacheKey, JSON.stringify(listings), listings.length).run();
  return listings;
}

// ── Vehicle picker lists for /review-my-deal (Year -> Make -> Model -> Trim)
// GET /api/public/vehicle-options?year=&make=&model=
// Returns Marketcheck's own spellings of what's currently listed, so a
// visitor's pick matches the listings comparison exactly. Lists are shared
// across visitors and cached 24h. Each level only accepts a parent value
// from the level above (a make must be in that year's makes, etc.), so the
// endpoint can't be used to fire arbitrary Marketcheck queries.
const VEHICLE_OPTION_MIN_YEAR = 1981;

async function facetList(env, filters, field) {
  const key = ['opts', field, filters.year, filters.make || '', filters.model || ''].map(v => String(v).toLowerCase().trim()).join('|');
  const hit = await env.DB.prepare(
    `SELECT listings_json FROM deal_review_comps_cache WHERE cache_key = ? AND created_at > datetime('now', '-24 hours')`
  ).bind(key).first();
  if (hit) return JSON.parse(hit.listings_json);
  const params = { year: filters.year, make: filters.make, model: filters.model, rows: 1 };
  let res;
  // field|offset|limit asks for the whole list (the default facet size is
  // short). If this plan rejects that syntax, fall back to the plain field.
  try { res = await marketcheckActive(env, { ...params, facets: `${field}|0|500` }); }
  catch { res = await marketcheckActive(env, { ...params, facets: field }); }
  const values = parseFacetValues(res.facets, field).map(f => f.trim)
    .sort((a, b) => a.localeCompare(b, 'en', { sensitivity: 'base', numeric: true }));
  await env.DB.prepare(
    `INSERT OR REPLACE INTO deal_review_comps_cache (cache_key, listings_json, num_found, created_at) VALUES (?, ?, ?, datetime('now'))`
  ).bind(key, JSON.stringify(values), values.length).run();
  return values;
}

async function publicVehicleOptions(request, env) {
  await ensureDealReviewTables(env);
  const url = new URL(request.url);
  const year = Number(url.searchParams.get('year'));
  const make = (url.searchParams.get('make') || '').trim().slice(0, 60);
  const model = (url.searchParams.get('model') || '').trim().slice(0, 60);
  const maxYear = new Date().getUTCFullYear() + 2;
  if (!Number.isInteger(year) || year < VEHICLE_OPTION_MIN_YEAR || year > maxYear) return json({ error: 'Invalid year.' }, 400);
  if (!env.MARKETCHECK_API_KEY) return json({ error: 'Vehicle lists unavailable.' }, 503);
  try {
    const makes = await facetList(env, { year }, 'make');
    if (!make) return json({ options: makes });
    if (!makes.includes(make)) return json({ options: [] });
    const models = await facetList(env, { year, make }, 'model');
    if (!model) return json({ options: models });
    if (!models.includes(model)) return json({ options: [] });
    return json({ options: await facetList(env, { year, make, model }, 'trim') });
  } catch (err) {
    console.error('[deal-review] vehicle options failed', year, make, model, err);
    return json({ error: 'Vehicle lists unavailable.' }, 502);
  }
}

// Plain link for a team member to check by hand on AutoTempest (a link,
// never scraped), pre-filled with the same year/mileage window.
function handSearchUrl(target) {
  const slug = (v) => String(v || '').trim().toLowerCase().replace(/\s+/g, '-');
  const url = new URL('https://www.autotempest.com/results');
  url.searchParams.set('make', slug(target.make));
  url.searchParams.set('model', slug(target.model));
  if (target.kind === 'new') {
    url.searchParams.set('minyear', target.year); url.searchParams.set('maxyear', target.year);
  } else if (target.year) {
    const w = usedCompWindow(target.year, target.miles || 0);
    url.searchParams.set('minyear', w.yearMin); url.searchParams.set('maxyear', w.yearMax);
    if (target.miles > 0) { url.searchParams.set('minmiles', w.milesMin); url.searchParams.set('maxmiles', w.milesMax); }
  }
  return url.toString();
}

// What admin sees per listing in the search record.
const listingRow = (l, reason) => ({ year: l.year, trim: l.trim, miles: l.miles, price: l.price, dealer: l.dealer, city: l.city, state: l.state, url: l.url, reason });

// The comparison for one vehicle: visitor's state first, nationwide if that
// gives fewer than 3 comps. Never widens year, mileage or trim to force a
// number. Returns a result object for buildDraft() (status ok | thin |
// error | skipped).
async function compareListings(env, target, state) {
  const base = { kind: target.kind, handSearchUrl: handSearchUrl(target) };
  const missing = [];
  if (!target.year) missing.push('year');
  if (!target.make) missing.push('make');
  if (!target.model) missing.push('model');
  if (target.kind !== 'trade' && !target.trim) missing.push('trim');
  if (target.kind !== 'new' && !(target.miles > 0)) missing.push('mileage');
  if (missing.length) return { ...base, status: 'skipped', reason: `the ${missing.join(', ')} ${missing.length > 1 ? 'weren\'t' : 'wasn\'t'} entered, so no listings search was run.` };
  if (!env.MARKETCHECK_API_KEY) return { ...base, status: 'error', error: 'MARKETCHECK_API_KEY not set' };

  // What was searched and why listings dropped out, kept on the result so
  // admin can see why a comparison came back thin.
  const searches = [];
  try {
    const scopes = state ? [['state', state], ['nationwide', null]] : [['nationwide', null]];
    for (const [scope, st] of scopes) {
      const entry = { scope, state: st };
      searches.push(entry);
      let t = target;
      if (target.kind !== 'trade') {
        // Use Marketcheck's own spelling of the trim. If it isn't listed,
        // that's the answer for this scope — no looser match.
        let available = null;
        try { available = await trimFacets(env, target, st); }
        catch (err) { entry.trimLookupError = String(err?.message || err).slice(0, 120); }
        if (available) {
          entry.trimsAvailable = available.slice(0, 25);
          if (available.length) {
            const match = matchTrim(available, target.trim);
            if (!match) {
              entry.note = `"${target.trim}" isn't among the trims listed`;
              // Show what's out there in the other trims (admin only, never
              // used for the average).
              const others = await searchCompListings(env, { ...target, apiTrim: '' }, st);
              entry.listings = others.slice(0, 25).map(l => listingRow(l, excludeReason(l, target)));
              continue;
            }
            t = { ...target, apiTrim: match };
          }
        }
      }
      const listings = await searchCompListings(env, t, st);
      entry.why = explainSelection(listings, t);
      // Every listing returned, marked match or the reason it was left out,
      // so even 1–2 matches are visible when there are too few to average.
      entry.listings = listings.slice(0, 25).map(l => listingRow(l, excludeReason(l, t)));
      const summary = summarizeComps(selectComps(listings, t), { kind: t.kind, year: t.year, miles: t.miles, scope, state: st });
      if (summary) return { ...base, ...summary, searchedState: state || null, searches };
    }
    return { ...base, status: 'thin', searches };
  } catch (err) {
    console.error('[deal-review] Marketcheck comparison failed', target, err);
    return { ...base, status: 'error', error: String(err?.message || err).slice(0, 200), searches };
  }
}

function carCompTarget(deal) {
  const c = deal.car;
  const kind = c.condition === 'new' ? 'new' : c.condition === 'used' || c.mileage ? 'used' : null;
  if (!kind) return null;
  return { kind, year: c.year, make: c.make, model: c.model, trim: c.trim, miles: c.mileage };
}

// One Messages API call that's expected to answer through a single tool.
// tool_choice stays 'auto' (forced tool choice is rejected on this model) —
// the prompt names the tool and `strict` keeps its input schema-valid.
// Server-side fallbacks re-run a safety-classifier decline on a fallback
// model inside the same call. Returns the tool input, or null.
async function callDealReviewTool(env, { content, tool, effort }) {
  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-api-key': env.ANTHROPIC_API_KEY,
      'anthropic-version': '2023-06-01',
      'anthropic-beta': 'server-side-fallback-2026-07-01',
    },
    body: JSON.stringify({
      model: DEAL_REVIEW_MODEL,
      max_tokens: 16000,
      output_config: { effort },
      fallbacks: 'default',
      tools: [{ ...tool, strict: true }],
      tool_choice: { type: 'auto' },
      messages: [{ role: 'user', content }],
    }),
  });
  if (!res.ok) {
    console.error('[deal-review] Claude API error', res.status, await res.text().catch(() => ''));
    return null;
  }
  const data = await res.json();
  if (data.stop_reason === 'refusal') return null;
  const block = (data.content || []).find(b => b.type === 'tool_use' && b.name === tool.name);
  return block ? block.input : null;
}

const nullable = (type) => ({ type: [type, 'null'] });
const EXTRACT_BUYERS_ORDER_TOOL = {
  name: 'record_buyers_order',
  description: 'Record the fields read from a photo of a car dealer buyer\'s order / purchase agreement / worksheet.',
  input_schema: {
    type: 'object',
    properties: {
      readable: { type: 'boolean', description: 'false if the image is not a buyer\'s order or is too blurry to read' },
      condition: { type: 'string', enum: ['new', 'used', ''] },
      year: nullable('integer'),
      make: { type: 'string' },
      model: { type: 'string' },
      trim: { type: 'string' },
      mileage: { ...nullable('integer'), description: 'Odometer reading of the vehicle being bought, if printed' },
      vin: { type: 'string', description: 'The 17-character VIN of the vehicle being bought, exactly as printed; empty string if not shown or not fully legible' },
      msrp: nullable('number'),
      listing_price: { ...nullable('number'), description: 'Advertised / internet / listed price of the vehicle if printed separately from the selling price (mostly on used cars)' },
      selling_price: nullable('number'),
      doc_fee: nullable('number'),
      fees: {
        type: 'array',
        description: 'Every other fee, add-on, product or charge line (not the selling price, not the doc fee, not payments/credits)',
        items: {
          type: 'object',
          properties: { name: { type: 'string' }, amount: nullable('number') },
          required: ['name', 'amount'],
          additionalProperties: false,
        },
      },
      trade_has: { type: 'boolean' },
      trade_year: nullable('integer'),
      trade_make: { type: 'string' },
      trade_model: { type: 'string' },
      trade_miles: nullable('integer'),
      trade_payoff: nullable('number'),
      trade_offer: nullable('number'),
      payment_method: { type: 'string', enum: ['cash', 'finance', 'lease', ''] },
      down_payment: nullable('number'),
      apr: nullable('number'),
      term_months: nullable('integer'),
      monthly_payment: nullable('number'),
      lease_miles_per_year: nullable('integer'),
      dealer_name: { type: 'string' },
    },
    required: ['readable', 'condition', 'year', 'make', 'model', 'trim', 'mileage', 'vin', 'msrp', 'listing_price', 'selling_price', 'doc_fee', 'fees',
      'trade_has', 'trade_year', 'trade_make', 'trade_model', 'trade_miles', 'trade_payoff', 'trade_offer',
      'payment_method', 'down_payment', 'apr', 'term_months', 'monthly_payment', 'lease_miles_per_year', 'dealer_name'],
    additionalProperties: false,
  },
};

const EXTRACT_PROMPT = `This is a photo of a car dealer's buyer's order (also called a purchase agreement, deal worksheet, or retail installment worksheet). Read it and call the record_buyers_order tool once with what it says.

Rules:
- Only record what is actually printed or written on the document. If a field isn't there or you can't read it, use null (numbers) or an empty string (text). Never estimate or fill in a typical value.
- Dollar amounts as plain numbers (2995.00 -> 2995). APR as a percent number (6.9% -> 6.9).
- "mileage" is the odometer reading of the car being bought (not the trade-in). "vin" is that car's VIN; only record it if all 17 characters are legible.
- "selling_price" is the vehicle's agreed price before fees, taxes and trade. "msrp" only if MSRP / sticker / list price is printed.
- Put every other line item — add-ons, protection products, dealer fees, taxes, title, registration — in "fees" with its printed name. The documentation / doc / processing / dealer service fee goes in "doc_fee", not in "fees".
- If the image isn't a buyer's order or is unreadable, set readable to false and leave the rest empty.`;

function extractedToDeal(x) {
  if (!x) return null;
  return {
    car: { condition: x.condition, year: x.year, make: x.make, model: x.model, trim: x.trim, mileage: x.mileage, vin: x.vin },
    price: { msrp: x.msrp, listing: x.listing_price, selling: x.selling_price },
    docFee: x.doc_fee,
    fees: (x.fees || []).map(f => ({ name: f.name, amount: f.amount })),
    trade: {
      has: !!x.trade_has, year: x.trade_year, make: x.trade_make, model: x.trade_model,
      miles: x.trade_miles, payoff: x.trade_payoff, offer: x.trade_offer,
    },
    payment: {
      method: x.payment_method, down: x.down_payment, apr: x.apr, term: x.term_months,
      monthly: x.monthly_payment, mileage: x.lease_miles_per_year,
    },
    dealer: { name: x.dealer_name, timing: '' },
  };
}

function bytesToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary);
}

// POST /api/public/deal-review/extract  (multipart: photo)
// Stores the photo (admin-only) and returns the fields Claude read off it
// for the visitor to verify. An extraction failure is not an error to the
// visitor — they get an empty verification screen to fill in instead.
async function publicDealReviewExtract(request, env) {
  await ensureDealReviewTables(env);
  const form = await request.formData().catch(() => null);
  if (!form) return json({ error: 'Invalid upload.' }, 400);
  if (form.get('company')) return json({ upload_token: null, readable: false, deal: null });
  const file = form.get('photo');
  if (!file || typeof file === 'string') return json({ error: 'Please choose a photo.' }, 400);
  const type = (file.type || '').toLowerCase();
  if (!DEAL_REVIEW_PHOTO_TYPES.includes(type)) return json({ error: 'Please upload a JPG, PNG or WebP photo.' }, 400);
  if (file.size > DEAL_REVIEW_PHOTO_MAX_BYTES) return json({ error: 'That photo is too large. Please try a smaller one.' }, 400);

  const ipHash = await sha256Hex(`deal-review:${request.headers.get('CF-Connecting-IP') || 'unknown'}`);
  const recent = await env.DB.prepare(
    `SELECT COUNT(*) AS c FROM deal_review_uploads WHERE ip_hash = ? AND created_at > datetime('now', '-1 hour')`
  ).bind(ipHash).first();
  if ((recent?.c || 0) >= DEAL_REVIEW_UPLOADS_PER_IP_PER_HOUR) {
    return json({ error: 'Too many uploads. Please wait a bit, or answer the questions instead.' }, 429);
  }

  const buffer = await file.arrayBuffer();
  const token = randomHex(16);
  const ext = type.split('/')[1].replace('jpeg', 'jpg');
  const key = `deal-reviews/uploads/${token}.${ext}`;
  await env.PHOTOS.put(key, buffer, { httpMetadata: { contentType: type } });
  await env.DB.prepare('INSERT INTO deal_review_uploads (token, photo_key, ip_hash) VALUES (?, ?, ?)')
    .bind(token, key, ipHash).run();

  let extracted = null;
  try {
    extracted = await callDealReviewTool(env, {
      tool: EXTRACT_BUYERS_ORDER_TOOL,
      effort: 'medium',
      content: [
        { type: 'image', source: { type: 'base64', media_type: type, data: bytesToBase64(buffer) } },
        { type: 'text', text: EXTRACT_PROMPT },
      ],
    });
  } catch (err) {
    console.error('[deal-review] extraction failed', err);
  }
  const readable = !!extracted?.readable;
  return json({ upload_token: token, readable, deal: readable ? normalizeDeal(extractedToDeal(extracted)) : null });
}

// POST /api/public/deal-review
async function publicSubmitDealReview(request, env, params, dealer, token, ctx) {
  await ensureDealReviewTables(env);
  const body = await request.json().catch(() => null);
  if (!body) return json({ error: 'Invalid request.' }, 400);
  const honeypotFilled = !!String(body.company || '').trim(); // autofill can fill this for real people: save flagged, never discard

  const name = String(body.name || '').trim().slice(0, 120);
  const email = String(body.email || '').trim().toLowerCase();
  const phone = String(body.phone || '').trim().slice(0, 40);
  const state = String(body.state || '').trim().toUpperCase();
  if (!name) return json({ error: 'Please enter your name.' }, 400);
  if (!EMAIL_RE.test(email) || email.length > 254) return json({ error: 'Please enter a valid email address.' }, 400);
  if (!phone) return json({ error: 'Please enter your phone number.' }, 400);
  if (!isState(state)) return json({ error: 'Please choose your state.' }, 400);

  const deal = normalizeDeal({ ...(body.deal || {}), state });
  if (!deal.price.selling && !deal.car.make) return json({ error: 'Please add at least the car and the selling price.' }, 400);
  if (deal.car.condition === 'used' && !deal.car.mileage) return json({ error: 'Please enter the mileage.' }, 400);
  const rawVin = String(body.deal?.car?.vin || '').trim();
  if (rawVin && !deal.car.vin) return json({ error: 'That VIN doesn\'t look right. It should be 17 letters and numbers, with no I, O or Q.' }, 400);

  const source = body.source === 'photo' ? 'photo' : 'manual';
  let photoKey = null;
  if (source === 'photo' && body.upload_token) {
    const up = await env.DB.prepare('SELECT photo_key FROM deal_review_uploads WHERE token = ?').bind(String(body.upload_token)).first();
    if (up) {
      photoKey = up.photo_key;
      await env.DB.prepare('DELETE FROM deal_review_uploads WHERE token = ?').bind(String(body.upload_token)).run();
    }
  }
  const optIn = body.newsletter_opt_in === true ? 1 : 0;

  const row = await env.DB.prepare(`
    INSERT INTO deal_reviews (source, name, email, phone, state, newsletter_opt_in, deal_json, photo_key)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id
  `).bind(source, name, email, phone, state, optIn, JSON.stringify(deal), photoKey).first();

  // Notify the admin inbox the moment a review lands. Deal reviews used to
  // sit silently at the bottom of the portal until someone scrolled to them.
  await sendBrevoEmail(env, {
    to: 'theexactmatch@gmail.com',
    subject: `New Deal Review from ${name} - ${vehicleLabel(deal.car)}${honeypotFilled ? ' (honeypot filled, review)' : ''}`,
    html: brandedEmailHtml(`
      <p><strong>From:</strong> ${escapeHtml(name)} &lt;${escapeHtml(email)}&gt; - ${escapeHtml(phone)} - ${escapeHtml(state)}</p>
      <p><strong>Source:</strong> ${source === 'photo' ? "Buyer's order photo" : 'Manual form'}</p>
      <p><strong>Deal:</strong><br>${dealSummaryLines(deal).map((l) => escapeHtml(l)).join('<br>')}</p>
      <p><a href="https://theexactmatch.com/Dealerportal.html">Open the dealer portal</a> to review the draft.</p>
    `),
  });

  await enqueueJob(env, { type: 'deal_review_draft', leadId: row.id });
  // Opt-in only — never added to the list on a plain submission.
  if (optIn) ctx.waitUntil(addDealReviewToNewsletter(env, row.id, email, name).catch(err => console.error('[deal-review] newsletter add failed', err)));

  return json({ success: true });
}

async function addDealReviewToNewsletter(env, id, email, name) {
  if (!env.BREVO_API_KEY || !env.BREVO_NEWSLETTER_LIST_ID) {
    console.error('[deal-review] BREVO_NEWSLETTER_LIST_ID not set; opt-in recorded but not added', id);
    return false;
  }
  const firstName = name.split(/\s+/)[0] || '';
  const call = (attributes) => fetch('https://api.brevo.com/v3/contacts', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', accept: 'application/json', 'api-key': env.BREVO_API_KEY },
    body: JSON.stringify({ email, listIds: [Number(env.BREVO_NEWSLETTER_LIST_ID)], updateEnabled: true, ...(attributes ? { attributes } : {}) }),
  });
  let res = await call({ FIRSTNAME: firstName, SIGNUP_SOURCE: 'deal-review' });
  // Same fallback as src/lead-magnet.js: a missing custom attribute in Brevo
  // shouldn't cost us the subscriber.
  if (res.status === 400) res = await call(null);
  if (!res.ok) {
    console.error('[deal-review] Brevo contact add rejected', res.status, await res.text().catch(() => ''));
    return false;
  }
  await env.DB.prepare('UPDATE deal_reviews SET newsletter_added = 1 WHERE id = ?').bind(id).run();
  return true;
}

const PUSHBACK_TOOL = {
  name: 'record_pushback',
  description: 'Record the top 3 things this buyer should push back on with the dealer, most important first.',
  input_schema: {
    type: 'object',
    properties: {
      items: {
        type: 'array',
        description: 'Exactly 3 items. Each one or two plain sentences: what to push on and what to say or ask for.',
        items: { type: 'string' },
      },
    },
    required: ['items'],
    additionalProperties: false,
  },
};

async function draftPushback(env, deal, draft) {
  const prompt = `You're helping a car buyer before they sign. Here is their deal and what our automatic checks found.

The deal:
${dealSummaryLines(deal).join('\n')}

Price check (computed from comparable dealer listings; asking prices, not sale prices):
${draft.sections.price.body}

Fee check:
${draft.sections.fees.body}

Payment check:
${draft.sections.payment.body}

Issues flagged: ${draft.flags.length ? draft.flags.join('; ') : 'none'}

Call the record_pushback tool with the 3 things this buyer should push back on, most important first. Ground each one in a specific number or line from this deal. Write to the buyer as "you". Plain, direct sentences; no filler, no hype, no exclamation marks. Use only the numbers above — never calculate, estimate or invent a price, average or market figure. Call listing prices "asking prices", never "market value". If the deal is clean, still give the 3 most useful asks (for example: get the out-the-door price in writing, confirm the rate with an outside lender).`;
  const out = await callDealReviewTool(env, { tool: PUSHBACK_TOOL, effort: 'medium', content: prompt });
  const items = (out?.items || []).map(s => String(s).trim()).filter(Boolean).slice(0, 3);
  return items.length ? items : null;
}

// Queue job 'deal_review_draft'. Market comparisons never invent a number —
// see compareListings().
async function generateDealReviewDraft(env, id) {
  await ensureDealReviewTables(env);
  const row = await env.DB.prepare('SELECT * FROM deal_reviews WHERE id = ?').bind(id).first();
  if (!row || row.status !== 'pending' || row.draft_json) return;
  const deal = JSON.parse(row.deal_json);
  const carTarget = carCompTarget(deal);
  const market = carTarget
    ? await compareListings(env, carTarget, deal.state)
    : { status: 'skipped', reason: 'new or used wasn\'t specified, so no listings search was run.' };
  const t = deal.trade;
  const tradeMarket = t.has
    ? await compareListings(env, { kind: 'trade', year: t.year, make: t.make, model: t.model, miles: t.miles }, deal.state)
    : null;

  let draft = buildDraft(deal, { market, tradeMarket });
  let draftError = null;
  try {
    const pushback = await draftPushback(env, deal, draft);
    if (pushback) draft = buildDraft(deal, { market, tradeMarket, pushback });
    else draftError = 'Push-back items could not be generated; write them by hand.';
  } catch (err) {
    draftError = `Push-back generation failed: ${err?.message || err}`;
  }
  await env.DB.prepare(`UPDATE deal_reviews SET draft_json = ?, draft_error = ?, updated_at = datetime('now') WHERE id = ?`)
    .bind(JSON.stringify(draft), draftError, id).run();

  await sendBrevoEmail(env, {
    to: 'theexactmatch@gmail.com',
    subject: `New deal review: ${vehicleLabel(deal.car)} — ${row.name}`,
    html: brandedEmailHtml(`
      <p>A new free deal review is waiting in the admin <strong>Deal Reviews</strong> tab.</p>
      <p><strong>${escapeHtml(row.name)}</strong> · ${escapeHtml(row.email)} · ${escapeHtml(row.phone || '')} · ${escapeHtml(row.state || '')}<br/>
      ${escapeHtml(vehicleLabel(deal.car))}${deal.dealer.timing ? ' · buying ' + escapeHtml(TIMING_LABELS[deal.dealer.timing].toLowerCase()) : ''}</p>
      <p>Promised in the visitor's inbox within 24 hours of ${escapeHtml(row.created_at)} UTC.</p>
    `),
  });
}

function serializeDealReview(r) {
  return {
    id: r.id, status: r.status, source: r.source, name: r.name, email: r.email, phone: r.phone, state: r.state,
    newsletter_opt_in: !!r.newsletter_opt_in, newsletter_added: !!r.newsletter_added,
    deal: JSON.parse(r.deal_json), draft: r.draft_json ? JSON.parse(r.draft_json) : null, draft_error: r.draft_error,
    has_photo: !!r.photo_key, created_at: r.created_at, updated_at: r.updated_at, sent_at: r.sent_at, rejected_at: r.rejected_at,
  };
}

async function adminListDealReviews(request, env) {
  await ensureDealReviewTables(env);
  const { results } = await env.DB.prepare(
    `SELECT * FROM deal_reviews ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END, created_at DESC LIMIT 200`
  ).all();
  return json({ reviews: results.map(serializeDealReview) });
}

async function loadDealReview(env, id) {
  await ensureDealReviewTables(env);
  return env.DB.prepare('SELECT * FROM deal_reviews WHERE id = ?').bind(+id).first();
}

// PATCH /api/admin/deal-reviews/:id  { sections: { key: body }, market_value?, market_source?, trade_value?, trade_source? }
// Section edits are saved as typed. A market value (researched by hand)
// recomputes the verdict + price sections (and trade, if given) from it —
// those sections' prior edits are replaced, which the admin UI warns about.
async function adminUpdateDealReview(request, env, params) {
  const row = await loadDealReview(env, params.id);
  if (!row) return json({ error: 'Not found.' }, 404);
  if (row.status !== 'pending') return json({ error: 'This review has already been sent or rejected.' }, 409);
  if (!row.draft_json) return json({ error: 'The draft is still being generated. Try again in a minute.' }, 409);
  const body = await request.json().catch(() => ({}));
  const deal = JSON.parse(row.deal_json);
  let draft = JSON.parse(row.draft_json);

  for (const [key, text] of Object.entries(body.sections || {})) {
    if (!SECTION_ORDER.includes(key) || typeof text !== 'string') continue;
    draft.sections[key] = { body: text.slice(0, 5000), needsInput: /NEEDS INPUT/.test(text) };
  }
  const mv = Number(body.market_value), tv = Number(body.trade_value);
  if (mv > 0 || tv > 0) {
    draft = applyManualMarket(deal, draft, {
      marketValue: mv > 0 ? mv : null, marketSource: String(body.market_source || '').slice(0, 200),
      tradeValue: tv > 0 ? tv : null, tradeSource: String(body.trade_source || '').slice(0, 200),
    });
  }
  if (body.verdict_key && ['good', 'negotiable', 'walk'].includes(body.verdict_key)) draft.verdict_key = body.verdict_key;

  await env.DB.prepare(`UPDATE deal_reviews SET draft_json = ?, updated_at = datetime('now') WHERE id = ?`)
    .bind(JSON.stringify(draft), row.id).run();
  return json({ review: serializeDealReview({ ...row, draft_json: JSON.stringify(draft) }) });
}

// POST /api/admin/deal-reviews/:id/rerun-market { trim }
// Re-runs the car's listings comparison with a trim a team member picked
// from Marketcheck's list (e.g. the visitor typed "SE" but new Camrys are
// listed as "SE Hybrid"). Recomputes the price check and verdict, and the
// draft says the trim was chosen by a team member.
async function adminRerunDealReviewMarket(request, env, params) {
  const row = await loadDealReview(env, params.id);
  if (!row) return json({ error: 'Not found.' }, 404);
  if (row.status !== 'pending') return json({ error: 'This review has already been sent or rejected.' }, 409);
  if (!row.draft_json) return json({ error: 'There is no draft yet.' }, 409);
  const body = await request.json().catch(() => ({}));
  const trim = String(body.trim || '').trim().slice(0, 80);
  if (!trim) return json({ error: 'Pick a trim.' }, 400);
  const deal = JSON.parse(row.deal_json);
  const target = carCompTarget(deal);
  if (!target) return json({ error: 'New or used wasn\'t specified for this car.' }, 400);
  const market = await compareListings(env, { ...target, trim }, deal.state);
  if (market.status === 'ok' && trim.toLowerCase() !== String(deal.car.trim || '').toLowerCase()) market.trimOverride = trim;
  const draft = applyMarketResult(deal, JSON.parse(row.draft_json), market);
  await env.DB.prepare(`UPDATE deal_reviews SET draft_json = ?, updated_at = datetime('now') WHERE id = ?`)
    .bind(JSON.stringify(draft), row.id).run();
  return json({ review: serializeDealReview({ ...row, draft_json: JSON.stringify(draft) }) });
}

// Regenerate from scratch (e.g. the queue job failed or the push-back call
// errored). Overwrites any edits.
async function adminRegenerateDealReview(request, env, params) {
  const row = await loadDealReview(env, params.id);
  if (!row) return json({ error: 'Not found.' }, 404);
  if (row.status !== 'pending') return json({ error: 'This review has already been sent or rejected.' }, 409);
  await env.DB.prepare(`UPDATE deal_reviews SET draft_json = NULL, draft_error = NULL WHERE id = ?`).bind(row.id).run();
  await generateDealReviewDraft(env, row.id);
  return json({ review: serializeDealReview(await loadDealReview(env, row.id)) });
}

const textToHtml = (s) => escapeHtml(s).replace(/\n/g, '<br/>');

function dealReviewEmailHtml(row, deal, draft) {
  const first = escapeHtml((row.name || '').split(/\s+/)[0] || 'there');
  const verdictLabel = VERDICT[draft.verdict_key]?.label || '';
  const parts = SECTION_ORDER
    .filter(k => !(k === 'trade' && !deal.trade.has))
    .filter(k => !(k === 'payment' && deal.payment.method === 'cash'))
    .map(k => {
      const s = draft.sections[k];
      if (!s?.body?.trim()) return '';
      const heading = k === 'verdict' && verdictLabel ? `Verdict: ${verdictLabel}` : SECTION_TITLES[k];
      return `<h3 style="font-family:Georgia,serif;font-size:1.05rem;color:#0C1C33;margin:1.5rem 0 .4rem">${escapeHtml(heading)}</h3>
        <p style="margin:0">${textToHtml(s.body)}</p>`;
    }).join('');
  return brandedEmailHtml(`
    <p>Hi ${first},</p>
    <p>Here's our review of your ${escapeHtml(vehicleLabel(deal.car))} deal${deal.dealer.name ? ' from ' + escapeHtml(deal.dealer.name) : ''}. A team member went through every number below.</p>
    ${parts}
    <p style="margin-top:1.75rem;font-size:.8rem;color:#4A5568">Based only on the numbers you sent us. Taxes and registration vary by county; confirm the final out-the-door figure in writing before you sign. Reply to this email with any questions.</p>
  `);
}

async function adminSendDealReview(request, env, params) {
  const row = await loadDealReview(env, params.id);
  if (!row) return json({ error: 'Not found.' }, 404);
  if (row.status !== 'pending') return json({ error: 'This review has already been sent or rejected.' }, 409);
  if (!row.draft_json) return json({ error: 'There is no draft yet.' }, 409);
  const deal = JSON.parse(row.deal_json);
  const draft = JSON.parse(row.draft_json);
  const unfinished = SECTION_ORDER.filter(k => /NEEDS INPUT/.test(draft.sections[k]?.body || ''));
  if (unfinished.length) return json({ error: `Fill in these sections first: ${unfinished.map(k => SECTION_TITLES[k]).join(', ')}.` }, 400);

  const res = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'api-key': env.BREVO_API_KEY },
    body: JSON.stringify({
      sender: { email: 'theexactmatch@gmail.com', name: 'TheExactMatch' },
      replyTo: { email: 'theexactmatch@gmail.com', name: 'TheExactMatch' },
      to: [{ email: row.email, name: row.name }],
      subject: `Your deal review: ${vehicleLabel(deal.car)}`,
      htmlContent: dealReviewEmailHtml(row, deal, draft),
      tags: ['deal-review'],
    }),
  });
  if (!res.ok) {
    const detail = await res.text().catch(() => '');
    return json({ error: `Brevo rejected the send (HTTP ${res.status}).`, detail }, 502);
  }
  await env.DB.prepare(`UPDATE deal_reviews SET status = 'sent', sent_at = datetime('now'), updated_at = datetime('now') WHERE id = ?`).bind(row.id).run();
  return json({ success: true, sent_to: row.email });
}

async function adminRejectDealReview(request, env, params) {
  const row = await loadDealReview(env, params.id);
  if (!row) return json({ error: 'Not found.' }, 404);
  if (row.status !== 'pending') return json({ error: 'This review has already been sent or rejected.' }, 409);
  await env.DB.prepare(`UPDATE deal_reviews SET status = 'rejected', rejected_at = datetime('now'), updated_at = datetime('now') WHERE id = ?`).bind(row.id).run();
  return json({ success: true });
}

// Opt-ins recorded while BREVO_NEWSLETTER_LIST_ID was unset (or Brevo
// failed) can be retried from admin.
async function adminDealReviewNewsletter(request, env, params) {
  const row = await loadDealReview(env, params.id);
  if (!row) return json({ error: 'Not found.' }, 404);
  if (!row.newsletter_opt_in) return json({ error: 'This visitor did not opt in.' }, 400);
  const ok = await addDealReviewToNewsletter(env, row.id, row.email, row.name);
  return ok ? json({ success: true }) : json({ error: 'Could not add to the Brevo list. Check BREVO_NEWSLETTER_LIST_ID.' }, 502);
}

// Admin-only (bearer auth) — the photo can carry personal details.
async function adminDealReviewPhoto(request, env, params) {
  const row = await loadDealReview(env, params.id);
  if (!row?.photo_key) return json({ error: 'No photo.' }, 404);
  const object = await env.PHOTOS.get(row.photo_key);
  if (!object) return json({ error: 'No photo.' }, 404);
  return new Response(object.body, {
    headers: { 'Content-Type': object.httpMetadata?.contentType || 'image/jpeg', 'Cache-Control': 'private, no-store', ...CORS_HEADERS },
  });
}

async function cleanupDealReviewUploads(env) {
  await ensureDealReviewTables(env);
  await env.DB.prepare(`DELETE FROM deal_review_comps_cache WHERE created_at < datetime('now', '-2 days')`).run();
  const { results } = await env.DB.prepare(
    `SELECT token, photo_key FROM deal_review_uploads WHERE created_at < datetime('now', '-2 days')`
  ).all();
  for (const u of results) {
    await env.PHOTOS.delete(u.photo_key).catch(err => console.error('[deal-review] upload cleanup failed', u.token, err));
    await env.DB.prepare('DELETE FROM deal_review_uploads WHERE token = ?').bind(u.token).run();
  }
  return results.length;
}

// ── Route table ───────────────────────────────────────────────────
const ROUTES = [
  { method: 'POST',  pattern: '/api/setup/init-admin',          handler: initAdmin },
  { method: 'POST',  pattern: '/api/dealer/login',               handler: dealerLogin },
  { method: 'POST',  pattern: '/api/dealer/logout',               handler: dealerLogout, auth: true },
  { method: 'GET',   pattern: '/api/dealer/me',                   handler: dealerMe, auth: true },
  { method: 'POST',  pattern: '/api/dealer/submit-vehicle',       handler: submitVehicle, auth: true },
  { method: 'POST',  pattern: '/api/dealer/submit-vehicle-manual', handler: submitVehicleManual, auth: true },
  { method: 'GET',   pattern: '/api/dealer/leads',                 handler: dealerLeads, auth: true },
  { method: 'GET',   pattern: '/api/dealer/leads/interested',      handler: dealerInterestedLeads, auth: true },
  { method: 'GET',   pattern: '/api/dealer/leads/:id/valuation',   handler: dealerGetLeadValuation, auth: true },
  { method: 'POST',  pattern: '/api/dealer/leads/:id/interest',   handler: expressInterest, auth: true },
  { method: 'GET',   pattern: '/api/dealer/my-submissions',       handler: mySubmissions, auth: true },
  { method: 'PATCH', pattern: '/api/dealer/submissions/:id',       handler: dealerUpdateSubmission, auth: true },
  { method: 'POST',  pattern: '/api/dealer/submissions/:id/photo', handler: dealerUploadSubmissionPhoto, auth: true },
  { method: 'GET',   pattern: '/api/dealer/network-inventory',              handler: networkInventory, auth: true },
  { method: 'GET',   pattern: '/api/dealer/network-inventory/interested',   handler: networkInventoryInterested, auth: true },
  { method: 'POST',  pattern: '/api/dealer/network-inventory/:id/interest', handler: networkInventoryExpressInterest, auth: true },
  { method: 'GET',   pattern: '/api/admin/submissions',           handler: adminSubmissions, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/submissions/manual',    handler: adminCreateSubmission, auth: true, admin: true },
  { method: 'PATCH', pattern: '/api/admin/submissions/:id',       handler: adminUpdateSubmission, auth: true, admin: true },
  { method: 'DELETE', pattern: '/api/admin/submissions/:id',      handler: adminDeleteSubmission, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/submissions/:id/scrape-listing', handler: adminScrapeSubmissionListing, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/submissions/:id/photo',        handler: adminUploadSubmissionPhoto, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/leads',                 handler: adminLeads, auth: true, admin: true },
  { method: 'DELETE', pattern: '/api/admin/leads/:id',            handler: adminDeleteLead, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/leads/:id/valuation',    handler: adminGetLeadValuation, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/leads/:id/valuation/photo/:slot', handler: adminUploadValuationPhoto, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/leads/:id/send-valuation',   handler: adminSendValuationEmail, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/leads/:id/save-valuation',   handler: adminSaveValuationEdits, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/find-leads',             handler: adminFindLeads, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/find-leads/manual',      handler: adminCreateFindCarLead, auth: true, admin: true },
  { method: 'PATCH', pattern: '/api/admin/find-leads/:id/contact', handler: adminUpdateFindCarLeadContact, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/reports/from-link',      handler: adminCreateReportFromLink, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/contact-messages',       handler: adminContactMessages, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/public/find-car-lead',         handler: submitFindCarLead },
  { method: 'POST',  pattern: '/api/public/sell-car-lead',         handler: submitSellCarLead },
  { method: 'POST',  pattern: '/api/public/sell-car-lead/:id/:token/photos', handler: uploadSellQuickPhotos },
  { method: 'PATCH', pattern: '/api/admin/leads/:id/details',      handler: adminUpdateSellLeadDetails, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/public/sourcing-buyers',       handler: publicSourcingBuyers },
  { method: 'POST',  pattern: '/api/public/sell/:token/photo/:slot', handler: uploadSellPhoto },
  { method: 'POST',  pattern: '/api/public/sell/:token/complete',    handler: completeSellPhotos },
  { method: 'POST',  pattern: '/api/public/sell/:token/ready',       handler: publicMarkReadyToSell },
  { method: 'POST',  pattern: '/api/public/contact-message',       handler: submitContactMessage },
  { method: 'POST',  pattern: '/api/public/referral',               handler: submitReferral },
  { method: 'POST',  pattern: '/api/public/deal-review/extract',    handler: publicDealReviewExtract },
  { method: 'POST',  pattern: '/api/public/deal-review',            handler: publicSubmitDealReview },
  { method: 'GET',   pattern: '/api/public/vehicle-options',        handler: publicVehicleOptions },
  { method: 'GET',   pattern: '/api/admin/deal-reviews',            handler: adminListDealReviews, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/deal-reviews/marketcheck-check', handler: adminMarketcheckPlanCheck, auth: true, admin: true },
  { method: 'PATCH', pattern: '/api/admin/deal-reviews/:id',        handler: adminUpdateDealReview, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/deal-reviews/:id/regenerate', handler: adminRegenerateDealReview, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/deal-reviews/:id/rerun-market', handler: adminRerunDealReviewMarket, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/deal-reviews/:id/send',   handler: adminSendDealReview, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/deal-reviews/:id/reject', handler: adminRejectDealReview, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/deal-reviews/:id/newsletter', handler: adminDealReviewNewsletter, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/deal-reviews/:id/photo',  handler: adminDealReviewPhoto, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/dealers',               handler: adminDealers, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/notification-counts',                              handler: adminNotificationCounts, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/notification-counts/:section/items/:itemId/seen',  handler: adminMarkItemSeen, auth: true, admin: true },
  { method: 'PATCH', pattern: '/api/admin/dealers/:id',           handler: adminUpdateDealer, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/dealers/:id/autodev-lookup', handler: adminAutodevDealerLookup, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/dealers/:id/send-welcome-email', handler: adminSendDealerWelcomeEmail, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/invites',                handler: adminGenerateInvite, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/invites',                handler: adminListInvites, auth: true, admin: true },
  { method: 'DELETE', pattern: '/api/admin/invites/:id',           handler: adminDeleteInvite, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/dealer/invites/:token',        handler: validateInvite },
  { method: 'POST',  pattern: '/api/dealer/signup',                handler: dealerSignup },
  { method: 'GET',   pattern: '/api/admin/debug/autodev-test',         handler: debugAutodevTest, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/reports',                     handler: adminListReports, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/reports/:code',                handler: adminGetReport, auth: true, admin: true },
  { method: 'DELETE', pattern: '/api/admin/reports/:code',               handler: adminDeleteReport, auth: true, admin: true },
  { method: 'PATCH', pattern: '/api/admin/reports/:code/vehicles/:position', handler: adminUpdateReportVehicle, auth: true, admin: true },
  { method: 'PATCH', pattern: '/api/admin/reports/:code/vehicles/:position/white-glove-fee', handler: adminSetWhiteGloveFee, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/reports/:code/approve',        handler: adminApproveReport, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/reports/:code/regenerate',     handler: adminRegenerateReport, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/reports/:code/vehicles/:position/photo', handler: adminUploadReportVehiclePhoto, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/reports/:code/vehicles/:position/scrape-listing', handler: adminScrapeListingUrl, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/public/reports/:code/vehicles/:position/interest', handler: publicExpressReportInterest },
  { method: 'POST',  pattern: '/api/public/reports/:code/vehicles/:position/white-glove', handler: publicRequestWhiteGlove },
  { method: 'POST',  pattern: '/api/public/reports/:code/vehicles/:position/ready', handler: publicReadyToMoveForward },

  { method: 'GET',    pattern: '/api/admin/recent-matches',           handler: adminListRecentMatches, auth: true, admin: true },
  { method: 'POST',   pattern: '/api/admin/recent-matches',           handler: adminCreateRecentMatch, auth: true, admin: true },
  { method: 'PATCH',  pattern: '/api/admin/recent-matches/:id',       handler: adminUpdateRecentMatch, auth: true, admin: true },
  { method: 'DELETE', pattern: '/api/admin/recent-matches/:id',       handler: adminDeleteRecentMatch, auth: true, admin: true },
  { method: 'POST',   pattern: '/api/admin/recent-matches/:id/photo', handler: adminUploadRecentMatchPhoto, auth: true, admin: true },
  { method: 'GET',    pattern: '/api/public/recent-matches',          handler: publicListRecentMatches },
  { method: 'GET',    pattern: '/api/public/recent-matches/:slug',    handler: publicGetRecentMatch },

  // ── Dealer Partner Network (dealers ARE partners — same login/session
  // as the rest of the Dealer Portal above, `auth: true` + authenticate()) ──
  { method: 'POST',  pattern: '/api/public/partners/apply',       handler: submitPartnerApplication },
  { method: 'POST',  pattern: '/api/dealer/password-reset/request', handler: dealerRequestPasswordReset },
  { method: 'POST',  pattern: '/api/dealer/password-reset/confirm', handler: dealerResetPassword },
  { method: 'GET',   pattern: '/api/partner/leads',                handler: partnerLeadsList, auth: true },
  { method: 'POST',  pattern: '/api/partner/leads/:id/verify',      handler: partnerVerifyLead, auth: true },
  { method: 'POST',  pattern: '/api/partner/leads/:id/not-available', handler: partnerReportUnavailable, auth: true },
  { method: 'PATCH', pattern: '/api/partner/leads/:id/status',      handler: partnerUpdateLeadStatus, auth: true },
  { method: 'PATCH', pattern: '/api/partner/leads/:id/notes',       handler: partnerUpdateLeadNotes, auth: true },
  { method: 'GET',   pattern: '/api/partner/fees',                 handler: partnerFeesList, auth: true },
  { method: 'PATCH', pattern: '/api/partner/fees/:id',              handler: partnerUpdateFeePayout, auth: true },

  { method: 'GET',   pattern: '/api/admin/partners',               handler: adminListPartners, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/partners/:id',           handler: adminGetPartner, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/partners/:id/approve',   handler: adminApprovePartner, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/partners/:id/reject',    handler: adminRejectPartner, auth: true, admin: true },
  { method: 'PATCH', pattern: '/api/admin/partners/:id',           handler: adminUpdateDealer, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/partners/:id/autodev-lookup', handler: adminAutodevDealerLookup, auth: true, admin: true },

  // ── The Tape ──
  { method: 'GET',   pattern: '/api/admin/market/today',              handler: adminMarketToday, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/market/history',            handler: adminMarketHistory, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/market/items',              handler: adminCreateMarketItem, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/market/unmapped',           handler: adminMarketUnmapped, auth: true, admin: true },
  { method: 'PATCH', pattern: '/api/admin/market/unmapped',           handler: adminMapMarketTaxonomy, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/market/sources',            handler: adminMarketSources, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/market/exotic',              handler: adminMarketExotic, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/market/cleanup-junk-auctions', handler: adminMarketCleanupJunkAuctions, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/market/items/:id/not-relevant', handler: adminMarketItemNotRelevant, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/market/exclusions',          handler: adminListExclusions, auth: true, admin: true },
  { method: 'PATCH', pattern: '/api/admin/market/exclusions/:id',      handler: adminUpdateExclusion, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/market/listings',            handler: adminListActiveListings, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/market/listings/search',     handler: adminMarketListingsSearch, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/market/listings/report',     handler: adminActiveListingsReport, auth: true, admin: true },
  { method: 'PATCH', pattern: '/api/admin/market/listings/:id',        handler: adminResolveActiveListing, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/market/history-by-car',      handler: adminMarketHistoryByCar, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/market/calls',               handler: adminListMarketCalls, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/market/calls',               handler: adminCreateMarketCall, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/market/calls/:id',           handler: adminGetMarketCall, auth: true, admin: true },
  { method: 'PATCH', pattern: '/api/admin/market/calls/:id',           handler: adminResolveMarketCall, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/market/cars/profile',        handler: adminGetCarProfile, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/market/cars/refresh-about',      handler: adminRefreshCarAbout, auth: true, admin: true },
  { method: 'POST',  pattern: '/api/admin/market/cars/refresh-price-curve', handler: adminRefreshCarPriceCurve, auth: true, admin: true },
  { method: 'GET',   pattern: '/api/admin/debug/market-test',         handler: debugMarketTest, auth: true, admin: true },

  // ── Exotic watchlist admin ──
  { method: 'GET',    pattern: '/api/admin/market/watchlist',         handler: adminListWatchlist, auth: true, admin: true },
  { method: 'POST',   pattern: '/api/admin/market/watchlist',         handler: adminCreateWatchlistEntry, auth: true, admin: true },
  { method: 'PATCH',  pattern: '/api/admin/market/watchlist/:id',     handler: adminUpdateWatchlistEntry, auth: true, admin: true },
  { method: 'GET',    pattern: '/api/admin/market/watchlist/brands',  handler: adminWatchlistBrands, auth: true, admin: true },

  // ── Saved Searches admin (Dealerportal.html) ──
  { method: 'GET',    pattern: '/api/admin/saved-searches',              handler: adminListSavedSearches, auth: true, admin: true },
  { method: 'POST',   pattern: '/api/admin/saved-searches',              handler: adminCreateSavedSearch, auth: true, admin: true },
  { method: 'PATCH',  pattern: '/api/admin/saved-searches/:id',          handler: adminUpdateSavedSearch, auth: true, admin: true },
  { method: 'DELETE', pattern: '/api/admin/saved-searches/:id',          handler: adminDeleteSavedSearch, auth: true, admin: true },
  { method: 'GET',    pattern: '/api/admin/saved-searches/:id/matches',  handler: adminListSavedSearchMatches, auth: true, admin: true },
  { method: 'POST',   pattern: '/api/admin/saved-searches/:id/check-now', handler: adminCheckSavedSearchNow, auth: true, admin: true },

  // ── Exotic-car comp search (on-demand, not part of The Tape) ──
  { method: 'POST',  pattern: '/api/admin/comps/search',              handler: adminCompSearch, auth: true, admin: true },
];

async function cleanupStaleRecords(env) {
  const subsDeleted = await env.DB.prepare(`
    DELETE FROM inventory_submissions
    WHERE status IN ('pending', 'rejected') AND created_at < datetime('now', '-45 days')
  `).run();

  const { results: staleLeads } = await env.DB.prepare(`
    SELECT sell_my_car_leads.id
    FROM sell_my_car_leads
    LEFT JOIN vehicle_valuations ON vehicle_valuations.lead_id = sell_my_car_leads.id
    WHERE sell_my_car_leads.created_at < datetime('now', '-45 days')
      AND (vehicle_valuations.status IS NULL OR vehicle_valuations.status != 'valued')
  `).all();

  for (const lead of staleLeads) {
    await deleteSellCarLead(env, lead.id).catch(err => console.error('cleanup failed for lead', lead.id, err));
  }

  const invitesDeleted = await env.DB.prepare(`
    DELETE FROM dealer_invites WHERE status = 'pending' AND expires_at < datetime('now')
  `).run();

  const dealUploadsDeleted = await cleanupDealReviewUploads(env);
  console.log(`[cleanup] removed ${dealUploadsDeleted} unclaimed deal-review uploads`);

  console.log(`[cleanup] removed ${subsDeleted.meta.changes} stale submissions, ${staleLeads.length} stale sell-car leads, ${invitesDeleted.meta.changes} expired invites`);
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === 'OPTIONS') return new Response(null, { headers: CORS_HEADERS });

    const url = new URL(request.url);

    if (request.method === 'GET' || request.method === 'HEAD') {
      const photoParams = matchPath('/reports/photos/:code/:position', url.pathname);
      if (photoParams) return servePhoto(env, photoParams, request.method);

      const submissionPhotoParams = matchPath('/submissions/photos/:id', url.pathname);
      if (submissionPhotoParams) return serveSubmissionPhoto(env, submissionPhotoParams, request.method);

      const submissionPhotoMultiParams = matchPath('/submissions/photos/:id/:filename', url.pathname);
      if (submissionPhotoMultiParams) return serveSubmissionPhotoMulti(env, submissionPhotoMultiParams, request.method);

      const sellPhotoParams = matchPath('/sell/photos/:token/:slot/:filename', url.pathname);
      if (sellPhotoParams) return serveSellPhoto(env, sellPhotoParams, request.method);

      const recentMatchPhotoParams = matchPath('/recent-matches/photos/:slug', url.pathname);
      if (recentMatchPhotoParams) return serveRecentMatchPhoto(env, recentMatchPhotoParams, request.method);

      const sellQuickPhotoParams = matchPath('/sell/quick-photos/:token/:filename', url.pathname);
      if (sellQuickPhotoParams) return serveSellQuickPhoto(env, sellQuickPhotoParams, request.method);
    }

    if (request.method === 'GET') {
      const reportParams = matchPath('/reports/:code', url.pathname);
      if (reportParams) return renderReportPage(request, env, reportParams);

      const sellUploadParams = matchPath('/sell/upload/:token', url.pathname);
      if (sellUploadParams) return renderSellUploadPage(request, env, sellUploadParams);

      const sellReportParams = matchPath('/sell/report/:token', url.pathname);
      if (sellReportParams) return renderSellReportPage(request, env, sellReportParams);
    }

    for (const route of ROUTES) {
      if (request.method !== route.method) continue;
      const params = matchPath(route.pattern, url.pathname);
      if (!params) continue;

      let dealer = null;
      let token  = null;

      if (route.auth) {
        const authHeader = request.headers.get('Authorization') || '';
        const m = authHeader.match(/^Bearer (.+)$/);
        token = m ? m[1] : null;
        if (!token) return json({ error: 'Not authenticated.' }, 401);

        dealer = await authenticate(token, env);
        if (!dealer) return json({ error: 'Session expired. Please log in again.' }, 401);
        if (route.admin && dealer.role !== 'admin') return json({ error: 'Admin access required.' }, 403);

        // "View as Dealer": lets an admin browse the dealer-facing screens
        // with a specific dealer's real data, without their password. Only
        // honored on non-admin routes, and only once the caller is already
        // confirmed admin above — this is a UI convenience, not a privilege
        // grant, since admin already has equal-or-greater access via /admin/*.
        if (!route.admin && dealer.role === 'admin') {
          const viewAsId = request.headers.get('X-View-As-Dealer');
          if (viewAsId) {
            const target = await env.DB.prepare('SELECT * FROM dealers WHERE id = ?').bind(+viewAsId).first();
            if (!target) return json({ error: 'Dealer not found.' }, 404);
            dealer = target;
          }
        }
      }

      try {
        return await route.handler(request, env, params, dealer, token, ctx);
      } catch (err) {
        console.error('Route handler error', route.method, route.pattern, err?.stack || err);
        return json({ error: 'Server error. Please try again.' }, 500);
      }
    }

    return json({ error: 'Not found.' }, 404);
  },

  async scheduled(event, env, ctx) {
    // Daily cron keeps doing the original stale-record cleanup; the new
    // frequent cron (every 15 min, see wrangler.jsonc) drives the partner
    // network's verification/nudge/timeout sweep. Branching on the cron
    // expression itself avoids a second Worker or a separate trigger config
    // migration for what's otherwise the exact same scheduled() entrypoint.
    if (event.cron === '0 6 * * *') {
      ctx.waitUntil(cleanupStaleRecords(env));
    } else if (event.cron === '0 11 * * *') {
      ctx.waitUntil(runMarketIngestion(env).catch(err => console.error('[market] runMarketIngestion failed', err)));
    } else if (event.cron === '0 13 * * *') {
      ctx.waitUntil(checkSavedSearches(env).catch(err => console.error('[saved-search] checkSavedSearches failed', err)));
    } else {
      ctx.waitUntil(sweepPartnerTimers(env).catch(err => console.error('sweepPartnerTimers failed', err)));
    }
  },

  async queue(batch, env) {
    if (batch.queue.endsWith('-dlq')) {
      // Every retry has already been exhausted for these — the only thing left
      // to do is make sure a human finds out, since nothing else will surface it.
      for (const message of batch.messages) {
        const body = message.body;
        await sendJobFailureAlert(env, body, 'A queued job exhausted all retries and was moved to the dead-letter queue — it will not run again automatically.')
          .catch(err => console.error('dead-letter alert email failed', body, err));
        message.ack();
      }
      return;
    }

    for (const message of batch.messages) {
      try {
        const body = message.body;
        if (body.type === 'find_car_report') {
          await generateReportForLead(env, body.leadId);
        } else if (body.type === 'deal_review_draft') {
          await generateDealReviewDraft(env, body.leadId);
        } else if (body.type === 'sell_car_valuation') {
          await generateValuationForLead(env, body.leadId, body.input);
        } else if (body.type === 'dealer_welcome_email') {
          await sendBrevoTemplateEmail(env, {
            to: body.to,
            templateId: DEALER_WELCOME_TEMPLATE_ID,
            params: { FIRSTNAME: body.firstName },
          });
        } else {
          console.error('unknown queue job type', body.type);
        }
        message.ack();
      } catch (err) {
        console.error('queue job failed', message.body, err);
        message.retry();
      }
    }
  },
};
