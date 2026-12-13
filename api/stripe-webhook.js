// ============================================================================
// TailPassport.com — Stripe Webhook Handler for Vercel + Supabase
// Path: api/stripe-webhook.js
// Zero external npm dependencies (uses Node.js built-in crypto + fetch)
// ============================================================================

import crypto from 'node:crypto';

// Disable Vercel's automatic JSON body parsing so we can verify the raw Stripe signature
export const config = {
  api: {
    bodyParser: false
  }
};

/**
 * Reads the raw request stream into a UTF-8 string for HMAC signature verification.
 */
async function readRawBody(req) {
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * Verifies the `Stripe-Signature` header using HMAC-SHA256 and a 5-minute tolerance window.
 */
function verifyStripeSignature(rawBody, signatureHeader, webhookSecret) {
  if (!signatureHeader || !webhookSecret) return false;

  const parts = signatureHeader.split(',').reduce((acc, item) => {
    const [key, value] = item.split('=');
    if (key && value) acc[key.trim()] = value.trim();
    return acc;
  }, {});

  const timestamp = parts.t;
  const expectedSig = parts.v1;
  if (!timestamp || !expectedSig) return false;

  // Reject webhooks older than 5 minutes to protect against replay attacks
  const ageSeconds = Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp));
  if (Number.isNaN(ageSeconds) || ageSeconds > 300) return false;

  const signedPayload = `${timestamp}.${rawBody}`;
  const computedSig = crypto
    .createHmac('sha256', webhookSecret)
    .update(signedPayload, 'utf8')
    .digest('hex');

  try {
    return crypto.timingSafeEqual(
      Buffer.from(computedSig, 'hex'),
      Buffer.from(expectedSig, 'hex')
    );
  } catch {
    return false;
  }
}

/**
 * Determines whether a checkout/subscription corresponds to 'annual' ($79) or 'monthly' ($7.99).
 */
function resolvePlanTier(obj) {
  if (!obj) return 'monthly';

  // 1. Check metadata if set on Payment Link / Price / Subscription
  const metaPlan = (obj.metadata && (obj.metadata.plan || obj.metadata.plan_tier) || '').toLowerCase();
  if (metaPlan === 'annual' || metaPlan === 'yearly') return 'annual';
  if (metaPlan === 'monthly') return 'monthly';

  // 2. Check Checkout Session total amount ($79.00 = 7900 cents, $7.99 = 799 cents)
  if (typeof obj.amount_total === 'number') {
    return obj.amount_total >= 5000 ? 'annual' : 'monthly';
  }

  // 3. Check Subscription items recurring interval ('year' vs 'month')
  const items = obj.items && Array.isArray(obj.items.data) ? obj.items.data : [];
  for (const item of items) {
    const interval = item?.price?.recurring?.interval || item?.plan?.interval;
    if (interval === 'year') return 'annual';
    if (interval === 'month') return 'monthly';
  }

  return 'monthly';
}

/**
 * Updates a member's `plan_tier` (and optional Stripe IDs) in Supabase `profiles` via REST API
 * using the Supabase Service Role Key (bypasses RLS safely on the server).
 */
async function updateSupabaseProfile({ userId, email, stripeCustomerId, updates }) {
  const supabaseUrl = process.env.SUPABASE_URL;
  const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!supabaseUrl || !serviceRoleKey) {
    throw new Error('Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY environment variables.');
  }

  // Build filter in order of reliability: Supabase UUID -> Stripe Customer ID -> Email
  let filterQuery = '';
  if (userId) {
    filterQuery = `id=eq.${encodeURIComponent(userId)}`;
  } else if (stripeCustomerId) {
    filterQuery = `stripe_customer_id=eq.${encodeURIComponent(stripeCustomerId)}`;
  } else if (email) {
    filterQuery = `email=ilike.${encodeURIComponent(email.trim())}`;
  } else {
    console.warn('Webhook skipped: no userId, stripeCustomerId, or email in event payload.');
    return;
  }

  const endpoint = `${supabaseUrl.replace(/\/$/, '')}/rest/v1/profiles?${filterQuery}`;
  const response = await fetch(endpoint, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      apikey: serviceRoleKey,
      Authorization: `Bearer ${serviceRoleKey}`,
      Prefer: 'return=representation'
    },
    body: JSON.stringify(updates)
  });

  if (!response.ok) {
    const errText = await response.text();
    throw new Error(`Supabase update failed (${response.status}): ${errText}`);
  }

  const updatedRows = await response.json();

  // Fallback: if lookup by stripe_customer_id matched 0 rows and we have an email, try matching by email
  if (Array.isArray(updatedRows) && updatedRows.length === 0 && !userId && stripeCustomerId && email) {
    const fallbackUrl = `${supabaseUrl.replace(/\/$/, '')}/rest/v1/profiles?email=ilike.${encodeURIComponent(email.trim())}`;
    await fetch(fallbackUrl, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        apikey: serviceRoleKey,
        Authorization: `Bearer ${serviceRoleKey}`
      },
      body: JSON.stringify(updates)
    });
  }
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'Method Not Allowed' });
  }

  try {
    const rawBody = await readRawBody(req);
    const sigHeader = req.headers['stripe-signature'];
    const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;

    if (!verifyStripeSignature(rawBody, sigHeader, webhookSecret)) {
      return res.status(400).json({ error: 'Invalid Stripe webhook signature.' });
    }

    const event = JSON.parse(rawBody);
    const obj = event?.data?.object || {};

    switch (event.type) {
      // 1. Member completed Stripe Payment Link checkout
      case 'checkout.session.completed': {
        const userId = obj.client_reference_id || null;
        const email = obj.customer_details?.email || obj.customer_email || null;
        const stripeCustomerId = typeof obj.customer === 'string' ? obj.customer : null;
        const planTier = resolvePlanTier(obj);

        await updateSupabaseProfile({
          userId,
          email,
          stripeCustomerId,
          updates: {
            plan_tier: planTier,
            ...(stripeCustomerId ? { stripe_customer_id: stripeCustomerId } : {})
          }
        });
        break;
      }

      // 2. Subscription renewed or switched between Monthly <-> Annual
      case 'customer.subscription.updated': {
        const stripeCustomerId = typeof obj.customer === 'string' ? obj.customer : null;
        const status = obj.status; // 'active', 'trialing', 'past_due', 'canceled', 'unpaid'
        const isActive = status === 'active' || status === 'trialing';
        const planTier = isActive ? resolvePlanTier(obj) : 'free';

        await updateSupabaseProfile({
          stripeCustomerId,
          updates: { plan_tier: planTier }
        });
        break;
      }

      // 3. Member canceled subscription (at period end or immediately) -> downgrade to free
      case 'customer.subscription.deleted': {
        const stripeCustomerId = typeof obj.customer === 'string' ? obj.customer : null;

        await updateSupabaseProfile({
          stripeCustomerId,
          updates: { plan_tier: 'free' }
        });
        break;
      }

      // 4. Renewal payment failed -> keep access during Stripe's automatic retry grace period
      //    (Stripe will fire customer.subscription.updated with 'unpaid'/'canceled' or
      //    customer.subscription.deleted if all retries fail, which handles the downgrade cleanly.)
      case 'invoice.payment_failed': {
        const stripeCustomerId = typeof obj.customer === 'string' ? obj.customer : null;
        console.warn('Stripe invoice.payment_failed received; awaiting Stripe retry/subscription status:', {
          stripeCustomerId,
          attemptCount: obj.attempt_count
        });
        break;
      }

      default:
        // Acknowledge all other Stripe event types cleanly
        break;
    }

    return res.status(200).json({ received: true, type: event.type });
  } catch (err) {
    console.error('TailPassport Stripe Webhook Error:', err);
    return res.status(500).json({ error: err.message || 'Internal Server Error' });
  }
}
