import express from 'express';
import cors from 'cors';
import { MongoClient, ObjectId } from 'mongodb';
import 'dotenv/config';
import Stripe from 'stripe';


const app = express();
const port = process.env.PORT || 5000;

const CLIENT_URL = process.env.CLIENT_URL || 'http://localhost:3000';
const SUCCESS_PATH = process.env.PAYMENT_SUCCESS_PATH || '/payment/success';
const CANCEL_PATH = process.env.PAYMENT_CANCEL_PATH || '/payment/cancel';

const FREE_LIMIT = 3;
const PLAN_NAME = 'Premium';
const PREMIUM_PRICE_CENTS = 2900; 

// Stripe is optional at startup so the rest of the API still works without keys.
const stripe = process.env.STRIPE_SECRET_KEY ? new Stripe(process.env.STRIPE_SECRET_KEY) : null;
const stripeConfigured = () => Boolean(stripe);

/* ------------------------------------------------------------------ */
/* Database                                                            */
/* ------------------------------------------------------------------ */

const client = new MongoClient(
  `mongodb+srv://${encodeURIComponent(process.env.DB_USER)}:${encodeURIComponent(
    process.env.DB_PASSWORD
  )}@cluster0.pbjsdhn.mongodb.net/`
);



export async function connectToMongoDB() {
  try {
    await client.connect();
    console.log('You successfully connected to MongoDB!');
    return client;
  } catch (err) {
    console.error('MongoDB connection failed:', err);
    process.exit(1); // do not keep running without a database
  }
}

const connectedClient = await connectToMongoDB();
const database = connectedClient.db('wedplandb');
const users = database.collection('user');
const jobs = database.collection('jobs');
const transactions = database.collection('transactions');
const sessions = database.collection('session');

try {
  await transactions.createIndex({ key: 1 }, { unique: true }); // makes webhook handling idempotent
  await transactions.createIndex({ userId: 1, createdAt: -1 });
  await users.createIndex({ stripeSubscriptionId: 1 }, { sparse: true });
  await users.createIndex({ stripeCustomerId: 1 }, { sparse: true });
  await jobs.createIndex({ vendorId: 1, isActive: 1 });
  await jobs.createIndex({ category: 1, price: 1, createdAt: -1 });
} catch (err) {
  console.error('Index creation failed:', err);
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

const HEX24 = /^[a-f\d]{24}$/i;
const isObjectIdString = (v) => typeof v === 'string' && HEX24.test(v);

// Matches _id whether it is stored as an ObjectId or as a plain string.
const userFilter = (id) =>
  isObjectIdString(id) ? { _id: { $in: [new ObjectId(id), id] } } : { _id: id };

// Query/body values must be real strings (blocks ?category[$ne]=x style NoSQL injection).
const str = (v) => (typeof v === 'string' && v.trim() ? v.trim() : undefined);

// Lets async route handlers throw without crashing or hanging the request.
const ah = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function escapeRegex(text) {
  return String(text).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// Newer Stripe API versions moved current_period_end onto the subscription item.
function periodEnd(sub) {
  const ts = sub?.items?.data?.[0]?.current_period_end ?? sub?.current_period_end;
  return ts ? new Date(ts * 1000) : null;
}

const PREMIUM_REQUIRED = {
  code: 'PREMIUM_REQUIRED',
  message: `Free vendors can publish up to ${FREE_LIMIT} active services. Upgrade to Premium to publish more.`,
};

/* ------------------------------------------------------------------ */
/* Auth                                                                */
/* ------------------------------------------------------------------ */

// Validates Better Auth's opaque session token against the shared MongoDB session
// collection. This avoids making an API-server callback to a client-only URL.
async function verifyToken(req, res, next) {
  try {
    const authorization = req.headers.authorization || '';
    const bearerMatch = authorization.match(/^Bearer\s+(.+)$/i);
    let token = bearerMatch?.[1]?.trim();

    // Allow same-origin cookie clients too. Better Auth signs the cookie value;
    // the database token itself remains the unguessable session credential.
    if (!token && req.headers.cookie) {
      const sessionCookie = req.headers.cookie
        .split(';')
        .map((part) => part.trim())
        .find((part) => /(?:__Secure-)?better-auth\.session_token=/.test(part));
      if (sessionCookie) {
        const encodedValue = sessionCookie.slice(sessionCookie.indexOf('=') + 1);
        token = decodeURIComponent(encodedValue).split('.')[0];
      }
    }

    if (!token) {
      return res.status(401).send({ message: 'Authentication required' });
    }

    const session = await sessions.findOne({
      token,
      expiresAt: { $gt: new Date() },
    });
    if (!session) {
      return res.status(401).send({ message: 'Authentication required' });
    }

    const user = await users.findOne(userFilter(String(session.userId)));
    if (!user) {
      return res.status(401).send({ message: 'Authentication required' });
    }
    if (user.blocked === true || user.banned === true) {
      return res.status(403).send({ message: 'Your account has been blocked.' });
    }

    req.user = {
      id: String(session.userId),
      email: user.email,
      name: user.name,
      role: user.role || 'customer',
    };
    next();
  } catch (err) {
    console.error('Session verification failed:', err);
    res.status(500).send({ message: 'Session verification failed' });
  }
}

const verifyCustomer = (req, res, next) =>
  req.user?.role === 'customer'
    ? next()
    : res.status(403).send({ message: 'Forbidden' });

const verifyVendor = (req, res, next) =>
  req.user?.role === 'vendor'
    ? next()
    : res.status(403).send({ message: 'Forbidden' });

const verifyAdmin = (req, res, next) =>
  req.user?.role === 'admin'
    ? next()
    : res.status(403).send({ message: 'Forbidden' });

const vendorOnly = [verifyToken, verifyVendor];
const adminOnly = [verifyToken, verifyAdmin];

/* ------------------------------------------------------------------ */
/* Free-plan limit                                                     */
/* ------------------------------------------------------------------ */

// NOTE: count-then-insert can be raced by two simultaneous requests. For a hard
// guarantee, wrap in a transaction or add a per-vendor lock.
async function canActivateService(vendorId) {
  const vendor = await users.findOne(userFilter(vendorId), { projection: { premium: 1 } });
  if (vendor?.premium) return true;
  const activeCount = await jobs.countDocuments({ vendorId, isActive: true });
  return activeCount < FREE_LIMIT;
}

// Policy when Premium ends: keep the oldest FREE_LIMIT services active, deactivate the rest.
async function enforceFreeLimit(vendorId) {
  const active = await jobs
    .find({ vendorId, isActive: true })
    .sort({ createdAt: 1 })
    .project({ _id: 1 })
    .toArray();
  const extra = active.slice(FREE_LIMIT).map((j) => j._id);
  if (extra.length) {
    await jobs.updateMany(
      { _id: { $in: extra } },
      { $set: { isActive: false, deactivatedReason: 'premium_ended' } }
    );
  }
}

/* ------------------------------------------------------------------ */
/* Middleware                                                          */
/* ------------------------------------------------------------------ */

app.use(cors({ origin: CLIENT_URL, credentials: true }));

app.use(express.json());

/* ------------------------------------------------------------------ */
/* Stripe webhook (events are verified through the Stripe API)         */
/* ------------------------------------------------------------------ */
/*
 * The request is treated only as a notification. Nothing in its body is trusted:
 *   1. The event is fetched from Stripe's API with our secret API key, so a forged
 *      or unknown event id is rejected.
 *   2. The object it refers to (session / subscription / invoice) is fetched again,
 *      so we always act on Stripe's CURRENT state. Replaying an old event can only
 *      re-sync the truth, never restore stale data.
 */

const ACTIVE_STATUSES = ['active', 'trialing'];

// First payment: record the transaction and activate Premium.
async function handleCheckoutCompleted(sessionId, { verifiedByWebhook = true } = {}) {
  const s = await stripe.checkout.sessions.retrieve(sessionId);
  if (s.mode !== 'subscription' || s.status !== 'complete' || s.payment_status !== 'paid') return;

  const userId = s.metadata?.userId;
  if (!isObjectIdString(userId)) return;

  const sub = await stripe.subscriptions.retrieve(s.subscription);

  await transactions.updateOne(
    { key: `session:${s.id}` },
    {
      $set: {
        sessionId: s.id,
        userId,
        email: s.customer_details?.email || null,
        plan: PLAN_NAME,
        amount: (s.amount_total ?? 0) / 100,
        currency: s.currency,
        status: 'completed',
        verifiedByWebhook,
        verifiedByStripeApi: true,
        customerId: typeof s.customer === 'string' ? s.customer : null,
        subscriptionId: typeof s.subscription === 'string' ? s.subscription : null,
        paidAt: new Date(),
      },
      $setOnInsert: { key: `session:${s.id}`, createdAt: new Date() },
    },
    { upsert: true }
  );

  const active = ACTIVE_STATUSES.includes(sub.status);
  await users.updateOne(userFilter(userId), {
    $set: {
      premium: active,
      stripeCustomerId: s.customer,
      stripeSubscriptionId: s.subscription,
      subscriptionStatus: sub.status,
      cancelAtPeriodEnd: sub.cancel_at_period_end,
      currentPeriodEnd: periodEnd(sub),
    },
  });
  if (!active) await enforceFreeLimit(userId);
}

// Renewals, cancellations, expiry and unpaid subscriptions.
async function syncSubscription(subscriptionId) {
  const sub = await stripe.subscriptions.retrieve(subscriptionId);
  const user = await users.findOne({ stripeSubscriptionId: sub.id });
  if (!user) return; // not ours, or checkout.session.completed hasn't been processed yet

  const active = ACTIVE_STATUSES.includes(sub.status);
  await users.updateOne(
    { _id: user._id },
    {
      $set: {
        premium: active,
        subscriptionStatus: sub.status,
        cancelAtPeriodEnd: sub.cancel_at_period_end,
        currentPeriodEnd: periodEnd(sub),
      },
    }
  );
  if (!active) await enforceFreeLimit(String(user._id));
}

// Recurring payments after the first one.
async function handleInvoice(invoiceId, eventType) {
  const invoice = await stripe.invoices.retrieve(invoiceId);
  if (invoice.billing_reason === 'subscription_create') return; // handled by the checkout event

  const user = await users.findOne({ stripeCustomerId: invoice.customer });
  if (!user) return;

  const paid = invoice.status === 'paid';
  if (!paid && eventType !== 'invoice.payment_failed') return;

  await transactions.updateOne(
    { key: `invoice:${invoice.id}` },
    {
      $set: {
        status: paid ? 'completed' : 'failed',
        amount: (paid ? invoice.amount_paid : invoice.amount_due) / 100,
        ...(paid ? { paidAt: new Date() } : {}),
      },
      $setOnInsert: {
        key: `invoice:${invoice.id}`,
        invoiceId: invoice.id,
        userId: String(user._id),
        plan: PLAN_NAME,
        currency: invoice.currency,
        verifiedByWebhook: true,
        customerId: invoice.customer,
        createdAt: new Date(invoice.created * 1000),
      },
    },
    { upsert: true }
  );
}

app.post('/webhooks/stripe', async (req, res) => {
  if (!stripe) return res.status(503).send('Stripe is not configured');

  const eventId = req.body?.id;
  if (typeof eventId !== 'string' || !/^evt_[A-Za-z0-9_]+$/.test(eventId)) {
    return res.status(400).send('Invalid event');
  }

  try {
    let event;
    try {
      event = await stripe.events.retrieve(eventId);
    } catch (err) {
      if (err?.code === 'resource_missing') return res.status(400).send('Unknown event');
      throw err; // temporary Stripe/network problem: let Stripe retry
    }

    const objectId = event.data?.object?.id;
    switch (event.type) {
      case 'checkout.session.completed':
        await handleCheckoutCompleted(objectId);
        break;
      case 'customer.subscription.updated':
      case 'customer.subscription.deleted':
        await syncSubscription(objectId);
        break;
      case 'invoice.paid':
      case 'invoice.payment_failed':
        await handleInvoice(objectId, event.type);
        break;
    }

    res.send({ received: true });
  } catch (err) {
    console.error('Webhook handler failed:', err);
    res.status(500).send(); // Stripe will retry
  }
});

/* ------------------------------------------------------------------ */
/* Basic routes                                                        */
/* ------------------------------------------------------------------ */

app.get('/', (req, res) => {
  res.send('wedplan is running');
});

// Admin only: this lists every user.
app.get(
  '/users',
  adminOnly,
  ah(async (req, res) => {
    const result = await users.find({}).toArray();
    res.send(result);
  })
);

// User records are restricted to authenticated admins.
app.get(
  '/users/:id/premium',
  adminOnly,
  ah(async (req, res) => {
    const { id } = req.params;
    if (!isObjectIdString(id)) return res.status(400).send({ message: 'Invalid user id' });
    const user = await users.findOne(userFilter(id), { projection: { premium: 1 } });
    if (!user) return res.status(404).send({ message: 'User not found' });
    res.send({ _id: user._id, premium: Boolean(user.premium) });
  })
);

/* ------------------------------------------------------------------ */
/* Services (jobs)                                                     */
/* ------------------------------------------------------------------ */

// Public listing: only approved and active services.
app.get(
  '/jobs',
  ah(async (req, res) => {
    const { minPrice, maxPrice, page, limit } = req.query;
    const category = str(req.query.category);
    const location = str(req.query.location);
    const search = str(req.query.search);
    const vendorId = str(req.query.vendorId);
    const sort = str(req.query.sort);

    const query = { status: 'approved', isActive: true };

    if (category) query.category = category;
    if (location) query.location = { $regex: escapeRegex(location), $options: 'i' };

    if (search) {
      const regex = { $regex: escapeRegex(search), $options: 'i' };
      query.$or = [{ name: regex }, { description: regex }];
    }

    const price = {};
    if (str(minPrice) && !isNaN(minPrice)) price.$gte = Number(minPrice);
    if (str(maxPrice) && !isNaN(maxPrice)) price.$lte = Number(maxPrice);
    if (Object.keys(price).length) query.price = price;

    if (vendorId) query.vendorId = vendorId;

    const sortOptions = {
      price_asc: { price: 1 },
      price_desc: { price: -1 },
      newest: { createdAt: -1 },
      oldest: { createdAt: 1 },
    };
    const sortBy = sortOptions[sort] || sortOptions.newest;

    const pageNum = Math.max(parseInt(page) || 1, 1);
    const limitNum = Math.min(Math.max(parseInt(limit) || 12, 1), 100);

    const [result, total] = await Promise.all([
      jobs
        .find(query)
        .sort(sortBy)
        .skip((pageNum - 1) * limitNum)
        .limit(limitNum)
        .toArray(),
      jobs.countDocuments(query),
    ]);

    res.send({ total, page: pageNum, totalPages: Math.ceil(total / limitNum), result });
  })
);

// The logged-in vendor's own services (any status).
app.get(
  '/jobs/mine',
  vendorOnly,
  ah(async (req, res) => {
    const result = await jobs.find({ vendorId: req.user.id }).sort({ createdAt: -1 }).toArray();
    res.send(result);
  })
);

// Validates and whitelists service fields from a request body.
function readJobFields(body = {}, { partial }) {
  const data = {};
  const errors = [];

  for (const field of ['name', 'category', 'location']) {
    if (!partial || body[field] !== undefined) {
      const v = str(body[field]);
      if (v) data[field] = v;
      else errors.push(`${field} is required`);
    }
  }

  if (!partial || body.price !== undefined) {
    const price = Number(body.price);
    if (body.price !== '' && body.price !== null && Number.isFinite(price) && price >= 0) {
      data.price = price;
    } else {
      errors.push('price must be a number of 0 or more');
    }
  }

  if (body.description !== undefined) {
    if (typeof body.description === 'string') data.description = body.description.trim();
    else errors.push('description must be text');
  }

  if (body.images !== undefined) {
    if (Array.isArray(body.images) && body.images.every((i) => typeof i === 'string')) {
      data.images = body.images;
    } else {
      errors.push('images must be an array of URLs');
    }
  }

  if (body.isActive !== undefined) {
    if (typeof body.isActive === 'boolean') data.isActive = body.isActive;
    else errors.push('isActive must be true or false');
  }

  return { data, errors };
}

// Create a service. Vendor identity always comes from the session, never the body.
app.post(
  '/jobs',
  vendorOnly,
  ah(async (req, res) => {
    const { data, errors } = readJobFields(req.body, { partial: false });
    if (errors.length) return res.status(400).send({ message: errors.join(', ') });

    const isActive = data.isActive !== false;
    if (isActive && !(await canActivateService(req.user.id))) {
      return res.status(403).send(PREMIUM_REQUIRED);
    }

    const doc = {
      ...data,
      images: data.images ?? [],
      isActive,
      status: 'pending', // an admin approves it before it appears publicly
      vendorId: req.user.id,
      vendorEmail: req.user.email,
      vendorName: req.user.name,
      createdAt: new Date().toISOString(),
    };
    const result = await jobs.insertOne(doc);
    res.status(201).send(result);
  })
);

// Update a service (owner or admin). Re-activating one is subject to the Free limit.
app.patch(
  '/jobs/:id',
  verifyToken,
  ah(async (req, res) => {
    const { id } = req.params;
    if (!isObjectIdString(id)) return res.status(400).send({ message: 'Invalid service id' });

    const job = await jobs.findOne({ _id: new ObjectId(id) });
    if (!job) return res.status(404).send({ message: 'Service not found' });

    const isAdmin = req.user.role === 'admin';
    const isOwner = req.user.role === 'vendor' && job.vendorId === req.user.id;
    if (!isAdmin && !isOwner) return res.status(403).send({ message: 'Forbidden' });

    const { data, errors } = readJobFields(req.body, { partial: true });
    if (errors.length) return res.status(400).send({ message: errors.join(', ') });

    // Only admins can approve or reject.
    if (isAdmin && ['pending', 'approved', 'rejected'].includes(req.body?.status)) {
      data.status = req.body.status;
    }
    if (!Object.keys(data).length) return res.status(400).send({ message: 'Nothing to update' });

    if (data.isActive === true && !job.isActive && !(await canActivateService(job.vendorId))) {
      return res.status(403).send(PREMIUM_REQUIRED);
    }

    const result = await jobs.updateOne({ _id: job._id }, { $set: data });
    res.send(result);
  })
);

// Delete a service (owner or admin).
app.delete(
  '/jobs/:id',
  verifyToken,
  ah(async (req, res) => {
    const { id } = req.params;
    if (!isObjectIdString(id)) return res.status(400).send({ message: 'Invalid service id' });

    const job = await jobs.findOne({ _id: new ObjectId(id) });
    if (!job) return res.status(404).send({ message: 'Service not found' });

    const isAdmin = req.user.role === 'admin';
    const isOwner = req.user.role === 'vendor' && job.vendorId === req.user.id;
    if (!isAdmin && !isOwner) return res.status(403).send({ message: 'Forbidden' });

    const result = await jobs.deleteOne({ _id: job._id });
    res.send(result);
  })
);

/* ------------------------------------------------------------------ */
/* Payments & subscription                                             */
/* ------------------------------------------------------------------ */

// Creates a Stripe Checkout Session for the LOGGED-IN vendor only.
app.post(
  '/payments/create-checkout-session',
  vendorOnly,
  ah(async (req, res) => {
    if (!stripe) {
      return res.status(503).send({
        setupRequired: true,
        error: 'Online payments are not available right now. Please try again later.',
      });
    }

    const user = await users.findOne(userFilter(req.user.id));
    if (!user) return res.status(404).send({ message: 'User not found' });
    if (user.premium) return res.status(409).send({ message: 'You already have Premium.' });

    const session = await stripe.checkout.sessions.create({
      mode: 'subscription',
      // Uses STRIPE_PREMIUM_PRICE_ID if you set one; otherwise builds the $29/month price inline.
      line_items: [
        process.env.STRIPE_PREMIUM_PRICE_ID
          ? { price: process.env.STRIPE_PREMIUM_PRICE_ID, quantity: 1 }
          : {
              price_data: {
                currency: 'usd',
                unit_amount: PREMIUM_PRICE_CENTS,
                recurring: { interval: 'month' },
                product_data: { name: 'WedPlan Premium' },
              },
              quantity: 1,
            },
      ],
      ...(user.stripeCustomerId
        ? { customer: user.stripeCustomerId }
        : { customer_email: user.email }),
      client_reference_id: req.user.id,
      metadata: { userId: req.user.id },
      subscription_data: { metadata: { userId: req.user.id } },
      success_url: `${CLIENT_URL}${SUCCESS_PATH}?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${CLIENT_URL}${CANCEL_PATH}`,
    });

    res.send({ url: session.url });
  })
);

// Verify the checkout with Stripe and reconcile a paid session if the webhook
// has not recorded it yet. Only the authenticated vendor who owns the session
// can request this status.
app.get(
  '/payments/status/:sessionId',
  vendorOnly,
  ah(async (req, res) => {
    if (!stripe) return res.status(503).send({ message: 'Payments are not available right now.' });

    let session;
    try {
      session = await stripe.checkout.sessions.retrieve(req.params.sessionId);
    } catch {
      return res.status(404).send({ message: 'Checkout session not found' });
    }

    // A vendor may only look at their own checkout sessions.
    if (
      session.metadata?.userId !== req.user.id &&
      session.client_reference_id !== req.user.id
    ) {
      return res.status(404).send({ message: 'Checkout session not found' });
    }

    let [tx, user] = await Promise.all([
      transactions.findOne({ key: `session:${session.id}` }),
      users.findOne(userFilter(req.user.id), { projection: { premium: 1 } }),
    ]);

    if (
      session.mode === 'subscription' &&
      session.status === 'complete' &&
      session.payment_status === 'paid' &&
      (!tx || tx.status !== 'completed' || !user?.premium)
    ) {
      await handleCheckoutCompleted(session.id, { verifiedByWebhook: false });
      [tx, user] = await Promise.all([
        transactions.findOne({ key: `session:${session.id}` }),
        users.findOne(userFilter(req.user.id), { projection: { premium: 1 } }),
      ]);
    }

    let status = 'pending';
    if (tx) status = tx.status;
    else if (session.status === 'expired') status = 'expired';

    res.send({
      sessionId: session.id,
      status,
      verifiedByWebhook: Boolean(tx?.verifiedByWebhook),
      verifiedByStripeApi: Boolean(tx?.verifiedByStripeApi),
      isPremiumActive: Boolean(user?.premium),
      plan: PLAN_NAME,
      amount: tx?.amount ?? (session.amount_total ?? 0) / 100,
      paidAt: tx?.paidAt ?? null,
      createdAt: tx?.createdAt ?? new Date(session.created * 1000),
    });
  })
);

// Subscription summary for the vendor billing page.
app.get(
  '/subscription',
  vendorOnly,
  ah(async (req, res) => {
    const [user, activeServicesCount, txs] = await Promise.all([
      users.findOne(userFilter(req.user.id)),
      jobs.countDocuments({ vendorId: req.user.id, isActive: true }),
      transactions.find({ userId: req.user.id }).sort({ createdAt: -1 }).limit(50).toArray(),
    ]);
    if (!user) return res.status(404).send({ message: 'User not found' });

    res.send({
      isPremium: Boolean(user.premium),
      activeServicesCount,
      freeLimit: FREE_LIMIT,
      stripeConfigured: stripeConfigured(),
      cancelAtPeriodEnd: Boolean(user.cancelAtPeriodEnd),
      currentPeriodEnd: user.currentPeriodEnd ?? null,
      // Stripe ids are deliberately not sent to the browser.
      transactions: txs.map((t) => ({
        _id: String(t._id),
        plan: t.plan,
        amount: t.amount ?? 0,
        status: t.status,
        paidAt: t.paidAt ?? null,
        createdAt: t.createdAt,
      })),
    });
  })
);

// Cancel at the end of the paid period. Premium is switched off later, by the webhook.
app.post(
  '/subscription/cancel',
  vendorOnly,
  ah(async (req, res) => {
    if (!stripe) return res.status(503).send({ message: 'Payments are not available right now.' });

    const user = await users.findOne(userFilter(req.user.id));
    if (!user?.premium || !user.stripeSubscriptionId) {
      return res.status(400).send({ message: 'You do not have an active subscription.' });
    }

    const sub = await stripe.subscriptions.update(user.stripeSubscriptionId, {
      cancel_at_period_end: true,
    });
    const end = periodEnd(sub);

    // Only display flags here. `premium` itself is changed by the webhook.
    await users.updateOne(
      { _id: user._id },
      { $set: { cancelAtPeriodEnd: true, currentPeriodEnd: end } }
    );

    const when = end
      ? end.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
      : 'the end of the billing period';
    res.send({
      message: `Your subscription is cancelled. Premium stays active until ${when}.`,
      currentPeriodEnd: end,
    });
  })
);

/* ------------------------------------------------------------------ */
/* Error handling & start                                              */
/* ------------------------------------------------------------------ */

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  if (err.type === 'entity.parse.failed') {
    return res.status(400).send({ message: 'Invalid JSON body' });
  }
  console.error(err);
  res.status(500).send({ message: 'Something went wrong' });
});

app.listen(port, () => {
  console.log(`wedplan is running on port ${port}`);
});

export default app;
