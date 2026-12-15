const express = require('express');
const crypto = require('crypto');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;

const SUPER_ADMIN_CODE = process.env.SUPER_ADMIN_CODE || 'MMM88888';
const SESSION_SIGNING_SECRET =
  process.env.SESSION_SIGNING_SECRET || crypto.randomBytes(32).toString('hex');

app.use(cors());
app.use(express.json());

const MS_PER_DAY = 24 * 60 * 60 * 1000;

const SUPPORTED_GATEWAYS = {
  AI_PAY: {
    id: 'AI_PAY',
    label: 'AI Pay (Backend / Initial Mode)',
    liveKeysConfigured: false
  },
  PAYSTACK: {
    id: 'PAYSTACK',
    label: 'Paystack',
    liveKeysConfigured: Boolean(process.env.PAYSTACK_SECRET_KEY)
  },
  PAYU: {
    id: 'PAYU',
    label: 'PayU',
    liveKeysConfigured: Boolean(process.env.PAYU_MERCHANT_KEY)
  },
  FLUTTERWAVE: {
    id: 'FLUTTERWAVE',
    label: 'Flutterwave',
    liveKeysConfigured: Boolean(process.env.FLUTTERWAVE_SECRET_KEY)
  }
};

const MARKETPLACE_REMINDERS = {
  monthlyPlan: {
    priceUsd: 4,
    promoBundlePriceUsd: 5,
    promoAdDays: 5,
    note: 'Monthly Marketplace subscription is $4/month (or $5/month option with 5 days ad promotion).'
  },
  yearlyPlan: {
    standardPriceUsd: 80,
    adBundlePriceUsd: 100,
    includedAdMonths: 3,
    note: 'Yearly Marketplace subscription is $80/year (or $100/year which includes 3 months of promotion).'
  },
  sellerRegistration: {
    requiredFields: ['fullName', 'ofName', 'country', 'targetLocation'],
    worldwideOptionNote: 'Register with your name, "suna na wane" (ofName), country, and target location; Worldwide free/promo option applies as configured.'
  }
};

const state = {
  config: {
    paymentMode: process.env.PAYMENT_MODE || 'backend_first',
    activeGateway: (process.env.ACTIVE_GATEWAY || 'AI_PAY').toUpperCase(),
    coinPriceUsd: 0.02,
    marketplaceMonthlyUsd: 4,
    marketplaceMonthlyWithAdUsd: 5,
    marketplaceYearlyUsd: 80,
    marketplaceYearlyWithAdUsd: 100,
    withdrawalLimitPerNamePerDay: 1,
    reminders: [
      'Marketplace Monthly: $4/month (or $5/month with 5 days ad).',
      'Marketplace Yearly: $80/year (or $100/year with 3 months ad).',
      'Marketplace registrations (register, shopping, shipping): enter your name, "suna na wane" (ofName), country, and target location.',
      'Withdrawals: maximum once (1 time) per day for the same name.'
    ]
  },
  marketplaceSubscriptions: new Map(),
  marketplaceRegistrations: [],
  verifiedCoinBatches: new Map(),
  usedPaymentReferences: new Set(),
  coinSenders: new Map(),
  wallets: new Map(),
  withdrawalsByNameAndDay: new Map(),
  withdrawalRecords: [],
  giftDeliveries: [],
  auditLogs: []
};

function getUtcDayKey(date = new Date()) {
  return date.toISOString().slice(0, 10);
}

function normalizeName(name) {
  return String(name || '').trim().toLowerCase();
}

function getOrCreateWallet(userName) {
  const cleanName = String(userName || '').trim();
  if (!state.wallets.has(cleanName)) {
    state.wallets.set(cleanName, { coins: 0, earningsUsd: 0 });
  }
  return state.wallets.get(cleanName);
}

function createAdminToken() {
  const payload = Buffer.from(
    JSON.stringify({
      role: 'super_admin',
      iat: Date.now(),
      exp: Date.now() + 1000 * 60 * 60 * 6
    })
  ).toString('base64url');

  const sig = crypto
    .createHmac('sha256', SESSION_SIGNING_SECRET)
    .update(payload)
    .digest('base64url');

  return `${payload}.${sig}`;
}

function verifyAdminToken(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
  const parts = token.split('.');
  if (parts.length !== 2) {
    return res.status(401).json({ ok: false, error: 'Unauthorized Super Admin token' });
  }

  const [payload, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SIGNING_SECRET)
    .update(payload)
    .digest('base64url');

  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return res.status(401).json({ ok: false, error: 'Invalid Super Admin signature' });
  }

  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (parsed.role !== 'super_admin' || Date.now() > parsed.exp) {
      return res.status(401).json({ ok: false, error: 'Super Admin session expired' });
    }
    req.admin = parsed;
    return next();
  } catch {
    return res.status(401).json({ ok: false, error: 'Malformed Super Admin token' });
  }
}

function evaluateSubscriptionReminder(sub) {
  const now = Date.now();
  const expiresAtMs = new Date(sub.expiresAt).getTime();
  const daysRemaining = Math.ceil((expiresAtMs - now) / MS_PER_DAY);

  if (daysRemaining <= 0) {
    return {
      status: 'expired',
      daysRemaining: 0,
      message:
        sub.billingCycle === 'yearly'
          ? 'Your yearly Marketplace subscription has completed a full year. Please pay your subscription to renew your plan.'
          : 'Your monthly Marketplace subscription period has ended. Please renew your monthly subscription.'
    };
  }

  if (sub.billingCycle === 'yearly' && daysRemaining <= 30) {
    return {
      status: 'expiring_soon',
      daysRemaining,
      message: `Your yearly Marketplace subscription is completing its year in ${daysRemaining} day(s). Please pay to renew.`
    };
  }

  if (sub.billingCycle === 'monthly' && daysRemaining <= 5) {
    return {
      status: 'expiring_soon',
      daysRemaining,
      message: `Your monthly Marketplace subscription is ending in ${daysRemaining} day(s). Please renew before it expires.`
    };
  }

  return {
    status: 'active',
    daysRemaining,
    message: `Your ${sub.billingCycle} Marketplace subscription is active (${daysRemaining} day(s) left).`
  };
}

app.get('/health', (req, res) => {
  res.json({
    ok: true,
    service: 'klipkart-backend',
    paymentMode: state.config.paymentMode,
    activeGateway: state.config.activeGateway,
    supportedGateways: Object.keys(SUPPORTED_GATEWAYS),
    reminders: state.config.reminders,
    timestamp: new Date().toISOString()
  });
});

app.get('/api/reminders', (req, res) => {
  res.json({
    ok: true,
    reminders: state.config.reminders,
    marketplacePlans: MARKETPLACE_REMINDERS
  });
});

app.post('/api/marketplace/subscribe', (req, res) => {
  const {
    memberName,
    ofName,
    billingCycle = 'monthly',
    daysDuration,
    gateway = state.config.activeGateway
  } = req.body || {};

  const cleanName = String(memberName || '').trim();
  const cleanOfName = String(ofName || '').trim();
  if (!cleanName || !cleanOfName) {
    return res.status(400).json({
      ok: false,
      error: 'memberName and ofName (sunan mutum da suna na wane) are required'
    });
  }

  const cycle = billingCycle === 'yearly' ? 'yearly' : 'monthly';
  const durationDays =
    Number.isFinite(Number(daysDuration)) && Number(daysDuration) > 0
      ? Number(daysDuration)
      : cycle === 'yearly'
        ? 365
        : 30;

  const now = new Date();
  const expiresAt = new Date(now.getTime() + durationDays * MS_PER_DAY);
  const key = `${normalizeName(cleanName)}:${normalizeName(cleanOfName)}`;

  const sub = {
    id: crypto.randomUUID(),
    memberName: cleanName,
    ofName: cleanOfName,
    billingCycle: cycle,
    gatewayUsed: String(gateway || state.config.activeGateway).toUpperCase(),
    paymentMode: state.config.paymentMode,
    startedAt: now.toISOString(),
    expiresAt: expiresAt.toISOString()
  };

  state.marketplaceSubscriptions.set(key, sub);

  return res.json({
    ok: true,
    subscription: sub,
    reminder: evaluateSubscriptionReminder(sub)
  });
});

app.get('/api/marketplace/subscription-status', (req, res) => {
  const { memberName, ofName } = req.query || {};
  const key = `${normalizeName(memberName)}:${normalizeName(ofName)}`;
  const sub = state.marketplaceSubscriptions.get(key);

  if (!sub) {
    return res.status(404).json({
      ok: false,
      error: 'No Marketplace subscription found for that name pair'
    });
  }

  return res.json({
    ok: true,
    subscription: sub,
    reminder: evaluateSubscriptionReminder(sub)
  });
});

app.post('/api/marketplace/register', (req, res) => {
  const {
    role = 'register',
    fullName,
    ofName,
    country,
    targetLocation
  } = req.body || {};

  const cleanFullName = String(fullName || '').trim();
  const cleanOfName = String(ofName || '').trim();
  const cleanCountry = String(country || '').trim();

  if (!cleanFullName || !cleanOfName || !cleanCountry) {
    return res.status(400).json({
      ok: false,
      error: 'fullName, ofName (suna na wane), and country are required for Marketplace registration'
    });
  }

  const allowedRoles = ['register', 'shopping', 'shipping'];
  const normalizedRole = allowedRoles.includes(String(role).toLowerCase())
    ? String(role).toLowerCase()
    : 'register';

  const record = {
    id: crypto.randomUUID(),
    role: normalizedRole,
    fullName: cleanFullName,
    ofName: cleanOfName,
    country: cleanCountry,
    targetLocation: targetLocation ? String(targetLocation).trim() : null,
    registeredAt: new Date().toISOString()
  };

  state.marketplaceRegistrations.unshift(record);

  return res.json({
    ok: true,
    message: `Marketplace ${normalizedRole} registration completed for ${cleanFullName} (of ${cleanOfName})`,
    registration: record,
    totalRegistrations: state.marketplaceRegistrations.length
  });
});

app.post('/api/payments/confirm-coins', (req, res) => {
  const {
    buyerName,
    paymentReference,
    paidAmountUsd,
    coinsAmount,
    paymentConfirmed,
    gateway = state.config.activeGateway
  } = req.body || {};

  const cleanBuyer = String(buyerName || '').trim();
  const cleanRef = String(paymentReference || '').trim();
  const coins = Number(coinsAmount);
  const amountUsd = Number(paidAmountUsd);
  const chosenGateway = String(gateway || state.config.activeGateway).toUpperCase();

  if (!cleanBuyer || !cleanRef) {
    return res.status(400).json({ ok: false, error: 'buyerName and paymentReference are required' });
  }
  if (paymentConfirmed !== true) {
    return res.status(402).json({
      ok: false,
      error: 'Payment not confirmed. Fake or unverified coins are rejected.'
    });
  }
  if (!Number.isFinite(coins) || coins <= 0 || !Number.isFinite(amountUsd) || amountUsd <= 0) {
    return res.status(400).json({ ok: false, error: 'Invalid coin or payment amount' });
  }
  if (state.usedPaymentReferences.has(cleanRef)) {
    return res.status(409).json({ ok: false, error: 'Payment reference already used' });
  }

  state.usedPaymentReferences.add(cleanRef);
  const batchToken = crypto.randomBytes(16).toString('hex');
  const signature = crypto
    .createHmac('sha256', SESSION_SIGNING_SECRET)
    .update(`${cleanBuyer}:${cleanRef}:${coins}:${batchToken}`)
    .digest('hex');

  state.verifiedCoinBatches.set(batchToken, {
    buyerName: cleanBuyer,
    paymentReference: cleanRef,
    gateway: chosenGateway,
    mode: state.config.paymentMode,
    coinsRemaining: coins,
    signature,
    verifiedAt: new Date().toISOString()
  });

  const wallet = getOrCreateWallet(cleanBuyer);
  wallet.coins += coins;

  return res.json({
    ok: true,
    message: 'Payment confirmed in backend-first flow; genuine coins issued',
    gateway: chosenGateway,
    paymentMode: state.config.paymentMode,
    batchToken,
    signature,
    buyerName: cleanBuyer,
    wallet
  });
});

app.post('/api/coins/send', (req, res) => {
  const { senderName, receiverName, coinsAmount, giftName = 'Gift', batchToken, appWebhookUrl } =
    req.body || {};

  const cleanSender = String(senderName || '').trim();
  const cleanReceiver = String(receiverName || '').trim();
  const coins = Number(coinsAmount);

  if (!cleanSender || !cleanReceiver || !Number.isFinite(coins) || coins <= 0) {
    return res.status(400).json({
      ok: false,
      error: 'senderName, receiverName, and positive coinsAmount are required'
    });
  }

  const batch = batchToken ? state.verifiedCoinBatches.get(batchToken) : null;
  if (!batch || batch.coinsRemaining < coins) {
    return res.status(403).json({
      ok: false,
      error: 'Rejected: Fake, unverified, or insufficient genuine coins'
    });
  }

  batch.coinsRemaining -= coins;

  const senderWallet = getOrCreateWallet(cleanSender);
  senderWallet.coins = Math.max(0, senderWallet.coins - coins);

  const receiverWallet = getOrCreateWallet(cleanReceiver);
  receiverWallet.coins += coins;
  receiverWallet.earningsUsd = Number(
    (receiverWallet.earningsUsd + coins * state.config.coinPriceUsd).toFixed(2)
  );

  const prevSender = state.coinSenders.get(cleanSender) || {
    senderName: cleanSender,
    totalCoinsSent: 0,
    txCount: 0
  };
  prevSender.totalCoinsSent += coins;
  prevSender.txCount += 1;
  prevSender.lastSentAt = new Date().toISOString();
  state.coinSenders.set(cleanSender, prevSender);

  const delivery = {
    id: crypto.randomUUID(),
    senderName: cleanSender,
    receiverName: cleanReceiver,
    giftName,
    coinsSent: coins,
    receiverNotification: `${cleanSender} sent you ${coins} coins (${giftName})`,
    railwaySource: process.env.RAILWAY_STATIC_URL || `http://localhost:${PORT}`,
    appWebhookUrl: appWebhookUrl || null,
    deliveredAt: new Date().toISOString()
  };
  state.giftDeliveries.unshift(delivery);

  return res.json({
    ok: true,
    message: 'Verified coins delivered; app notified',
    delivery,
    stats: {
      totalUniqueCoinSenders: state.coinSenders.size,
      coinSenders: Array.from(state.coinSenders.values())
    },
    senderWallet,
    receiverWallet
  });
});

app.post('/api/withdrawals/request', (req, res) => {
  const { userName, amountUsd } = req.body || {};
  const cleanName = String(userName || '').trim();
  const amount = Number(amountUsd);

  if (!cleanName || !Number.isFinite(amount) || amount <= 0) {
    return res.status(400).json({
      ok: false,
      error: 'userName and positive amountUsd are required'
    });
  }

  const dayKey = getUtcDayKey();
  const rateKey = `${normalizeName(cleanName)}:${dayKey}`;
  const usedToday = state.withdrawalsByNameAndDay.get(rateKey) || 0;

  if (usedToday >= state.config.withdrawalLimitPerNamePerDay) {
    return res.status(429).json({
      ok: false,
      error: `Withdrawal denied: "${cleanName}" has already withdrawn today. Only 1 withdrawal per name per day is allowed.`
    });
  }

  const wallet = getOrCreateWallet(cleanName);
  if (wallet.earningsUsd < amount) {
    return res.status(400).json({
      ok: false,
      error: 'Insufficient withdrawable balance'
    });
  }

  wallet.earningsUsd = Number((wallet.earningsUsd - amount).toFixed(2));
  state.withdrawalsByNameAndDay.set(rateKey, usedToday + 1);

  const record = {
    id: crypto.randomUUID(),
    userName: cleanName,
    amountUsd: amount,
    day: dayKey,
    withdrawnAt: new Date().toISOString()
  };
  state.withdrawalRecords.unshift(record);

  const uniqueWithdrawers = Array.from(
    new Set(state.withdrawalRecords.map((r) => normalizeName(r.userName)))
  );

  return res.json({
    ok: true,
    withdrawal: record,
    summary: {
      totalWithdrawalsCount: state.withdrawalRecords.length,
      uniqueWithdrawersCount: uniqueWithdrawers.length,
      withdrawers: state.withdrawalRecords.map((r) => ({
        userName: r.userName,
        amountUsd: r.amountUsd,
        withdrawnAt: r.withdrawnAt
      }))
    },
    wallet
  });
});

app.post('/api/super-admin/unlock', (req, res) => {
  const { code } = req.body || {};
  if (typeof code !== 'string' || code.trim() !== SUPER_ADMIN_CODE) {
    state.auditLogs.unshift({
      id: crypto.randomUUID(),
      type: 'FAILED_SUPER_ADMIN_UNLOCK',
      at: new Date().toISOString()
    });
    return res.status(403).json({ ok: false, error: 'Invalid Super Admin code' });
  }

  const adminToken = createAdminToken();
  state.auditLogs.unshift({
    id: crypto.randomUUID(),
    type: 'UNLOCKED_SUPER_ADMIN',
    at: new Date().toISOString()
  });

  return res.json({
    ok: true,
    message: 'Super Admin backend unlocked',
    adminToken
  });
});

app.post('/api/super-admin/gateway', verifyAdminToken, (req, res) => {
  const { activeGateway, paymentMode } = req.body || {};
  const upperGateway = activeGateway ? String(activeGateway).trim().toUpperCase() : null;

  if (upperGateway && SUPPORTED_GATEWAYS[upperGateway]) {
    state.config.activeGateway = upperGateway;
  } else if (upperGateway) {
    return res.status(400).json({
      ok: false,
      error: `Unsupported gateway "${upperGateway}". Supported: ${Object.keys(SUPPORTED_GATEWAYS).join(', ')}`
    });
  }

  if (paymentMode === 'backend_first' || paymentMode === 'live_card_keys') {
    state.config.paymentMode = paymentMode;
  }

  state.auditLogs.unshift({
    id: crypto.randomUUID(),
    type: 'UPDATED_PAYMENT_GATEWAY',
    activeGateway: state.config.activeGateway,
    paymentMode: state.config.paymentMode,
    at: new Date().toISOString()
  });

  return res.json({
    ok: true,
    activeGateway: state.config.activeGateway,
    paymentMode: state.config.paymentMode,
    gateways: SUPPORTED_GATEWAYS
  });
});

app.listen(PORT, () => {
  console.log(
    `KlipKart backend running on port ${PORT} | mode=${state.config.paymentMode} | gateway=${state.config.activeGateway}`
  );
});
