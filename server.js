require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const multer = require('multer');
const fs = require('fs');
const crypto = require('crypto');
const { ImapFlow } = require('imapflow');
const mongoose = require('mongoose');

const {
  MerchantModel,
  VirtualAccountModel,
  LedgerTransactionModel,
  AuditLogModel,
  OrderModel,
  connectMongo,
} = require('./services/mongo');
const multiCluster = require('./services/multiCluster');

const app = express();
const PORT = process.env.PORT || 3000;
const MASTER_KEY = process.env.MASTER_KEY;
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET;

if (!MASTER_KEY) {
  console.warn('[Security] MASTER_KEY is not set. All protected endpoints will be open.');
}

// ==============================================================
// Middleware
// ==============================================================
app.use(cors());
// Capture raw body for HMAC webhook verification
app.use('/api/webhooks/upi', express.json({ verify: (req, res, buf) => { req.rawBody = buf.toString('utf8'); } }));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });
app.use('/uploads', express.static(uploadDir));

// Capture client IP
app.use((req, res, next) => {
  req.ip = req.ip || req.socket.remoteAddress || 'unknown';
  next();
});

// --- Rate limiting (simple in-memory) ---
const rateLimitMap = new Map();
function rateLimit(req, res, next) {
  const now = Date.now();
  const windowMs = parseInt(process.env.RATE_LIMIT_WINDOW_MS || '60000', 10);
  const max = parseInt(process.env.RATE_LIMIT_MAX_REQUESTS || '60', 10);
  const key = `${req.ip}:${req.path}`;
  const entry = rateLimitMap.get(key) || { count: 0, reset: now + windowMs };
  if (now > entry.reset) {
    entry.count = 1;
    entry.reset = now + windowMs;
  } else {
    entry.count += 1;
  }
  rateLimitMap.set(key, entry);
  if (entry.count > max) {
    return res.status(429).json({ success: false, error: 'Too many requests. Please slow down.' });
  }
  next();
}
app.use(rateLimit);

// --- Master Key auth middleware ---
function requireMasterKey(req, res, next) {
  const key = req.headers['x-master-key'];
  if (!MASTER_KEY || key !== MASTER_KEY) {
    return res.status(401).json({ success: false, error: 'Invalid or missing master key' });
  }
  next();
}

// --- Audit log helper ---
async function auditLog({ merchantId, action, details, ipAddress, status }) {
  try {
    await AuditLogModel.create({
      merchantId,
      action,
      details,
      ipAddress: ipAddress || 'unknown',
      status,
    });
  } catch (e) {
    console.error('[AuditLog] failed:', e.message);
  }
}

// --- HMAC verification for webhooks ---
function verifyWebhookSignature(rawBody, signature, secret) {
  if (!signature || !secret) return false;
  const hmac = crypto.createHmac('sha256', secret);
  const digest = hmac.update(rawBody).digest('hex');
  return crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(digest));
}

// ==============================================================
// Connect MongoDB
// ==============================================================
connectMongo(process.env.MONGODB_URI);

// ==============================================================
// 1. AUTHENTICATION (Master Key)
// ==============================================================

app.post('/api/auth/login', (req, res) => {
  const { password } = req.body;
  if (!MASTER_KEY || password !== MASTER_KEY) {
    return res.status(401).json({ success: false, error: 'Invalid password' });
  }
  res.json({
    success: true,
    message: 'Access granted',
    data: { isAdmin: true },
  });
});

// ==============================================================
// 2. ORDER ENDPOINTS (Master Key)
// ==============================================================

// Create order
app.post('/api/orders', requireMasterKey, async (req, res) => {
  try {
    const {
      order_id,
      amount,
      currency = 'INR',
      customer_name = 'Customer',
      customer_email = '',
      note = '',
    } = req.body;

    if (!order_id || !amount) {
      return res.status(400).json({ success: false, error: 'order_id and amount are required' });
    }

    // Idempotency: same order_id returns existing order
    const existing = await OrderModel.findOne({ orderId: order_id }).lean();
    if (existing) {
      return res.json({
        success: true,
        data: {
          _id: existing._id,
          order_id: existing.orderId,
          merchant_id: existing.merchantId,
          amount: existing.amount,
          currency: existing.currency || 'INR',
          status: existing.status,
          created_at: existing.createdAt,
        },
      });
    }

    const order = await OrderModel.create({
      orderId: order_id,
      merchantId: 'master',
      amount: Number(amount),
      currency,
      customerName: customer_name,
      customerEmail: customer_email,
      note,
      status: 'PENDENT',
    });

    await auditLog({
      merchantId: 'master',
      action: 'order_created',
      details: { order_id, amount, currency },
      ipAddress: req.ip,
      status: 'success',
    });

    res.status(201).json({
      success: true,
      data: {
        _id: order._id,
        order_id: order.orderId,
        merchant_id: order.merchantId,
        amount: order.amount,
        currency: order.currency,
        status: order.status,
        created_at: order.createdAt,
      },
    });
  } catch (err) {
    console.error('[CreateOrder] error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to create order' });
  }
});

// Get order by ID
app.get('/api/orders/:order_id', requireMasterKey, async (req, res) => {
  try {
    const order = await OrderModel.findOne({ orderId: req.params.order_id }).lean();
    if (!order) {
      return res.status(404).json({ success: false, error: 'Order not found' });
    }
    res.json({
      success: true,
      data: {
        _id: order._id,
        order_id: order.orderId,
        merchant_id: order.merchantId,
        amount: order.amount,
        currency: order.currency || 'INR',
        status: order.status,
        customer_name: order.customerName,
        customer_email: order.customerEmail,
        note: order.note,
        payment_details: order.paymentDetails,
        verified_at: order.verifiedAt,
        created_at: order.createdAt,
      },
    });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Failed to fetch order' });
  }
});

// List all orders
app.get('/api/orders', requireMasterKey, async (req, res) => {
  try {
    const { status, page = 1, limit = 50 } = req.query;
    const filter = {};
    if (status) filter.status = status;

    const skip = (parseInt(page, 10) - 1) * parseInt(limit, 10);
    const orders = await OrderModel.find(filter)
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(parseInt(limit, 10))
      .lean();

    const total = await OrderModel.countDocuments(filter);

    res.json({
      success: true,
      data: orders.map((o) => ({
        _id: o._id,
        order_id: o.orderId,
        merchant_id: o.merchantId,
        amount: o.amount,
        currency: o.currency || 'INR',
        status: o.status,
        customer_name: o.customerName,
        created_at: o.createdAt,
      })),
      pagination: { page: parseInt(page, 10), limit: parseInt(limit, 10), total },
    });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Failed to list orders' });
  }
});

// ==============================================================
// 3. WEBHOOK — UPI / Bank Callback (no auth, HMAC optional)
// ==============================================================

app.post('/api/webhooks/upi', async (req, res) => {
  try {
    const rawBody = req.rawBody || JSON.stringify(req.body);
    const signature = req.headers['x-signature'] || req.headers['x-webhook-signature'];

    // HMAC verification (optional if WEBHOOK_SECRET not set, enforced if set)
    if (WEBHOOK_SECRET) {
      if (!verifyWebhookSignature(rawBody, signature, WEBHOOK_SECRET)) {
        await auditLog({
          merchantId: null,
          action: 'webhook_rejected',
          details: { reason: 'invalid_hmac' },
          ipAddress: req.ip,
          status: 'blocked',
        });
        return res.status(401).json({ success: false, error: 'Invalid or missing signature' });
      }
    }

    const {
      order_id,
      utr,
      amount,
      sender,
      txn_id,
      raw_text,
      timestamp,
    } = req.body;

    if (!order_id || !utr) {
      await auditLog({
        merchantId: null,
        action: 'webhook_rejected',
        details: { reason: 'missing_order_id_or_utr' },
        ipAddress: req.ip,
        status: 'blocked',
      });
      return res.status(400).json({ success: false, error: 'order_id and utr are required' });
    }

    const session = await mongoose.startSession();
    session.startTransaction();

    try {
      const order = await OrderModel.findOne({ orderId: order_id }).session(session);

      // Already PAID → ignore, return 200 OK
      if (order && order.status === 'PAID') {
        await session.commitTransaction();
        await auditLog({
          merchantId: order.merchantId,
          action: 'webhook_ignored',
          details: { reason: 'already_paid', order_id, utr },
          ipAddress: req.ip,
          status: 'success',
        });
        return res.status(200).json({ success: true, message: 'Order already processed' });
      }

      // Idempotency: same UTR used on a different order → 409 Conflict
      if (utr) {
        const existingByUtr = await OrderModel.findOne({
          'paymentDetails.utr': utr,
        }).session(session);
        if (existingByUtr && existingByUtr.orderId !== order_id) {
          await session.abortTransaction();
          await auditLog({
            merchantId: null,
            action: 'webhook_rejected',
            details: { reason: 'duplicate_utr', utr, order_id },
            ipAddress: req.ip,
            status: 'blocked',
          });
          return res.status(409).json({
            success: false,
            error: 'UTR already used on another order',
          });
        }
      }

      // Amount/currency validation against pending order
      const receivedAmount = Number(amount);
      if (order && receivedAmount && order.amount !== receivedAmount) {
        // Wrong amount → route to manual review instead of auto-PAID
        order.status = 'MANUAL_REVIEW';
        order.paymentDetails = {
          amount: receivedAmount,
          sender,
          utr,
          txnId: txn_id,
          rawText: raw_text,
          timestamp: timestamp ? new Date(timestamp) : new Date(),
        };
        await order.save({ session });
        await session.commitTransaction();

        await auditLog({
          merchantId: order.merchantId,
          action: 'webhook_amount_mismatch',
          details: { order_id, expected: order.amount, received: receivedAmount, utr },
          ipAddress: req.ip,
          status: 'flagged',
        });
        return res.status(200).json({
          success: true,
          message: 'Amount mismatch — queued for manual review',
          status: 'MANUAL_REVIEW',
        });
      }

      if (!order) {
        // No matching order → create as MANUAL_REVIEW for safety
        const newOrder = await OrderModel.create(
          [
            {
              orderId: order_id,
              merchantId: 'master',
              amount: receivedAmount || 0,
              currency: 'INR',
              customerName: 'Unknown',
              note: 'Webhook-created order',
              status: 'MANUAL_REVIEW',
              paymentDetails: {
                amount: receivedAmount,
                sender,
                utr,
                txnId: txn_id,
                rawText: raw_text,
                timestamp: timestamp ? new Date(timestamp) : new Date(),
              },
            },
          ],
          { session }
        );
        await session.commitTransaction();
        await auditLog({
          merchantId: 'master',
          action: 'webhook_unknown_order',
          details: { order_id, utr, amount: receivedAmount },
          ipAddress: req.ip,
          status: 'flagged',
        });
        return res.status(200).json({
          success: true,
          message: 'Unknown order — queued for manual review',
          status: 'MANUAL_REVIEW',
          data: { order_id: newOrder[0].orderId },
        });
      }

      // Verified payment → atomic: PAID + ledger credit + increment virtual account
      order.status = 'PAID';
      order.verifiedAt = new Date();
      order.paymentDetails = {
        amount: receivedAmount || order.amount,
        sender,
        utr,
        txnId: txn_id,
        rawText: raw_text,
        timestamp: timestamp ? new Date(timestamp) : new Date(),
      };
      await order.save({ session });

      const creditAmount = receivedAmount || order.amount;

      // Insert ledger transaction
      await LedgerTransactionModel.create(
        [
          {
            merchantId: order.merchantId,
            type: 'credit',
            amount: creditAmount,
            referenceId: order.orderId,
            description: `Payment verified for order ${order.orderId}`,
            status: 'completed',
          },
        ],
        { session }
      );

      // Increment virtual account balance (atomic upsert)
      await VirtualAccountModel.findOneAndUpdate(
        { merchantId: order.merchantId },
        { $inc: { balance: creditAmount }, $setOnInsert: { currency: 'INR', status: 'active' } },
        { upsert: true, new: true, session }
      );

      await session.commitTransaction();

      await auditLog({
        merchantId: order.merchantId,
        action: 'payment_verified',
        details: { order_id, utr, amount: creditAmount },
        ipAddress: req.ip,
        status: 'success',
      });

      return res.status(200).json({
        success: true,
        message: 'Payment verified and ledger credited',
        data: {
          order_id: order.orderId,
          status: order.status,
          amount: creditAmount,
          ledger_balance: creditAmount,
        },
      });
    } catch (txErr) {
      await session.abortTransaction();
      throw txErr;
    } finally {
      session.endSession();
    }
  } catch (err) {
    console.error('[WebhookUPI] error:', err.message);
    res.status(500).json({ success: false, error: 'Webhook processing failed' });
  }
});

// ==============================================================
// 4. ADMIN ENDPOINTS (Master Key)
// ==============================================================

// Review queue
app.get('/api/admin/review-queue', requireMasterKey, async (req, res) => {
  try {
    const orders = await OrderModel.find({ status: 'MANUAL_REVIEW' })
      .sort({ createdAt: -1 })
      .lean();
    res.json({
      success: true,
      data: orders.map((o) => ({
        _id: o._id,
        order_id: o.orderId,
        merchant_id: o.merchantId,
        amount: o.amount,
        currency: o.currency || 'INR',
        status: o.status,
        customer_name: o.customerName,
        payment_details: o.paymentDetails,
        created_at: o.createdAt,
      })),
    });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Failed to fetch review queue' });
  }
});

// Approve order (manual override → PAID + ledger credit)
app.post('/api/admin/review-queue/:order_id/approve', requireMasterKey, async (req, res) => {
  const session = await mongoose.startSession();
  session.startTransaction();
  try {
    const order = await OrderModel.findOne({ orderId: req.params.order_id }).session(session);
    if (!order) {
      await session.abortTransaction();
      return res.status(404).json({ success: false, error: 'Order not found' });
    }

    order.status = 'PAID';
    order.verifiedAt = new Date();
    await order.save({ session });

    const creditAmount = order.amount;
    await LedgerTransactionModel.create(
      [
        {
          merchantId: order.merchantId,
          type: 'credit',
          amount: creditAmount,
          referenceId: order.orderId,
          description: 'Manual approval from review queue',
          status: 'completed',
        },
      ],
      { session }
    );

    await VirtualAccountModel.findOneAndUpdate(
      { merchantId: order.merchantId },
      { $inc: { balance: creditAmount }, $setOnInsert: { currency: 'INR', status: 'active' } },
      { upsert: true, new: true, session }
    );

    await session.commitTransaction();

    await auditLog({
      merchantId: order.merchantId,
      action: 'manual_approve',
      details: { order_id: order.orderId, amount: creditAmount },
      ipAddress: req.ip,
      status: 'success',
    });

    res.json({ success: true, message: 'Order approved and ledger credited', data: { order_id: order.orderId } });
  } catch (err) {
    await session.abortTransaction();
    console.error('[ApproveOrder] error:', err.message);
    res.status(500).json({ success: false, error: 'Approval failed' });
  } finally {
    session.endSession();
  }
});

// Reject order
app.post('/api/admin/review-queue/:order_id/reject', requireMasterKey, async (req, res) => {
  try {
    const order = await OrderModel.findOne({ orderId: req.params.order_id });
    if (!order) {
      return res.status(404).json({ success: false, error: 'Order not found' });
    }
    order.status = 'FAILED';
    await order.save();

    await auditLog({
      merchantId: order.merchantId,
      action: 'manual_reject',
      details: { order_id: order.orderId },
      ipAddress: req.ip,
      status: 'success',
    });

    res.json({ success: true, message: 'Order rejected', data: { order_id: order.orderId } });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Rejection failed' });
  }
});

// Dashboard metrics
app.get('/api/admin/metrics', requireMasterKey, async (req, res) => {
  try {
    const totalOrders = await OrderModel.countDocuments();
    const pendingOrders = await OrderModel.countDocuments({ status: 'PENDENT' });
    const paidOrders = await OrderModel.countDocuments({ status: 'PAID' });
    const failedOrders = await OrderModel.countDocuments({ status: 'FAILED' });

    const volumeAgg = await OrderModel.aggregate([
      { $match: { status: 'PAID' } },
      { $group: { _id: null, total: { $sum: '$amount' } } },
    ]);
    const totalVolume = volumeAgg.length > 0 ? volumeAgg[0].total : 0;

    const balanceAgg = await VirtualAccountModel.aggregate([
      { $group: { _id: null, total: { $sum: '$balance' } } },
    ]);
    const totalLedgerBalance = balanceAgg.length > 0 ? balanceAgg[0].total : 0;

    res.json({
      success: true,
      data: {
        totalOrders,
        pendingOrders,
        paidOrders,
        failedOrders,
        totalVolume,
        totalLedgerBalance,
      },
    });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Failed to fetch metrics' });
  }
});

// Virtual accounts
app.get('/api/admin/virtual-accounts', requireMasterKey, async (req, res) => {
  try {
    const accounts = await VirtualAccountModel.find().sort({ updatedAt: -1 }).lean();
    res.json({
      success: true,
      data: accounts.map((a) => ({
        merchant_id: a.merchantId,
        balance: a.balance,
        currency: a.currency,
        status: a.status,
        updated_at: a.updatedAt,
      })),
    });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Failed to fetch virtual accounts' });
  }
});

// ==============================================================
// 5. EXTERNAL / MULTI-CLUSTER ENDPOINTS
// ==============================================================

// GET /api/stats — storage usage stats across all 10 clusters
app.get('/api/stats', async (req, res) => {
  try {
    const stats = await multiCluster.getClusterStatsAll(false);
    res.json({ success: true, data: stats });
  } catch (err) {
    console.error('[Stats] error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to fetch stats' });
  }
});

// GET /api/external/stats-embed — simplified stats for embedding on outer websites
app.get('/api/external/stats-embed', async (req, res) => {
  try {
    const stats = await multiCluster.getClusterStatsAll(true);
    res.json({ success: true, data: stats });
  } catch (err) {
    console.error('[StatsEmbed] error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to fetch stats' });
  }
});

// POST /api/external/push-data — push JSON data directly into any cluster (1-10)
app.post('/api/external/push-data', async (req, res) => {
  try {
    const { clusterIndex, dbName, collectionName, payload } = req.body;
    if (!clusterIndex || !dbName || !collectionName || !payload) {
      return res.status(400).json({
        success: false,
        error: 'clusterIndex, dbName, collectionName, and payload are required',
      });
    }
    const result = await multiCluster.pushToCluster(
      Number(clusterIndex),
      dbName,
      collectionName,
      payload
    );
    res.json({ success: true, data: result });
  } catch (err) {
    console.error('[PushData] error:', err.message);
    res.status(500).json({ success: false, error: 'Push failed: ' + err.message });
  }
});

// ==============================================================
// Fallback SPA
// ==============================================================
app.use((req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`====================================================`);
  console.log(`🚀 Metafixer Hud Payments running at: http://localhost:${PORT}`);
  console.log(`🔐 Master Key auth: ${MASTER_KEY ? 'enabled' : 'DISABLED (set MASTER_KEY env)'}`);
  console.log(`🗄️  MongoDB Atlas: ${process.env.MONGODB_URI ? 'configured' : 'not configured'}`);
  console.log(`====================================================`);
});
