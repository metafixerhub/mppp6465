// FamGateway-compatible API layer for metafixerhud-payments
// Mirrors the Python SDK's methods:
//   create_order()          -> POST /api/qr.php
//   get_status()            -> GET /api/checkout-status.php
//   verify_order()          -> GET /api/verify-order.php
//   simulate_payment()      -> GET /api/simulate-payment.php
//   verify_webhook()        -> HMAC verify

const express = require('express');
const crypto = require('crypto');

module.exports = function registerFamGatewayRoutes(app, helpers) {
  const {
    OrderModel,
    VirtualAccountModel,
    LedgerTransactionModel,
    requireMasterKey,
  } = helpers;

  // --- HMAC webhook signature verification (matches Python SDK) ---
  function verifyWebhookSignature(payload, signature, apiKey) {
    if (!payload || !signature || !apiKey) return false;
    const payloadBytes = typeof payload === 'string' ? Buffer.from(payload, 'utf-8') : payload;
    const computed = crypto.createHmac('sha256', apiKey).update(payloadBytes).digest('hex');
    return crypto.timingSafeEqual(Buffer.from(computed), Buffer.from(signature.trim()));
  }

  // --- Create order (mirrors FamGateway.create_order) ---
  // GET /api/qr.php?api_key=...&amount=...&customer_name=...&redirect_url=...&webhook_url=...
  app.get('/api/qr.php', async (req, res) => {
    try {
      const apiKey = req.query.api_key || req.headers['x-famgateway-api-key'];
      if (!apiKey) return res.status(401).json({ status: 'unauthorized', message: 'Missing API key' });

      const amount = parseFloat(req.query.amount);
      if (!amount || amount <= 0) {
        return res.status(400).json({ status: 'error', message: 'Invalid amount' });
      }

      const customerName = req.query.customer_name || 'Customer';
      const customerEmail = req.query.customer_email || '';
      const redirectUrl = req.query.redirect_url || '';
      const webhookUrl = req.query.webhook_url || '';

      // Auto-generate order id if not provided
      const orderId = req.query.order_id || `fg_${Date.now().toString(36).toUpperCase()}${Math.random().toString(36).slice(2, 6).toUpperCase()}`;

      // Check existing order
      const existing = await OrderModel.findOne({ orderId }).lean();
      if (existing && existing.status === 'PAID') {
        return res.json({
          status: 'success',
          data: {
            order_id: orderId,
            qr_url: existing.dynamicQrDataUrl || '/uploads/default-qr.jpeg',
            checkout_url: `/pay/${orderId}`,
            upi_id: existing.paymentDetails?.upi || '',
            amount: existing.amount,
            payable_amount: existing.amount,
            upi_intent: existing.dynamicUpiUrl || '',
            created_at_ist: existing.createdAt ? existing.createdAt.toISOString() : '',
            expires_at_ist: existing.createdAt ? existing.createdAt.toISOString() : '',
          },
        });
      }

      // Create new order
      const order = await OrderModel.create({
        orderId,
        merchantId: 'master',
        amount,
        currency: 'INR',
        customerName: customerName,
        customerEmail,
        note: redirectUrl || '',
        status: 'PENDENT',
      });

      return res.json({
        status: 'success',
        data: {
          order_id: order.orderId,
          qr_url: order.dynamicQrDataUrl || '/uploads/default-qr.jpeg',
          checkout_url: `/pay/${order.orderId}`,
          upi_id: '',
          amount: order.amount,
          payable_amount: order.amount,
          upi_intent: order.dynamicUpiUrl || '',
          created_at_ist: order.createdAt ? order.createdAt.toISOString() : '',
          expires_at_ist: order.createdAt ? order.createdAt.toISOString() : '',
        },
      });
    } catch (err) {
      console.error('[FamGateway.create_order] error:', err.message);
      res.status(500).json({ status: 'error', message: err.message });
    }
  });

  // --- Get status (mirrors FamGateway.get_status) ---
  // GET /api/checkout-status.php?order_id=...
  app.get('/api/checkout-status.php', async (req, res) => {
    try {
      const orderId = req.query.order_id || req.params.orderId;
      if (!orderId) return res.status(400).json({ status: 'error', message: 'order_id is required' });

      const order = await OrderModel.findOne({ orderId: orderId.trim() }).lean();
      if (!order) {
        return res.status(404).json({ status: 'not_found', message: 'Order ID not found' });
      }

      return res.json({
        status: order.status === 'PAID' ? 'success' : order.status === 'FAILED' ? 'failed' : 'pending',
        order_id: order.orderId,
        amount: order.amount,
        payable_amount: order.amount,
        utr: order.paymentDetails?.utr || '',
        transaction_id: order.paymentDetails?.txnId || '',
        sender_name: order.paymentDetails?.sender || '',
        payment_time_ist: order.verifiedAt ? order.verifiedAt.toISOString() : '',
        payment_time: order.verifiedAt ? order.verifiedAt.toISOString() : '',
      });
    } catch (err) {
      console.error('[FamGateway.get_status] error:', err.message);
      res.status(500).json({ status: 'error', message: err.message });
    }
  });

  // --- Verify order with auth (mirrors FamGateway.verify_order) ---
  // GET /api/verify-order.php?api_key=...&order_id=...
  app.get('/api/verify-order.php', async (req, res) => {
    try {
      const apiKey = req.query.api_key || req.headers['x-famgateway-api-key'];
      if (!apiKey) return res.status(401).json({ status: 'unauthorized', message: 'Missing API key' });

      const orderId = req.query.order_id || req.params.orderId;
      if (!orderId) return res.status(400).json({ status: 'error', message: 'order_id is required' });

      const order = await OrderModel.findOne({ orderId: orderId.trim() }).lean();
      if (!order) {
        return res.status(404).json({ status: 'not_found', message: 'Order ID or payment link not found' });
      }

      return res.json({
        status: order.status === 'PAID' ? 'success' : order.status === 'FAILED' ? 'failed' : 'pending',
        order_id: order.orderId,
        amount: order.amount,
        payable_amount: order.amount,
        utr: order.paymentDetails?.utr || '',
        transaction_id: order.paymentDetails?.txnId || '',
        sender_name: order.paymentDetails?.sender || '',
        payment_time_ist: order.verifiedAt ? order.verifiedAt.toISOString() : '',
        payment_time: order.verifiedAt ? order.verifiedAt.toISOString() : '',
      });
    } catch (err) {
      console.error('[FamGateway.verify_order] error:', err.message);
      res.status(500).json({ status: 'error', message: err.message });
    }
  });

  // --- Simulate payment (mirrors FamGateway.simulate_payment) ---
  // GET /api/simulate-payment.php?api_key=...&order_id=...
  app.get('/api/simulate-payment.php', async (req, res) => {
    try {
      const apiKey = req.query.api_key || req.headers['x-famgateway-api-key'];
      if (!apiKey) return res.status(401).json({ status: 'unauthorized', message: 'Missing API key' });

      const orderId = req.query.order_id || req.params.orderId;
      if (!orderId) return res.status(400).json({ status: 'error', message: 'order_id is required' });

      const order = await OrderModel.findOne({ orderId: orderId.trim() });
      if (!order) {
        return res.status(404).json({ status: 'not_found', message: 'Order ID not found' });
      }

      order.status = 'PAID';
      order.verifiedAt = new Date();
      order.paymentDetails = {
        ...order.paymentDetails,
        amount: order.amount,
        utr: 'SIM_' + Math.random().toString(36).slice(2, 14),
        txnId: 'SIM_TXN_' + Math.random().toString(36).slice(2, 12),
        sender: 'SIMULATED_TESTER',
        rawText: 'Simulated payment for testing',
        timestamp: new Date(),
      };
      await order.save();

      const creditAmount = order.amount;
      await LedgerTransactionModel.create({
        merchantId: order.merchantId,
        type: 'credit',
        amount: creditAmount,
        referenceId: order.orderId,
        description: 'Simulated payment for testing',
        status: 'completed',
      });

      await VirtualAccountModel.findOneAndUpdate(
        { merchantId: order.merchantId },
        { $inc: { balance: creditAmount }, $setOnInsert: { currency: 'INR', status: 'active' } },
        { upsert: true, new: true }
      );

      return res.json({ status: 'success', message: 'Payment simulated' });
    } catch (err) {
      console.error('[FamGateway.simulate_payment] error:', err.message);
      res.status(500).json({ status: 'error', message: err.message });
    }
  });

  // --- Verify webhook signature (mirrors FamGateway.verify_webhook_signature) ---
  // POST /api/webhooks/famgateway
  app.post('/api/webhooks/famgateway', async (req, res) => {
    try {
      const signature = req.headers['x-famgateway-signature'] || req.headers['x-signature'];
      const apiKey = process.env.FAMGATEWAY_API_KEY;
      const rawBody = req.rawBody || JSON.stringify(req.body);

      if (!apiKey || !signature || !verifyWebhookSignature(rawBody, signature, apiKey)) {
        return res.status(401).json({ status: 'error', message: 'Invalid signature' });
      }

      const body = req.body;
      const orderId = body.order_id || body.orderId;
      const utr = body.utr || body.transfer_id;

      const order = await OrderModel.findOne({ orderId });
      if (!order) return res.status(404).json({ status: 'not_found', message: 'Order ID not found' });

      order.status = 'PAID';
      order.verifiedAt = new Date();
      order.paymentDetails = {
        ...(order.paymentDetails || {}),
        utr: utr || '',
        amount: body.amount || order.amount,
        sender: body.sender_name || body.sender || '',
        timestamp: new Date(),
      };
      await order.save();

      const creditAmount = body.amount || order.amount;
      await LedgerTransactionModel.create({
        merchantId: order.merchantId,
        type: 'credit',
        amount: creditAmount,
        referenceId: order.orderId,
        description: 'Webhook verified payment',
        status: 'completed',
      });

      await VirtualAccountModel.findOneAndUpdate(
        { merchantId: order.merchantId },
        { $inc: { balance: creditAmount }, $setOnInsert: { currency: 'INR', status: 'active' } },
        { upsert: true, new: true }
      );

      return res.json({ status: 'success' });
    } catch (err) {
      console.error('[FamGateway.webhook] error:', err.message);
      res.status(500).json({ status: 'error', message: err.message });
    }
  });
};
