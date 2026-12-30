const crypto = require('crypto');

/**
 * Validate HMAC signature of incoming webhooks
 */
function verifyWebhookSignature(payload, signature, secret) {
  if (!signature || !secret) return false;
  const hmac = crypto.createHmac('sha256', secret);
  const digest = hmac.update(JSON.stringify(payload)).digest('hex');
  return crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(digest));
}

module.exports = {
  verifyWebhookSignature
};
