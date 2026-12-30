require('dotenv').config();
const mongoose = require('mongoose');

const MerchantSchema = new mongoose.Schema({
  id: { type: String, required: true, unique: true, index: true },
  name: { type: String, default: 'Merchant' },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  password: { type: String, required: true },
  businessName: { type: String, default: 'Store' },
  upiId: { type: String, default: '' },
  qrImagePath: { type: String, default: '/uploads/default-qr.jpeg' },
  gmailUser: { type: String, default: '' },
  gmailAppPass: { type: String, default: '' },
  apiKey: { type: String, required: true, unique: true, index: true },
  isOnboarded: { type: Boolean, default: false },
  createdAt: { type: Date, default: Date.now }
}, { timestamps: true });

const VirtualAccountSchema = new mongoose.Schema({
  merchantId: { type: String, required: true, unique: true, index: true },
  balance: { type: Number, default: 0, min: 0 },
  currency: { type: String, default: 'INR' },
  status: { type: String, enum: ['active', 'suspended'], default: 'active' }
}, { timestamps: true });

const LedgerTransactionSchema = new mongoose.Schema({
  merchantId: { type: String, required: true, index: true },
  type: { type: String, enum: ['credit', 'debit'], required: true },
  amount: { type: Number, required: true },
  referenceId: { type: String, required: true, index: true },
  description: { type: String },
  status: { type: String, enum: ['completed', 'failed'], default: 'completed' }
}, { timestamps: true });

const AuditLogSchema = new mongoose.Schema({
  merchantId: { type: String, index: true },
  action: { type: String, required: true },
  details: { type: Object },
  ipAddress: { type: String },
  status: { type: String }
}, { timestamps: true });

const OrderSchema = new mongoose.Schema({
  orderId: { type: String, required: true, unique: true, index: true },
  merchantId: { type: String, required: true, index: true },
  amount: { type: Number, required: true },
  customerName: { type: String, default: 'Customer' },
  customerEmail: { type: String, default: '' },
  note: { type: String, default: '' },
  status: { type: String, enum: ['PENDING', 'PAID', 'SUCCESS', 'FAILED', 'MANUAL_REVIEW'], default: 'PENDING', index: true },
  dynamicUpiUrl: { type: String, default: '' },
  dynamicQrDataUrl: { type: String, default: '' },
  paymentDetails: {
    amount: Number,
    sender: String,
    utr: { type: String, index: true },
    txnId: { type: String, index: true },
    rawText: String,
    timestamp: Date
  }
}, { timestamps: true });

const MerchantModel = mongoose.model('Merchant', MerchantSchema);
const VirtualAccountModel = mongoose.model('VirtualAccount', VirtualAccountSchema);
const LedgerTransactionModel = mongoose.model('LedgerTransaction', LedgerTransactionSchema);
const AuditLogModel = mongoose.model('AuditLog', AuditLogSchema);
const OrderModel = mongoose.model('Order', OrderSchema);

let isConnected = false;

async function connectMongo(uri) {
  let mongoUri = uri || process.env.MONGODB_URI || process.env.CLUSTER3 || process.env.MONGODB_URI_1;
  if (!mongoUri) {
    console.warn('[MongoDB] No MONGODB_URI or CLUSTER3 provided in environment.');
    return false;
  }
  // If multiple URIs are pasted (comma- or space-separated), use only the first one
  mongoUri = mongoUri.split(/[\s,]+/)[0].trim();

  try {
    if (mongoose.connection.readyState === 1) {
      isConnected = true;
      return true;
    }

    console.log('[MongoDB] Connecting to MongoDB Atlas...');
    await mongoose.connect(mongoUri, {
      serverSelectionTimeoutMS: 8000,
      autoIndex: true
    });
    isConnected = true;
    console.log('[MongoDB] Connected successfully to MongoDB Atlas (Metafixer Hud Payments).');
    return true;
  } catch (err) {
    console.error('[MongoDB] Connection error:', err.message);
    isConnected = false;
    return false;
  }
}

module.exports = {
  MerchantModel,
  VirtualAccountModel,
  LedgerTransactionModel,
  AuditLogModel,
  OrderModel,
  connectMongo,
  getIsConnected: () => isConnected
};
