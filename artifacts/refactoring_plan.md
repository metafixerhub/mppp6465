# Refactoring & Upgrade Plan for `metafixerhud-payments`

We are transforming the open-source automated UPI payment gateway into **`metafixerhud-payments`**: a secure, private, custom-branded payment verification and internal ledger system.

---

## Architecture & Implementation Strategy

### 1. Custom Branding & UI Cleanup
- **Metadata & Titles**: Replace all HTML titles, headings, footers, package name in `package.json`, and README references with **`metafixerhud-payments`**.
- **Admin Dashboard UI (`public/index.html` & `public/app.js`)**:
  - Add summary metric cards at the top:
    - **Total Verified Volume** (₹)
    - **Pending Orders** (Count & Volume)
    - **Failed / Flagged Attempts** (Count)
    - **Virtual Account Ledger Balance** (₹ Total ledger balance across accounts)
  - Clean up footer, brand logo, and remove open-source promotional banners.

### 2. Virtual Account & Internal Ledger System
- **Database Schema**:
  - `virtual_accounts`: `id` (UUID), `user_id` / `account_identifier`, `balance` (Number), `currency` (INR), `status` (active/suspended), `created_at`, `updated_at`.
  - `ledger_transactions`: `id` (UUID), `account_id`, `type` (`credit`/`debit`), `amount` (Number), `reference_id` (order_id / UTR), `description`, `status` (`completed`/`failed`), `created_at`.
- **Atomic Concurrency Control**:
  - Implement atomic MongoDB session/transaction or Mongoose findOneAndUpdate with optimistic locking / versioning to ensure zero race conditions and prevent double-crediting.

### 3. Strict Security & Anti-Fraud Hardening
- **HMAC-SHA256 Signature Verification**:
  - Middleware that verifies `X-Signature` or `X-Webhook-Signature` against incoming webhooks using a secret key (`WEBHOOK_SECRET`). Rejects unsigned/tampered payloads immediately with `401 Unauthorized`.
- **Strict Idempotency Constraints**:
  - Enforce unique compound or single indexes on `transaction_id` (UTR) and `order_id` in orders and verified logs. Any duplicate UTR submission is rejected immediately.
- **Amount & Currency Validation**:
  - Enforce exact match check between `order.amount` and received payment amount from bank notification / UTR parser. Currency must match (`INR`).
- **Rate Limiting**:
  - Implement sliding window or token bucket rate limiting on order creation (`/api/orders`) and status-polling endpoints (`/api/status/*`) to prevent spam and brute-force attacks.
- **Environment Security**:
  - Validate `.env` configuration requirements and verify `.gitignore` excludes `.env`, `data/`, and local logs/secrets.

### 4. Admin Controls & Audit Trail
- **Secure Admin Authentication**:
  - Secure admin login (`/api/admin/login`) with bcrypt password hashing and JWT / secure session cookie protection.
- **Audit Log Table (`audit_logs`)**:
  - Record every webhook hit, verification attempt, manual override, login event, and flagged/blocked transaction with `timestamp`, `ip_address`, `action`, `details`, and `status`.
- **Manual Review Queue**:
  - Dedicated admin endpoint (`/api/admin/review-queue`) and UI tab for payments failing auto-matching (e.g., amount mismatch or ambiguous UTR). Admins can securely **Approve** (triggers ledger credit) or **Reject** with audit logging.

---

## File Modification Checklist
1. `package.json` — Update name, description, and metadata.
2. `README.md` — Rewrite with `metafixerhud-payments` documentation and secure setup instructions.
3. `.gitignore` — Ensure strict exclusion of `.env`, `data/`, and credentials.
4. `models/` (or `services/store.js` / Mongoose models) — Add schemas for `VirtualAccount`, `LedgerTransaction`, `AuditLog`, and enhance `Order` with idempotency & review queue fields.
5. `services/security.js` (New) — HMAC validation, rate limiting, and input sanitization helpers.
6. `server.js` — Implement admin authentication, rate limiting middleware, HMAC webhook verification, ledger credit on payment verification, and review queue APIs.
7. `public/index.html` & `public/app.js` — Upgrade admin dashboard UI with the 4 key metrics, review queue management, and custom branding.
