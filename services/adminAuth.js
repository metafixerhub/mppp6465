const jwt = require('jsonwebtoken');

const ADMIN_JWT_SECRET = process.env.ADMIN_JWT_SECRET;
if (!ADMIN_JWT_SECRET) {
  console.warn('[Auth] ADMIN_JWT_SECRET not set. Admin login will be unavailable.');
}

function signAdminToken(adminId) {
  return jwt.sign({ id: adminId, role: 'admin' }, ADMIN_JWT_SECRET, { expiresIn: '8h' });
}

function requireAdmin(req, res, next) {
  const token = (req.headers.authorization && req.headers.authorization.split(' ')[1]) || req.cookies?.admin_token;
  if (!token || !ADMIN_JWT_SECRET) return res.status(401).json({ error: 'Admin authentication required' });

  try {
    const payload = jwt.verify(token, ADMIN_JWT_SECRET);
    req.admin = payload;
    next();
  } catch (e) {
    return res.status(403).json({ error: 'Invalid or expired admin token' });
  }
}

module.exports = { signAdminToken, requireAdmin };
