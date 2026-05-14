const userModel = require('../models/userModel');

// ============================================================
//  AUTH MIDDLEWARE
//  Phase 1 (Current): Reads a plain-text cookie for "authentication".
//
//  ⚠️  VULNERABILITY: The cookie value is not signed or encrypted.
//  An attacker can manually change their 'userId' cookie in the
//  browser to any user's ID and gain unauthorized access.
//  This is known as Insecure Direct Object Reference (IDOR).
//
//  Example: Change cookie 'userId=2' to 'userId=1' to access
//  the admin account.
//
//  🔒 FIX (Phase 2): Replace this with JWT-based authentication.
//  Steps:
//    1. npm install jsonwebtoken
//    2. On login, sign a token: jwt.sign({ userId }, SECRET_KEY, { expiresIn: '1h' })
//    3. Here, verify the token: jwt.verify(token, SECRET_KEY)
//    4. If valid, set req.user from the token payload.
// ============================================================

function isAuthenticated(req, res, next) {
  // Read the userId from the plain-text cookie
  const userId = req.cookies.userId;

  if (!userId) {
    // No cookie found — redirect to login
    return res.redirect('/login');
  }

  // VULNERABILITY: We trust the cookie value without any verification.
  // Look up the user in the database using the cookie value directly.
  userModel.findUserById(userId, (err, user) => {
    if (err || !user) {
      // Invalid user ID in cookie — clear it and redirect
      res.clearCookie('userId');
      return res.redirect('/login');
    }

    // Attach the user object to the request for use in routes
    req.user = user;
    next();
  });
}

// ============================================================
//  PHASE 2 PLACEHOLDER — JWT Authentication (Not yet active)
//
//  function isAuthenticatedJWT(req, res, next) {
//    const token = req.headers['authorization']?.split(' ')[1];
//    if (!token) return res.status(401).json({ error: 'No token provided' });
//    try {
//      const decoded = jwt.verify(token, process.env.JWT_SECRET);
//      req.user = decoded;
//      next();
//    } catch (err) {
//      return res.status(401).json({ error: 'Invalid token' });
//    }
//  }
// ============================================================

module.exports = { isAuthenticated };
