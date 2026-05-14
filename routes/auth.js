const express = require('express');
const router = express.Router();
const userModel = require('../models/userModel');

// ============================================================
//  AUTH ROUTES: /login, /signup, /logout
// ============================================================


// ----------------------------------------
//  GET /login — Show the login form
// ----------------------------------------
router.get('/login', (req, res) => {
  if (req.cookies.userId) return res.redirect('/dashboard');
  res.render('login', { error: null });
});

// ----------------------------------------
//  POST /login — Process login credentials
//
//  ⚠️  ATTACK TESTING POINT: SQL INJECTION
//
//  Enter the following in the Username field to bypass login:
//    ' OR '1'='1' --
//  Password: anything (it gets commented out)
//
//  ⚠️  VULNERABILITY: Weak auth — sets a plain-text cookie.
//  ⚠️  VULNERABILITY: No rate limiting — brute force is easy.
//  ⚠️  VULNERABILITY: No CSRF protection.
// ----------------------------------------
router.post('/login', (req, res) => {
  const { username, password } = req.body;

  // Console log for demo/report visibility
  console.log(`[LOGIN ATTEMPT] Username: "${username}" | Password: "${password}"`);

  // VULNERABILITY: Passing raw input directly to the model (no sanitization)
  userModel.findUserByCredentials(username, password, (err, user) => {
    if (err) {
      console.error('[LOGIN ERROR]', err.message);
      return res.render('login', { error: 'Database error. Please try again.' });
    }

    if (!user) {
      console.log(`[LOGIN FAILED] No user found for: "${username}"`);
      return res.render('login', { error: 'Invalid username or password.' });
    }

    // VULNERABILITY: Setting a plain-text, unsigned cookie.
    // Attacker can change this to any user's ID in browser dev tools.
    res.cookie('userId', user.id, {
      httpOnly: false, // VULNERABILITY: httpOnly:false allows JS to read the cookie (XSS can steal it)
      // secure: false  // VULNERABILITY: Not using HTTPS
    });

    console.log(`[LOGIN SUCCESS] User "${user.username}" (ID: ${user.id}) logged in.`);
    res.redirect('/dashboard');
  });
});


// ----------------------------------------
//  GET /signup — Show the registration form
// ----------------------------------------
router.get('/signup', (req, res) => {
  if (req.cookies.userId) return res.redirect('/dashboard');
  res.render('signup', { error: null });
});

// ----------------------------------------
//  POST /signup — Create a new user
//
//  ⚠️  VULNERABILITY: No input validation (email format, password strength, etc.)
//  ⚠️  VULNERABILITY: Username can contain HTML/script tags -> XSS vector.
//  ⚠️  VULNERABILITY: Password stored in plain text.
// ----------------------------------------
router.post('/signup', (req, res) => {
  const { username, password, email } = req.body;

  // No validation whatsoever — any input is accepted
  if (!username || !password) {
    return res.render('signup', { error: 'Username and password are required.' });
  }

  console.log(`[SIGNUP] Attempting to register user: "${username}" | Email: "${email}"`);

  userModel.createUser(username, password, email, (err, newUserId) => {
    if (err) {
      // SQLite unique constraint error means username is taken
      if (err.message.includes('UNIQUE constraint failed')) {
        return res.render('signup', { error: 'Username already exists.' });
      }
      console.error('[SIGNUP ERROR]', err.message);
      return res.render('signup', { error: 'Could not create account. Try again.' });
    }

    console.log(`[SIGNUP SUCCESS] New user "${username}" created with ID: ${newUserId}`);
    // Auto-login after signup
    res.cookie('userId', newUserId, { httpOnly: false });
    res.redirect('/dashboard');
  });
});


// ----------------------------------------
//  GET /logout — Clear the cookie and redirect
// ----------------------------------------
router.get('/logout', (req, res) => {
  const userId = req.cookies.userId;
  console.log(`[LOGOUT] User ID ${userId} logged out.`);
  res.clearCookie('userId');
  res.redirect('/login');
});


module.exports = router;
