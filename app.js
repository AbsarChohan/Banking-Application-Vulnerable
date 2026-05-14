const express = require('express');
const cookieParser = require('cookie-parser');
const path = require('path');

// ============================================================
//  VULNERABLE BANKING APPLICATION — Phase 1
//  For cybersecurity training purposes ONLY.
//
//  ⚠️  This app is intentionally insecure.
//  ⚠️  DO NOT deploy this to a production environment.
//
//  Vulnerabilities present:
//  - SQL Injection (login, transfer)
//  - Stored XSS (dashboard via transaction descriptions)
//  - Weak Authentication (plain-text cookies)
//  - Plain-text password storage
//  - No input validation
//  - No security headers (Helmet not used)
//  - No proper logging framework (Winston not used)
//  - Logic flaws (negative transactions, no balance checks)
//
//  🔒 Phase 2 will fix all of the above.
// ============================================================

const app = express();

// --------------------------------------------------------
//  MIDDLEWARE SETUP
//  ⚠️  NOTE: 'helmet' is NOT used here intentionally.
//  Helmet sets many security headers (X-Frame-Options,
//  Content-Security-Policy, etc.) which would prevent
//  several attack demonstrations.
//
//  🔒 FIX (Phase 2): Add `const helmet = require('helmet'); app.use(helmet());`
// --------------------------------------------------------
app.use(express.urlencoded({ extended: true })); // Parse form data
app.use(express.json());
app.use(cookieParser()); // Parse cookies (needed for weak auth)
app.use(express.static(path.join(__dirname, 'public'))); // Serve CSS/static files

// --------------------------------------------------------
//  VIEW ENGINE
//  Using EJS for simple server-side HTML rendering.
//  Views are stored in the /views directory.
// --------------------------------------------------------
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// --------------------------------------------------------
//  DATABASE INITIALIZATION
//  Importing db.js triggers the database setup and seeding.
// --------------------------------------------------------
require('./config/db');

// --------------------------------------------------------
//  ROUTES
// --------------------------------------------------------
const authRoutes = require('./routes/auth');
const bankRoutes = require('./routes/bank');

app.use('/', authRoutes); // /login, /signup, /logout
app.use('/', bankRoutes); // /dashboard, /deposit, /withdraw, /transfer

// Root redirect
app.get('/', (req, res) => {
  if (req.cookies.userId) {
    return res.redirect('/dashboard');
  }
  res.redirect('/login');
});

// --------------------------------------------------------
//  404 HANDLER
// --------------------------------------------------------
app.use((req, res) => {
  res.status(404).send('<h2>404 - Page Not Found</h2><a href="/dashboard">Go to Dashboard</a>');
});

// --------------------------------------------------------
//  START SERVER
// --------------------------------------------------------
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log('');
  console.log('====================================================');
  console.log('  ⚠️   VULNERABLE BANKING APP — PHASE 1');
  console.log('  🚨  FOR CYBERSECURITY TRAINING ONLY');
  console.log('====================================================');
  console.log(`  🌐  Running at: http://localhost:${PORT}`);
  console.log('');
  console.log('  📋  Default Test Accounts:');
  console.log('      alice / 123   (Balance: $5000)');
  console.log('      bob   / 123   (Balance: $3000)');
  console.log('      admin / admin (Balance: $99999)');
  console.log('');
  console.log('  🎯  Attack Testing Points:');
  console.log("      SQL Injection  -> /login (username field)");
  console.log("      Stored XSS     -> /transfer (description field) -> /dashboard");
  console.log("      Logic Flaw     -> /deposit or /withdraw (negative amounts)");
  console.log("      IDOR/Auth      -> Change 'userId' cookie in browser dev tools");
  console.log('====================================================');
  console.log('');
});

module.exports = app;
