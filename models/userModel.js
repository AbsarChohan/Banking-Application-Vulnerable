const db = require('../config/db');

// ============================================================
//  USER MODEL
//  All database queries related to users are here.
//
//  ⚠️  VULNERABILITY: ALL queries use string concatenation.
//  This makes them directly vulnerable to SQL Injection.
//
//  🔒 FIX (Phase 2): Replace string concatenation with
//  parameterized queries using '?' placeholders, e.g.:
//  db.get("SELECT * FROM users WHERE username = ?", [username], ...)
// ============================================================


/**
 * Find a user by username AND password.
 * 
 * ⚠️  ATTACK TESTING POINT: SQL INJECTION (LOGIN)
 * 
 * To bypass login, enter in the username field:
 *   ' OR '1'='1' --
 * 
 * The resulting query becomes:
 *   SELECT * FROM users WHERE username = '' OR '1'='1' --' AND password = '...'
 * 
 * The '--' comments out the password check, granting access.
 */
function findUserByCredentials(username, password, callback) {
  // VULNERABLE: Direct string interpolation — DO NOT do this in production!
  const query = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
  
  console.log(`[AUTH ATTEMPT] Query: ${query}`); // Console log for demo
  
  db.get(query, callback);
}

/**
 * Find a user by their ID (used for session/cookie auth).
 * 
 * ⚠️  VULNERABILITY: Also uses string concatenation.
 * If userId came from user-controlled input, this would be injectable.
 */
function findUserById(userId, callback) {
  // VULNERABLE: String concatenation
  const query = `SELECT * FROM users WHERE id = ${userId}`;
  db.get(query, callback);
}

/**
 * Find a user by their username (used for transfers).
 * 
 * ⚠️  ATTACK TESTING POINT: SQL INJECTION (TRANSFER)
 * Try injecting in the "Recipient Username" field during a transfer.
 */
function findUserByUsername(username, callback) {
  // VULNERABLE: String concatenation
  const query = `SELECT * FROM users WHERE username = '${username}'`;
  db.get(query, callback);
}

/**
 * Create a new user.
 * 
 * ⚠️  VULNERABILITY: Password is stored in plain text.
 * 🔒 FIX (Phase 2): Hash password with bcrypt before storing.
 */
function createUser(username, password, email, callback) {
  // We use parameterized queries here so XSS payloads containing single quotes
  // (like <script>alert('XSS')</script>) can be stored without crashing the DB.
  // The vulnerability is in the rendering of this data on the dashboard.
  const query = `INSERT INTO users (username, password, email) VALUES (?, ?, ?)`;
  
  console.log(`[SIGNUP] New user registering: ${username}`); // Console log for demo
  
  db.run(query, [username, password, email], function(err) {
    callback(err, this ? this.lastID : null);
  });
}

module.exports = {
  findUserByCredentials,
  findUserById,
  findUserByUsername,
  createUser,
};
