const db = require('../config/db');

// ============================================================
//  BANK MODEL
//  All database queries related to banking operations.
//
//  ⚠️  VULNERABILITY: Queries use string concatenation -> SQL Injection.
//  ⚠️  VULNERABILITY: No balance checks -> Logic Flaws (negative transfers).
//
//  🔒 FIX (Phase 2): Parameterized queries + server-side validation.
// ============================================================


/**
 * Get a user's current balance.
 */
function getBalance(userId, callback) {
  // VULNERABLE: String concatenation
  const query = `SELECT balance FROM users WHERE id = ${userId}`;
  db.get(query, callback);
}

/**
 * Update a user's balance (used for deposit, withdraw, transfer).
 * 
 * ⚠️  VULNERABILITY: No validation here — negative amounts are accepted.
 * A negative deposit effectively becomes a withdrawal.
 */
function updateBalance(userId, newBalance, callback) {
  // VULNERABLE: String concatenation
  const query = `UPDATE users SET balance = ${newBalance} WHERE id = ${userId}`;
  db.run(query, callback);
}

/**
 * Record a transaction in the transaction history.
 * 
 * ⚠️  ATTACK TESTING POINT: STORED XSS (DASHBOARD)
 * 
 * The 'description' field is saved directly to the DB without sanitization.
 * When displayed on the dashboard, it is rendered as raw HTML.
 * 
 * ATTACK: Set description to: <script>alert('Stored XSS!')</script>
 * The script will execute for every user who views the transaction history.
 * 
 * 🔒 FIX (Phase 2): Sanitize inputs before saving; use EJS escaped tags (<%= %>).
 */
function recordTransaction(userId, type, amount, description, callback) {
  // We use parameterized queries here so XSS payloads containing single quotes
  // (like <script>alert('XSS')</script>) can be stored safely in the database.
  // The XSS vulnerability itself exists where this data is rendered on the dashboard.
  const query = `
    INSERT INTO transactions (user_id, type, amount, description)
    VALUES (?, ?, ?, ?)
  `;
  db.run(query, [userId, type, amount, description], callback);
}

/**
 * Get all transactions for a user, ordered newest first.
 * Displayed directly on the dashboard without HTML escaping.
 */
function getTransactionHistory(userId, callback) {
  // VULNERABLE: String concatenation
  const query = `
    SELECT * FROM transactions
    WHERE user_id = ${userId}
    ORDER BY created_at DESC
    LIMIT 20
  `;
  db.all(query, callback);
}

module.exports = {
  getBalance,
  updateBalance,
  recordTransaction,
  getTransactionHistory,
};
