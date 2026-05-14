const express = require('express');
const router = express.Router();
const { isAuthenticated } = require('../middleware/authMiddleware');
const bankModel = require('../models/bankModel');
const userModel = require('../models/userModel');

// ============================================================
//  BANK ROUTES: /dashboard, /deposit, /withdraw, /transfer
//  All routes are protected by the (weak) isAuthenticated middleware.
// ============================================================


// ----------------------------------------
//  GET /dashboard
//
//  ⚠️  ATTACK TESTING POINT: STORED XSS
//
//  The transaction 'description' field is fetched from the DB
//  and rendered as raw HTML in the dashboard view.
//
//  Also shows: balance, username (also rendered raw -> XSS if
//  username contains a script tag).
// ----------------------------------------
router.get('/dashboard', isAuthenticated, (req, res) => {
  const userId = req.user.id;

  bankModel.getTransactionHistory(userId, (err, transactions) => {
    if (err) {
      console.error('[DASHBOARD ERROR]', err.message);
      return res.send('Error loading dashboard.');
    }

    // VULNERABILITY: All data (username, transactions) passed to view
    // and rendered with <%- %> (unescaped) — enabling stored XSS.
    res.render('dashboard', {
      user: req.user,
      transactions: transactions || [],
    });
  });
});


// ----------------------------------------
//  POST /deposit
//
//  ⚠️  ATTACK TESTING POINT: LOGIC FLAW
//  - No check if amount is a valid number.
//  - No check if amount is positive.
//  - A negative deposit acts as a forced withdrawal.
//
//  ⚠️  VULNERABILITY: No CSRF protection.
// ----------------------------------------
router.post('/deposit', isAuthenticated, (req, res) => {
  const userId = req.user.id;
  const amount = req.body.amount; // Raw, unvalidated input

  console.log(`[DEPOSIT ATTEMPT] User: "${req.user.username}" | Amount: ${amount}`);

  // VULNERABILITY: Parsing amount without validation
  const depositAmount = parseFloat(amount);

  bankModel.getBalance(userId, (err, row) => {
    if (err) return res.send('Error fetching balance.');

    const currentBalance = row.balance;
    const newBalance = currentBalance + depositAmount; // Can result in NaN if amount is not a number

    bankModel.updateBalance(userId, newBalance, (err) => {
      if (err) return res.send('Error updating balance.');

      bankModel.recordTransaction(userId, 'Deposit', depositAmount, `Deposited $${depositAmount}`, (err) => {
        if (err) console.error('[DEPOSIT RECORD ERROR]', err.message);
        console.log(`[DEPOSIT SUCCESS] User: "${req.user.username}" | New Balance: $${newBalance}`);
        res.redirect('/dashboard');
      });
    });
  });
});


// ----------------------------------------
//  POST /withdraw
//
//  ⚠️  ATTACK TESTING POINT: LOGIC FLAW
//  - No check if the user has sufficient funds.
//  - Balance can go negative.
//  - No validation that amount is positive.
// ----------------------------------------
router.post('/withdraw', isAuthenticated, (req, res) => {
  const userId = req.user.id;
  const amount = req.body.amount; // Raw, unvalidated input

  console.log(`[WITHDRAW ATTEMPT] User: "${req.user.username}" | Amount: ${amount}`);

  const withdrawAmount = parseFloat(amount);

  bankModel.getBalance(userId, (err, row) => {
    if (err) return res.send('Error fetching balance.');

    const currentBalance = row.balance;
    // VULNERABILITY: No check that currentBalance >= withdrawAmount
    const newBalance = currentBalance - withdrawAmount;

    bankModel.updateBalance(userId, newBalance, (err) => {
      if (err) return res.send('Error updating balance.');

      bankModel.recordTransaction(userId, 'Withdrawal', withdrawAmount, `Withdrew $${withdrawAmount}`, (err) => {
        if (err) console.error('[WITHDRAW RECORD ERROR]', err.message);
        console.log(`[WITHDRAW SUCCESS] User: "${req.user.username}" | New Balance: $${newBalance}`);
        res.redirect('/dashboard');
      });
    });
  });
});


// ----------------------------------------
//  POST /transfer
//
//  ⚠️  ATTACK TESTING POINT: SQL INJECTION + LOGIC FLAW + STORED XSS
//
//  SQL Injection: Enter in "Recipient Username" field:
//    ' OR '1'='1' --
//  (try injecting into userModel.findUserByUsername)
//
//  Stored XSS: Enter in "Description" field:
//    <script>alert('Stored XSS from transfer!')</script>
//  This will execute when ANY user views their dashboard
//  transaction history.
//
//  Logic Flaw: Transfer a negative amount to steal money FROM
//  the recipient and give it to yourself.
// ----------------------------------------
router.post('/transfer', isAuthenticated, (req, res) => {
  const senderId = req.user.id;
  const { recipient, amount, description } = req.body; // All raw, unvalidated

  console.log(`[TRANSFER ATTEMPT] From: "${req.user.username}" | To: "${recipient}" | Amount: ${amount} | Desc: "${description}"`);

  const transferAmount = parseFloat(amount);

  // VULNERABILITY: recipient username passed raw to model -> SQL Injection
  userModel.findUserByUsername(recipient, (err, recipientUser) => {
    if (err) {
      console.error('[TRANSFER ERROR - DB]', err.message);
      return res.send('Database error during transfer.');
    }

    if (!recipientUser) {
      console.log(`[TRANSFER FAILED] Recipient not found: "${recipient}"`);
      return res.send(`Recipient "${recipient}" not found. <a href="/dashboard">Go back</a>`);
    }

    if (recipientUser.id === senderId) {
      return res.send('Cannot transfer to yourself. <a href="/dashboard">Go back</a>');
    }

    // Deduct from sender (VULNERABILITY: no balance check)
    bankModel.getBalance(senderId, (err, senderRow) => {
      if (err) return res.send('Error fetching your balance.');

      const senderNewBalance = senderRow.balance - transferAmount;

      bankModel.updateBalance(senderId, senderNewBalance, (err) => {
        if (err) return res.send('Error updating your balance.');

        // Add to recipient
        bankModel.getBalance(recipientUser.id, (err, recipientRow) => {
          if (err) return res.send('Error fetching recipient balance.');

          const recipientNewBalance = recipientRow.balance + transferAmount;

          bankModel.updateBalance(recipientUser.id, recipientNewBalance, (err) => {
            if (err) return res.send('Error updating recipient balance.');

            // Record transaction for sender
            // VULNERABILITY: description is raw user input — Stored XSS vector
            const txDescription = description || `Transfer to ${recipientUser.username}`;
            bankModel.recordTransaction(senderId, 'Transfer Out', transferAmount, `To ${recipientUser.username}: ${txDescription}`, (err) => {
              if (err) console.error('[TRANSFER RECORD ERROR (sender)]', err.message);
            });

            // Record transaction for recipient (XSS also appears here!)
            bankModel.recordTransaction(recipientUser.id, 'Transfer In', transferAmount, `From ${req.user.username}: ${txDescription}`, (err) => {
              if (err) console.error('[TRANSFER RECORD ERROR (recipient)]', err.message);
            });

            console.log(`[TRANSFER SUCCESS] $${transferAmount} from "${req.user.username}" to "${recipientUser.username}". Sender Balance: $${senderNewBalance}`);
            res.redirect('/dashboard');
          });
        });
      });
    });
  });
});


module.exports = router;
