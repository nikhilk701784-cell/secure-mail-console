import 'dotenv/config';
import crypto from 'node:crypto';
import express from 'express';
import http from 'http';
import nodemailer from 'nodemailer';
import cors from 'cors';
import path from 'path';
import { fileURLToPath } from 'url';
import {
  DUMMY_TURNSTILE_SECRET,
  MAX_BATCH_SIZE,
  buildMailOptions,
  getSpamScanner,
  normalizeEmail,
  prepareAttachments,
  sanitizeHeaderText,
  scanOutgoingMessage,
  validateAndNormalizeRecipients,
  verifyTurnstileToken
} from './lib/mail-guard.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const server = http.createServer(app);

// Turnstile secret from environment variable or mock for local dev
const TURNSTILE_SECRET = process.env.TURNSTILE_SECRET || DUMMY_TURNSTILE_SECRET;

// Site password from environment variable (hidden from GitHub via .env + .gitignore)
const SITE_PASSWORD = process.env.SITE_PASSWORD || 'changeme';

// Polite per-message pacing in milliseconds to avoid SMTP burst throttling
const SEND_DELAY_MS = Math.max(0, Number.parseInt(process.env.SEND_DELAY_MS || '350', 10) || 350);
const VERIFY_TOKEN_TTL_MS = 30 * 60 * 1000;

app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const activeSessions = { global_stop: false };
const verifiedSessions = new Map();

function constantTimeMatch(a, b) {
  const hashA = crypto.createHash('sha256').update(String(a)).digest();
  const hashB = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function issueVerifyToken(email) {
  const now = Date.now();
  for (const [key, entry] of verifiedSessions.entries()) {
    if (entry.expiresAt <= now) {
      verifiedSessions.delete(key);
    }
  }
  const token = crypto.randomUUID();
  verifiedSessions.set(token, { email, expiresAt: now + VERIFY_TOKEN_TTL_MS });
  return token;
}

function hasValidVerifyToken(token, email) {
  if (!token || typeof token !== 'string') return false;
  const entry = verifiedSessions.get(token);
  if (!entry) return false;
  if (entry.expiresAt <= Date.now()) {
    verifiedSessions.delete(token);
    return false;
  }
  return entry.email === email;
}

/* ---------------- PASSWORD AUTH ---------------- */

app.post('/api/auth', (req, res) => {
  const { password } = req.body || {};

  if (!password) {
    return res.status(400).json({ success: false, message: 'Password required' });
  }

  if (constantTimeMatch(password, SITE_PASSWORD)) {
    return res.json({ success: true, message: 'Access granted' });
  }

  return res.status(401).json({ success: false, message: 'Incorrect password' });
});

/* ---------------- SMTP TRANSPORTER ---------------- */

function createTransporter(email, appPassword) {
  return nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 587,
    secure: false,
    requireTLS: true,
    auth: {
      user: email,
      pass: appPassword
    },
    tls: {
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2'
    },
    family: 4,
    pool: true,
    maxConnections: 5,
    maxMessages: 100
  });
}

/* ---------------- VERIFY SMTP ---------------- */

app.post('/api/verify', async (req, res) => {
  const { email, appPassword, cfToken } = req.body || {};
  const cleanEmail = normalizeEmail(email);

  if (!cleanEmail || !appPassword || !cfToken) {
    return res.status(400).json({
      success: false,
      message: 'Valid Email, App Password, and Spam Check required'
    });
  }

  const turnstileCheck = await verifyTurnstileToken(cfToken, TURNSTILE_SECRET, req.ip);
  if (!turnstileCheck.success) {
    return res.status(401).json({
      success: false,
      message: turnstileCheck.error || 'Spam check failed'
    });
  }

  const transporter = createTransporter(cleanEmail, appPassword);
  try {
    await transporter.verify();
    activeSessions.global_stop = false;
    const verifyToken = issueVerifyToken(cleanEmail);

    return res.json({
      success: true,
      message: 'SMTP verified successfully',
      verifyToken
    });
  } catch (error) {
    console.error('SMTP Verify Error:', error);
    return res.status(401).json({
      success: false,
      message: error.message
    });
  } finally {
    transporter.close();
  }
});

/* ---------------- SPAM SCANNER CHECK ---------------- */

app.post('/api/spam-check', async (req, res) => {
  const { email, senderName, subject, messageBody, recipients, attachments } = req.body || {};
  const cleanEmail = normalizeEmail(email);

  if (!cleanEmail) {
    return res.status(400).json({ success: false, message: 'Valid sender Gmail address is required.' });
  }
  if (!sanitizeHeaderText(subject)) {
    return res.status(400).json({ success: false, message: 'Email subject is required.' });
  }
  if (!String(messageBody || '').trim()) {
    return res.status(400).json({ success: false, message: 'Message body is required.' });
  }

  const preparedAtts = prepareAttachments(attachments);
  if (!preparedAtts.valid) {
    return res.status(400).json({ success: false, message: preparedAtts.error });
  }

  try {
    const scan = await scanOutgoingMessage({
      email: cleanEmail,
      senderName,
      subject,
      messageBody,
      recipients,
      attachments: preparedAtts.attachments
    });

    return res.json({
      success: true,
      allowed: scan.allowed,
      blocked: scan.blocked,
      reason: scan.reason,
      scan: scan.summary
    });
  } catch (error) {
    console.error('Spam Check Error:', error);
    return res.status(500).json({ success: false, message: error.message || 'Failed to run spam scan.' });
  }
});

/* ---------------- SEND BATCH ---------------- */

app.post('/api/send-batch', async (req, res) => {
  const {
    email,
    appPassword,
    senderName,
    subject,
    messageBody,
    recipients,
    cfToken,
    verifyToken,
    attachments
  } = req.body || {};

  const cleanEmail = normalizeEmail(email);
  const cleanSubject = sanitizeHeaderText(subject);
  const cleanSenderName = sanitizeHeaderText(senderName);

  if (!cleanEmail || !appPassword || !cleanSubject || !String(messageBody || '').trim()) {
    return res.status(400).json({
      success: false,
      message: 'Valid Gmail, App Password, Subject, and Message Body are required.'
    });
  }

  if (!hasValidVerifyToken(verifyToken, cleanEmail)) {
    const turnstileCheck = await verifyTurnstileToken(cfToken, TURNSTILE_SECRET, req.ip);
    if (!turnstileCheck.success) {
      return res.status(401).json({
        success: false,
        message: turnstileCheck.error || 'Verification expired or spam check failed. Please re-verify.'
      });
    }
  }

  const recipientCheck = validateAndNormalizeRecipients(recipients, MAX_BATCH_SIZE);
  if (!recipientCheck.valid) {
    return res.status(400).json({
      success: false,
      message: recipientCheck.error
    });
  }

  const preparedAtts = prepareAttachments(attachments);
  if (!preparedAtts.valid) {
    return res.status(400).json({
      success: false,
      message: preparedAtts.error
    });
  }

  let scan;
  try {
    scan = await scanOutgoingMessage({
      email: cleanEmail,
      senderName: cleanSenderName,
      subject: cleanSubject,
      messageBody,
      recipients: recipientCheck.recipients,
      attachments: preparedAtts.attachments
    });
  } catch (error) {
    console.error('Pre-send Spam Scan Error:', error);
    return res.status(500).json({
      success: false,
      message: 'Failed to scan outgoing email for spam.'
    });
  }

  if (scan.blocked) {
    return res.status(422).json({
      success: false,
      blocked: true,
      message: `Blocked by SpamScanner: ${scan.reason}`,
      scan: scan.summary
    });
  }

  const transporter = createTransporter(cleanEmail, appPassword);
  let sent = 0;
  let failed = 0;
  let stopped = false;
  const errors = [];

  try {
    for (let i = 0; i < recipientCheck.recipients.length; i++) {
      if (activeSessions.global_stop) {
        stopped = true;
        break;
      }

      const recipient = recipientCheck.recipients[i];
      const mailOptions = buildMailOptions({
        email: cleanEmail,
        senderName: cleanSenderName,
        subject: cleanSubject,
        messageBody,
        recipient,
        attachments: preparedAtts.attachments
      });

      try {
        await transporter.sendMail(mailOptions);
        sent++;
      } catch (error) {
        console.error('Email failed:', recipient, error);
        failed++;
        errors.push({ recipient, error: error.message });
      }

      if (i < recipientCheck.recipients.length - 1 && SEND_DELAY_MS > 0 && !activeSessions.global_stop) {
        await new Promise(resolve => setTimeout(resolve, SEND_DELAY_MS));
      }
    }
  } finally {
    transporter.close();
  }

  return res.json({
    success: true,
    stopped,
    results: { sent, failed, errors },
    scan: scan.summary
  });
});

/* ---------------- STOP PROCESS ---------------- */

app.post('/api/stop', (req, res) => {
  activeSessions.global_stop = true;
  res.json({ success: true, message: 'Stopping future batches.' });

  setTimeout(() => { activeSessions.global_stop = false; }, 5000);
});

/* ---------------- START SERVER ---------------- */

const PORT = process.env.PORT || 3000;

// Warm up SpamScanner model on boot so first request is instant
getSpamScanner();

server.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
