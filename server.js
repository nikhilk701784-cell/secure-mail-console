import 'dotenv/config';
import express from 'express';
import http from 'http';
import nodemailer from 'nodemailer';
import cors from 'cors';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const server = http.createServer(app);

// Mock Turnstile secret for local dev if needed
const TURNSTILE_SECRET = '1x0000000000000000000000000000000AA';

// Site password from environment variable (hidden from GitHub via .env + .gitignore)
const SITE_PASSWORD = process.env.SITE_PASSWORD || 'changeme';

app.use(cors());
app.use(express.json({ limit: "50mb" }));
app.use(express.static(path.join(__dirname, "public")));

const activeSessions = {};

/* ---------------- PASSWORD AUTH ---------------- */

app.post("/api/auth", (req, res) => {
  const { password } = req.body;

  if (!password) {
    return res.status(400).json({ success: false, message: "Password required" });
  }

  if (password === SITE_PASSWORD) {
    return res.json({ success: true, message: "Access granted" });
  } else {
    return res.status(401).json({ success: false, message: "Incorrect password" });
  }
});

/* ---------------- SMTP TRANSPORTER ---------------- */

function createTransporter(email, appPassword) {
  return nodemailer.createTransport({
    host: "smtp.gmail.com",
    port: 587,
    secure: false,

    auth: {
      user: email,
      pass: appPassword
    },

    tls: {
      rejectUnauthorized: false
    },

    family: 4,

    pool: true,
    maxConnections: 20,
    maxMessages: 100
  });
}

/* ---------------- VERIFY SMTP ---------------- */

app.post("/api/verify", async (req, res) => {

  const { email, appPassword, cfToken } = req.body;

  if (!email || !appPassword || !cfToken) {
    return res.status(400).json({
      success: false,
      message: "Email, App Password, and Spam Check required"
    });
  }

  try {
    const transporter = createTransporter(email, appPassword);
    await transporter.verify();

    res.json({
      success: true,
      message: "SMTP verified successfully"
    });

  } catch (error) {
    console.error("SMTP Verify Error:", error);
    res.status(401).json({
      success: false,
      message: error.message
    });
  }
});

/* ---------------- SEND BATCH ---------------- */

app.post("/api/send-batch", async (req, res) => {
  const { email, appPassword, senderName, subject, messageBody, recipients, includeOptOut, delayMs = 600 } = req.body;

  if (!email || !appPassword || !recipients?.length) {
    return res.status(400).json({
      success: false,
      message: "Missing required fields"
    });
  }

  if (recipients.length > 20) {
    return res.status(400).json({
      success: false,
      message: "Batch too large. Maximum 20 recipients per batch."
    });
  }

  const transporter = createTransporter(email, appPassword);
  let sent = 0;
  let failed = 0;

  // Anti-spam opt-out footer
  const optOutText = includeOptOut ? "\n\n---\nIf you do not wish to receive future communications, simply reply with STOP to unsubscribe." : "";
  const optOutHtml = includeOptOut ? "<br><br><hr style='border:none;border-top:1px solid #e2e8f0;margin:18px 0;'><p style='font-size:11px;color:#718096;margin:0;'>If you do not wish to receive future communications, simply reply with <strong>STOP</strong> to unsubscribe.</p>" : "";

  const finalPlainText = messageBody + optOutText;
  const formattedHtml = messageBody.replace(/\n/g, '<br>') + optOutHtml;

  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

  // Staggered delivery with safe delay between sends to prevent Gmail spam rate limiting
  for (let i = 0; i < recipients.length; i++) {
    if (activeSessions['global_stop']) {
      failed += (recipients.length - i);
      break;
    }

    const recipient = String(recipients[i]).trim();
    if (!emailRegex.test(recipient)) {
      console.warn("Invalid email format skipped:", recipient);
      failed++;
      continue;
    }

    try {
      await transporter.sendMail({
        from: `"${senderName}" <${email}>`,
        to: recipient,
        subject: subject,
        text: finalPlainText,
        html: formattedHtml,
        headers: {
          'X-Mailer': 'SecureMailEngine/2.0',
          'Precedence': 'bulk'
        }
      });
      sent++;
    } catch (err) {
      console.error(`Email send failed for ${recipient}:`, err.message);
      failed++;
    }

    // Gentle pacing delay between recipients to avoid triggering Gmail rapid-fire detection
    if (i < recipients.length - 1 && delayMs > 0) {
      await new Promise(resolve => setTimeout(resolve, Math.min(Math.max(delayMs, 200), 3000)));
    }
  }

  res.json({
    success: true,
    results: { sent, failed }
  });
});


/* ---------------- STOP PROCESS ---------------- */

app.post("/api/stop", (req, res) => {
  activeSessions['global_stop'] = true;
  res.json({ success: true, message: "Stopping future batches." });

  // reset after a few seconds so next send works
  setTimeout(() => { activeSessions['global_stop'] = false; }, 5000);
});

// Legacy send function removed (now fully managed by REST batching)
// Socket connection removed

/* ---------------- START SERVER ---------------- */

const PORT = process.env.PORT || 3000;

server.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
