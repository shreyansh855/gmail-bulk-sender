const express = require("express");
const nodemailer = require("nodemailer");
const path = require("path");
const crypto = require("crypto");

const app = express();
app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));

// Strong Security Credentials (override via Vercel Environment Variables: ADMIN_USER & ADMIN_PASSWORD)
const ADMIN_USER = String(process.env.ADMIN_USER || "ShreyanshAdmin").trim();
const ADMIN_PASS = String(process.env.ADMIN_PASSWORD || "MailerSecure#2026!X9").trim();
const AUTH_SECRET = String(process.env.AUTH_SECRET || "bulk-gmail-auth-secret-key-2026-xyz").trim();

// Brute-force protection: Max 5 failed attempts per 5 minutes
const loginAttempts = new Map();
function checkRateLimit(ip) {
  const now = Date.now();
  const record = loginAttempts.get(ip);
  if (!record || now > record.resetTime) {
    loginAttempts.set(ip, { count: 1, resetTime: now + 300000 });
    return false;
  }
  if (record.count >= 5) {
    return true; // Blocked
  }
  record.count += 1;
  return false;
}

function safeEqual(a, b) {
  const strA = String(a || "").trim();
  const strB = String(b || "").trim();
  if (strA.length !== strB.length) return false;
  return crypto.timingSafeEqual(Buffer.from(strA), Buffer.from(strB));
}

function getValidToken() {
  return crypto.createHmac("sha256", AUTH_SECRET).update(`${ADMIN_USER.toLowerCase()}:${ADMIN_PASS}`).digest("hex");
}

function verifyAuth(req, res, next) {
  const authHeader = req.headers["authorization"] || "";
  const token = authHeader.replace(/^Bearer\s+/i, "").trim();
  if (token && token === getValidToken()) {
    return next();
  }
  return res.status(401).json({ error: "Unauthorized: Invalid or expired session. Please log in." });
}

// Login API endpoint with brute-force protection
app.post("/api/login", (req, res) => {
  const clientIp = req.headers["x-forwarded-for"] || req.socket.remoteAddress || "global";
  if (checkRateLimit(clientIp)) {
    return res.status(429).json({ error: "Too many failed attempts. Locked for 5 minutes for security." });
  }

  const { username, password } = req.body || {};
  const inputUser = String(username || "").trim().toLowerCase();
  const targetUser = ADMIN_USER.toLowerCase();
  const inputPass = String(password || "").trim();
  const targetPass = ADMIN_PASS;

  if (safeEqual(inputUser, targetUser) && safeEqual(inputPass, targetPass)) {
    loginAttempts.delete(clientIp);
    return res.json({ success: true, token: getValidToken(), username: ADMIN_USER });
  }
  return res.status(401).json({ error: "Invalid username or password" });
});

const validEmail = value => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(value || "").trim());

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, char => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[char]));
}

app.post("/api/send", verifyAuth, async (req, res) => {
  const { senderName, gmail, appPassword, subject, message, recipients } = req.body || {};

  if (!validEmail(gmail) || !appPassword || !String(subject || "").trim() ||
      !String(message || "").trim() || !String(recipients || "").trim()) {
    return res.status(400).json({ error: "Please fill in all required fields." });
  }

  const recipientList = [...new Set(String(recipients)
    .split(/[\n,;]+/).map(item => item.trim()).filter(Boolean))];

  if (!recipientList.length) {
    return res.status(400).json({ error: "Add at least one recipient email." });
  }
  if (recipientList.length > 100) {
    return res.status(400).json({ error: "Please send to no more than 100 recipients per batch." });
  }
  const invalid = recipientList.filter(address => !validEmail(address));
  if (invalid.length) {
    return res.status(400).json({ error: "Invalid email address: " + invalid.slice(0, 5).join(", ") });
  }

  const displayName = String(senderName || "").trim() || String(gmail).trim();
  const safeName = escapeHtml(displayName);
  const safeMessage = escapeHtml(String(message)).replace(/\r?\n/g, "<br>");
  const html = `<!doctype html>
<html><body style="margin:0;padding:24px 10px;background:#f2f5f8;font-family:Arial,Helvetica,sans-serif;color:#243447">
  <div style="max-width:600px;margin:0 auto;background:#ffffff;border:1px solid #e1e7ed">
    <div style="padding:22px 24px;background:#172b3a;color:#ffffff;font-size:22px;font-weight:bold">${safeName}</div>
    <div style="padding:26px 24px;font-size:15px;line-height:1.75">${safeMessage}
      <p style="margin:28px 0 0">Regards,<br>${safeName}</p>
    </div>
  </div>
</body></html>`;

  try {
    const transporter = nodemailer.createTransport({
      host: "smtp.gmail.com",
      port: 465,
      secure: true,
      auth: {
        user: String(gmail).trim(),
        pass: String(appPassword).replace(/\s/g, "")
      },
      connectionTimeout: 10000,
      greetingTimeout: 10000,
      socketTimeout: 15000
    });

    const results = [];
    let fatalAuthError = null;

    for (const to of recipientList) {
      if (fatalAuthError) {
        results.push({ to, status: "Failed", error: fatalAuthError });
        continue;
      }

      try {
        const info = await transporter.sendMail({
          from: { name: displayName, address: String(gmail).trim() },
          to,
          replyTo: String(gmail).trim(),
          subject: String(subject).trim(),
          text: String(message),
          html
        });
        results.push({ to, status: "Sent", messageId: info.messageId });
      } catch (error) {
        const errMsg = error.message || String(error);
        results.push({ to, status: "Failed", error: errMsg });

        if (error.code === 'EAUTH' || (error.responseCode && error.responseCode === 535) || errMsg.includes("535-5.7.8")) {
          fatalAuthError = "Google rejected login: Check your Gmail address and 16-digit Google App Password.";
        }
      }
    }

    const sent = results.filter(item => item.status === "Sent").length;
    const failed = results.length - sent;

    res.json({
      success: sent > 0,
      allSent: sent === results.length,
      sentCount: sent,
      failedCount: failed,
      total: results.length,
      message: sent === results.length
        ? `All ${sent} email(s) accepted by Gmail SMTP.`
        : sent > 0
          ? `${sent} sent successfully, ${failed} failed.`
          : `Sending failed for all ${results.length} email(s).`,
      results
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      error: "Gmail connection error: " + error.message +
        ". Check your Gmail address and Google App Password."
    });
  }
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

module.exports = app;

if (require.main === module) {
  const PORT = process.env.PORT || 3000;
  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Simple Gmail Bulk Sender running on port ${PORT}`);
  });
}
