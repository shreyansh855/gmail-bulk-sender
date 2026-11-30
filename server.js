const express = require("express");
const nodemailer = require("nodemailer");
const path = require("path");

const app = express();

// Increase JSON limit to 30mb to support base64 file attachments (Gmail allows up to 25MB)
app.use(express.json({ limit: "30mb" }));
app.use(express.urlencoded({ limit: "30mb", extended: true }));
app.use(express.static(path.join(__dirname, "public")));

// Access Password (Default is @rakshakk, can be overridden via Vercel Environment Variable: APP_PASSWORD)
const APP_PASSWORD = process.env.APP_PASSWORD || "@rakshakk";

// Helper to create Gmail SMTP transporter
function createGmailTransporter(user, pass) {
  return nodemailer.createTransport({
    host: "smtp.gmail.com",
    port: 465,
    secure: true,
    auth: {
      user: String(user || "").trim(),
      pass: String(pass || "").replace(/\s/g, "")
    },
    connectionTimeout: 10000,
    greetingTimeout: 10000,
    socketTimeout: 15000
  });
}

// 1. Password Gate Authentication Endpoint
app.post("/api/auth", (req, res) => {
  const { password } = req.body || {};
  if (String(password || "").trim() === APP_PASSWORD) {
    return res.json({ success: true, message: "Access granted" });
  }
  return res.status(401).json({ success: false, message: "Incorrect password" });
});

// 2. Gmail Credentials & Connection Verification Endpoint
app.post("/api/verify", async (req, res) => {
  const { email, appPassword } = req.body || {};

  if (!email || !appPassword) {
    return res.status(400).json({ success: false, message: "Email and App Password are required." });
  }

  try {
    const transporter = createGmailTransporter(email, appPassword);
    await transporter.verify();
    return res.json({ success: true, message: "Credentials verified successfully." });
  } catch (error) {
    return res.json({ success: false, message: error.message || "Failed to authenticate with Gmail." });
  }
});

// 3. Batch Email Sender Endpoint
app.post("/api/send-batch", async (req, res) => {
  const {
    email,
    appPassword,
    senderName,
    subject,
    messageBody,
    recipients,
    attachments
  } = req.body || {};

  if (!email || !appPassword || !subject || !messageBody || !Array.isArray(recipients) || recipients.length === 0) {
    return res.status(400).json({ success: false, message: "Missing required fields or recipients." });
  }

  // Format base64 attachments if present
  let formattedAttachments = [];
  if (Array.isArray(attachments) && attachments.length > 0) {
    formattedAttachments = attachments.map(att => ({
      filename: att.filename,
      contentType: att.contentType || "application/octet-stream",
      content: Buffer.from(att.content, "base64")
    }));
  }

  const transporter = createGmailTransporter(email, appPassword);
  const displayName = String(senderName || "").trim() || String(email).trim();

  let sent = 0;
  let failed = 0;

  // Send batch in parallel for fast throughput
  await Promise.all(recipients.map(async (to) => {
    try {
      await transporter.sendMail({
        from: { name: displayName, address: String(email).trim() },
        to: String(to).trim(),
        replyTo: String(email).trim(),
        subject: String(subject).trim(),
        text: String(messageBody),
        attachments: formattedAttachments
      });
      sent++;
    } catch (err) {
      failed++;
    }
  }));

  return res.json({
    success: true,
    results: {
      sent,
      failed
    }
  });
});

// Catch-all route to serve the main HTML file
app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

module.exports = app;

if (require.main === module) {
  const PORT = process.env.PORT || 3000;
  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Secure Mail Console running at http://localhost:${PORT}`);
  });
}
