"use strict";

const crypto = require("node:crypto");
const nodemailer = require("nodemailer");
const { initializeApp, getApps } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { getDatabase } = require("firebase-admin/database");
const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { defineSecret } = require("firebase-functions/params");

const DATABASE_URL = "https://chat-b15e6-default-rtdb.firebaseio.com";
const REGION = "us-central1";
const IP_REQUESTS_PER_HOUR = 20;
const IP_VERIFY_ATTEMPTS_PER_HOUR = 60;
const PROCESSING_LEASE_MS = 2 * 60 * 1000;

const SMTP_HOST = defineSecret("SMTP_HOST");
const SMTP_PORT = defineSecret("SMTP_PORT");
const SMTP_USER = defineSecret("SMTP_USER");
const SMTP_PASS = defineSecret("SMTP_PASS");
const SMTP_FROM = defineSecret("SMTP_FROM");
const VERIFY_PAGE_URL = defineSecret("VERIFY_PAGE_URL");

if (!getApps().length) initializeApp({ databaseURL: DATABASE_URL });
const adminAuth = getAuth();
const adminDb = getDatabase();

function requireSignedIn(request) {
  if (!request.auth || !request.auth.uid) {
    throw new HttpsError("unauthenticated", "Sign in before requesting an email verification link.");
  }
  return request.auth.uid;
}

function makeMailer() {
  const port = Number(SMTP_PORT.value());
  if (!SMTP_HOST.value() || !SMTP_USER.value() || !SMTP_PASS.value() || !SMTP_FROM.value() || !Number.isInteger(port)) {
    throw new Error("Email transport is not configured.");
  }
  return nodemailer.createTransport({
    host: SMTP_HOST.value(),
    port,
    secure: port === 465,
    auth: { user: SMTP_USER.value(), pass: SMTP_PASS.value() },
    connectionTimeout: 12000,
    greetingTimeout: 12000,
    socketTimeout: 15000,
    pool: true,
    maxConnections: 2,
    maxMessages: 20
  });
}

function maskEmail(email) {
  const parts = String(email || "").split("@");
  if (parts.length !== 2) return "your registered email address";
  const name = parts[0];
  const visible = name.length <= 2 ? name.slice(0, 1) : name.slice(0, 2);
  return `${visible}${"•".repeat(Math.min(6, Math.max(2, name.length - visible.length)))}@${parts[1]}`;
}

function sha256(value) {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

function safeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== 64 || b.length !== 64) return false;
  try { return crypto.timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex")); }
  catch (_) { return false; }
}

function allowedVerifyPageUrl() {
  let url;
  try { url = new URL(VERIFY_PAGE_URL.value()); }
  catch (_) { throw new Error("VERIFY_PAGE_URL must be a valid absolute URL."); }
  if (url.protocol !== "https:" || !url.pathname.toLowerCase().endsWith("/verify.html")) {
    throw new Error("VERIFY_PAGE_URL must be an HTTPS URL ending in /verify.html.");
  }
  url.search = "";
  url.hash = "";
  return url;
}

function buildVerificationEmail(link) {
  const safeLink = String(link).replace(/&/g, "&amp;").replace(/"/g, "&quot;");
  return {
    subject: "Verify your ALFAChat email",
    text: `Confirm ownership of your email for ALFAChat by opening this one-time link:\n\n${link}\n\nThis link has no time expiry. It stops working after it is used or revoked. It only verifies your email; it does not sign anyone in. If you did not create this account, ignore this message.`,
    html: `<!doctype html><html><head><meta name="referrer" content="no-referrer"></head><body style="margin:0;background:#080b12;color:#edf2f7;font-family:Arial,sans-serif;padding:28px"><div style="max-width:500px;margin:auto;background:#121a27;border:1px solid #2d3a4e;border-radius:18px;padding:30px"><div style="font-size:12px;letter-spacing:3px;color:#f4c76a;font-weight:700">ALFACHAT · ACCOUNT SECURITY</div><h1 style="font-size:25px;margin:20px 0 10px">Verify your email</h1><p style="color:#b8c4d6;line-height:1.7">Use the button below to confirm that you own this email address.</p><p style="margin:28px 0"><a href="${safeLink}" style="display:inline-block;background:#e9bd5d;color:#10151f;text-decoration:none;font-weight:800;padding:15px 24px;border-radius:10px">Verify Email</a></p><p style="color:#c5d0df;line-height:1.7;font-size:14px">This is a one-time link. It has no time expiry and becomes invalid after it is used or revoked. The link only verifies your email; it does not sign anyone in.</p><p style="color:#8492a7;line-height:1.6;font-size:12px">Never forward this link. If you did not create an ALFAChat account, ignore this email.</p></div></body></html>`
  };
}

async function reserveIpRequest(request, now, limit, purpose) {
  const ip = String(request.rawRequest && request.rawRequest.ip || "").trim();
  if (!ip) return;
  const key = crypto.createHash("sha256").update(ip).digest("hex").slice(0, 40);
  const ref = adminDb.ref(`v2/serverSecurity/${purpose}/${key}`);
  const result = await ref.transaction((current) => {
    let state = current || { windowStartedAt: now, count: 0 };
    if (!state.windowStartedAt || now - state.windowStartedAt >= 60 * 60 * 1000) {
      state = { windowStartedAt: now, count: 0 };
    }
    if (Number(state.count || 0) >= limit) return;
    state.count = Number(state.count || 0) + 1;
    return state;
  }, undefined, false);
  if (!result.committed) {
    const state = result.snapshot.val() || {};
    const retryAfterSec = state.windowStartedAt
      ? Math.max(1, Math.ceil((state.windowStartedAt + 60 * 60 * 1000 - now) / 1000))
      : 300;
    throw new HttpsError("resource-exhausted", "Too many requests from this network. Please try again later.", { retryAfterSec });
  }
}

function requireVerificationOrigin(request) {
  let expected;
  try { expected = allowedVerifyPageUrl().origin; }
  catch (error) { throw new HttpsError("failed-precondition", error.message); }
  const origin = String(request.rawRequest && request.rawRequest.headers && request.rawRequest.headers.origin || "");
  if (!origin || origin !== expected) {
    throw new HttpsError("permission-denied", "Open the verification page from the ALFAChat email link.");
  }
}

exports.requestEmailVerificationLink = onCall({
  region: REGION,
  maxInstances: 5,
  secrets: [SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM, VERIFY_PAGE_URL]
}, async (request) => {
  const uid = requireSignedIn(request);
  const user = await adminAuth.getUser(uid);
  if (user.disabled) throw new HttpsError("permission-denied", "This account is disabled.");
  if (!user.email) throw new HttpsError("failed-precondition", "This account has no email address.");
  if (user.emailVerified) return { alreadyVerified: true };

  const normalizedEmail = user.email.trim().toLowerCase();
  const linkRef = adminDb.ref(`v2/serverSecurity/emailVerificationLinks/${uid}`);
  const existing = (await linkRef.get()).val();
  if (existing && existing.email === normalizedEmail) {
    if (["pending", "sending", "processing", "verified"].includes(existing.status)) {
      return { alreadySent: true, emailMasked: maskEmail(user.email) };
    }
    if (existing.status === "failed") {
      return { deliveryFailed: true, emailMasked: maskEmail(user.email) };
    }
  }

  const now = Date.now();
  await reserveIpRequest(request, now, IP_REQUESTS_PER_HOUR, "emailVerificationRequestIpLimits");

  const token = crypto.randomBytes(32).toString("base64url");
  const tokenHash = sha256(token);
  const reserve = await linkRef.transaction((current) => {
    if (current && current.email === normalizedEmail && ["pending", "sending", "processing", "verified", "failed"].includes(current.status)) return;
    return {
      status: "sending",
      email: normalizedEmail,
      tokenHash,
      createdAt: now,
      sendCount: 1
      // No time-expiry field is stored for this one-time link.
    };
  }, undefined, false);

  if (!reserve.committed) {
    const state = reserve.snapshot.val() || {};
    if (state.email === normalizedEmail && state.status === "failed") {
      return { deliveryFailed: true, emailMasked: maskEmail(user.email) };
    }
    return { alreadySent: true, emailMasked: maskEmail(user.email) };
  }

  try {
    const linkUrl = allowedVerifyPageUrl();
    linkUrl.hash = new URLSearchParams({ uid, token }).toString();
    const transporter = makeMailer();
    await transporter.sendMail({ from: SMTP_FROM.value(), to: user.email, ...buildVerificationEmail(linkUrl.toString()) });
    await linkRef.update({ status: "pending", sentAt: Date.now(), tokenHash });
    return { sent: true, emailMasked: maskEmail(user.email), expires: false };
  } catch (error) {
    await linkRef.transaction((current) => {
      if (!current || current.tokenHash !== tokenHash) return;
      current.status = "failed";
      current.tokenHash = null;
      current.failedAt = Date.now();
      return current;
    }, undefined, false).catch(() => {});
    console.error("One-time verification link delivery failed", error && error.message ? error.message : "unknown error");
    return { deliveryFailed: true, emailMasked: maskEmail(user.email) };
  }
});

exports.completeEmailVerificationLink = onCall({
  region: REGION,
  maxInstances: 5,
  secrets: [VERIFY_PAGE_URL]
}, async (request) => {
  requireVerificationOrigin(request);
  const uid = String(request.data && request.data.uid || "");
  const token = String(request.data && request.data.token || "");
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(uid) || !/^[A-Za-z0-9_-]{43}$/.test(token)) {
    throw new HttpsError("invalid-argument", "This verification link is not valid.");
  }

  const now = Date.now();
  await reserveIpRequest(request, now, IP_VERIFY_ATTEMPTS_PER_HOUR, "emailVerificationAttemptIpLimits");
  const linkRef = adminDb.ref(`v2/serverSecurity/emailVerificationLinks/${uid}`);
  const state = (await linkRef.get()).val();
  if (state && state.status === "verified") return { verified: true, alreadyVerified: true };
  if (!state || !["pending", "sending", "processing"].includes(state.status) || !state.tokenHash) {
    throw new HttpsError("failed-precondition", "This link has already been used, was revoked, or is unavailable. Sign in to check your account status.");
  }

  const suppliedHash = sha256(token);
  if (!safeEqualHex(String(state.tokenHash), suppliedHash)) {
    throw new HttpsError("permission-denied", "This verification link is not valid.");
  }

  const user = await adminAuth.getUser(uid);
  if (user.disabled || !user.email || user.email.trim().toLowerCase() !== String(state.email || "")) {
    await linkRef.update({ status: "revoked", tokenHash: null, revokedAt: Date.now() }).catch(() => {});
    throw new HttpsError("failed-precondition", "The email address on this account has changed. Sign in and contact support for a new verification link.");
  }
  if (user.emailVerified) {
    await linkRef.update({ status: "verified", tokenHash: null, verifiedAt: Date.now() });
    return { verified: true, alreadyVerified: true };
  }

  const leaseId = crypto.randomUUID();
  const claim = await linkRef.transaction((current) => {
    const checkAt = Date.now();
    if (!current || !["pending", "sending", "processing"].includes(current.status) || current.tokenHash !== suppliedHash) return;
    if (current.status === "processing" && Number(current.processingAt || 0) > checkAt - PROCESSING_LEASE_MS) return;
    current.status = "processing";
    current.processingAt = checkAt;
    current.processingLeaseId = leaseId;
    return current;
  }, undefined, false);
  const claimed = claim.snapshot.val() || {};
  if (!claim.committed || claimed.processingLeaseId !== leaseId) {
    throw new HttpsError("aborted", "This link is already being verified. Wait a moment and check the account again.");
  }

  try {
    await adminAuth.updateUser(uid, { emailVerified: true });
    await linkRef.update({
      status: "verified",
      tokenHash: null,
      verifiedAt: Date.now(),
      processingAt: null,
      processingLeaseId: null
    });
    return { verified: true };
  } catch (error) {
    await linkRef.transaction((current) => {
      if (!current || current.processingLeaseId !== leaseId) return;
      current.status = "pending";
      current.processingAt = null;
      current.processingLeaseId = null;
      return current;
    }, undefined, false).catch(() => {});
    console.error("Firebase emailVerified update failed", error && error.message ? error.message : "unknown error");
    throw new HttpsError("internal", "The link was accepted, but Firebase could not finish verification. Please open the same link and try again.");
  }
});
