// app.js

import express from "express";
import fetch from "node-fetch";
import dotenv from "dotenv";
import crypto from "crypto";
import mountAcceptQuote from "./accept-quote.js";
import mountInvoiceView from "./invoice-view.js";

dotenv.config();

const app = express();
const PORT = process.env.PORT || 10000;

// =============================
// ENV VARS
// =============================
const ZOHO_CLIENT_ID = process.env.ZOHO_CLIENT_ID;
const ZOHO_CLIENT_SECRET = process.env.ZOHO_CLIENT_SECRET;
const ZOHO_REFRESH_TOKEN = process.env.ZOHO_REFRESH_TOKEN;
const ZOHO_ORG_ID = process.env.ZOHO_ORG_ID || "852929343";

const ANET_LOGIN = process.env.ANET_LOGIN;
const ANET_KEY = process.env.ANET_KEY;
const ANET_WEBHOOK_KEY = process.env.ANET_WEBHOOK_KEY; // Authorize.Net Signature Key (hex)
const BASE_URL = process.env.BASE_URL || "https://payments-nleq.onrender.com";

// Set RATE_LIMITS=off if throttling ever gets in the way.
const RATE_LIMITS_ON = process.env.RATE_LIMITS !== "off";

// Optional extra: once ANET_WEBHOOK_KEY is the correct Signature Key and the
// logs show "✅ Signature verified", set ANET_ENFORCE_SIG=true to also require
// a valid signature. Payments are protected without it: every webhook is
// confirmed directly with Authorize.Net before anything is written to Books
// (see confirmAnetTransaction).
const ANET_ENFORCE_SIG = process.env.ANET_ENFORCE_SIG === "true";

/**
 * The caller's real IP. Render sits behind Cloudflare, which overwrites
 * cf-connecting-ip on every request, so a client can't choose it. The first
 * x-forwarded-for entry CAN be chosen by the client, so it is never used; the
 * last entry is the one the proxy added.
 */
function clientIp(req) {
  const cf = String(req.headers["cf-connecting-ip"] || "").trim();
  if (cf) return cf;
  const xff = String(req.headers["x-forwarded-for"] || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (xff.length) return xff[xff.length - 1];
  return String(req.socket && req.socket.remoteAddress || "").trim();
}

const esc = (s) =>
  String(s == null ? "" : s).replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
  );

// =============================
// ZOHO TOKEN CACHE
// =============================
let zohoTokenCache = {
  access_token: null,
  expires_at: 0,
};

async function getZohoAccessToken() {
  const now = Date.now();
  if (zohoTokenCache.access_token && zohoTokenCache.expires_at > now + 5000) {
    return zohoTokenCache.access_token;
  }

  const body = new URLSearchParams({
    refresh_token: ZOHO_REFRESH_TOKEN,
    client_id: ZOHO_CLIENT_ID,
    client_secret: ZOHO_CLIENT_SECRET,
    grant_type: "refresh_token",
  });

  const resp = await fetch("https://accounts.zoho.com/oauth/v2/token", {
    method: "POST",
    body,
  });

  const data = await resp.json();
  if (!data.access_token) {
    console.error("❌ Zoho token error:", data);
    throw new Error(
      data.error_description ||
        data.error ||
        "Could not get Zoho access token"
    );
  }

  zohoTokenCache.access_token = data.access_token;
  zohoTokenCache.expires_at =
    Date.now() + (data.expires_in ? data.expires_in * 1000 : 3600000);

  console.log("✅ Zoho token refreshed");
  return data.access_token;
}

// =============================
// SECURITY HELPERS
// =============================

// Dead simple in-memory throttle. No dependency, resets on restart. Each
// limiter gets its own buckets, keyed on the real client IP (see clientIp).
const ALLOWED_ORIGINS = new Set([
  "https://fdfloors.com",
  "https://www.fdfloors.com",
  "https://pocatelloflooring.com",
  "https://www.pocatelloflooring.com",
]);

function rateLimit(max, windowMs) {
  const rateBuckets = new Map();
  return (req, res, next) => {
    if (!RATE_LIMITS_ON) return next();
    const ip = clientIp(req);
    const now = Date.now();

    if (rateBuckets.size > 5000) {
      for (const [k, v] of rateBuckets) {
        if (now - v.start > windowMs) rateBuckets.delete(k);
      }
    }

    const rec = rateBuckets.get(ip);
    if (!rec || now - rec.start > windowMs) {
      rateBuckets.set(ip, { start: now, n: 1 });
      return next();
    }
    if (rec.n >= max) {
      console.log("⛔ Rate limited:", ip, req.path);
      // This can run before the CORS middleware, so let our own sites read the 429.
      if (ALLOWED_ORIGINS.has(req.headers.origin)) {
        res.set("Access-Control-Allow-Origin", req.headers.origin);
        res.set("Vary", "Origin");
      }
      return res.status(429).json({
        success: false,
        message: "Too many requests. Please try again in a few minutes.",
      });
    }
    rec.n++;
    return next();
  };
}

// =============================
// ZOHO HELPERS
// =============================
async function getZohoInvoice(invoiceId) {
  const accessToken = await getZohoAccessToken();
  const url = `https://www.zohoapis.com/books/v3/invoices/${invoiceId}?organization_id=${ZOHO_ORG_ID}`;

  const resp = await fetch(url, {
    headers: {
      Authorization: `Zoho-oauthtoken ${accessToken}`,
    },
  });

  const data = await resp.json();
  if (data.code !== 0) {
    console.error("❌ Zoho invoice error:", data);
    throw new Error(data.message || "Could not fetch invoice from Zoho");
  }

  return data.invoice;
}

async function createZohoPaymentForInvoiceAmount(invoice, amount, opts = {}) {
  const accessToken = await getZohoAccessToken();

  const payload = {
    customer_id: invoice.customer_id,
    amount: amount,
    date: new Date().toISOString().slice(0, 10),
    payment_mode: "Authorize.Net",
    reference_number: opts.reference_number || "",
    description: opts.description || "",
    invoices: [
      {
        invoice_id: invoice.invoice_id,
        amount_applied: amount,
      },
    ],
  };

  const resp = await fetch(
    `https://www.zohoapis.com/books/v3/customerpayments?organization_id=${ZOHO_ORG_ID}`,
    {
      method: "POST",
      headers: {
        Authorization: `Zoho-oauthtoken ${accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    }
  );

  const data = await resp.json();
  if (data.code !== 0) {
    console.error("❌ Zoho payment create failed:", data);
    throw new Error(data.message || "Zoho did not accept payment");
  }

  // Only the id: the full response carries the customer's name and details.
  console.log(
    "✅ Payment recorded in Zoho:",
    data.payment && data.payment.payment_id
  );
  return data;
}

// =============================
// AUTHORIZE.NET API
// =============================
async function anetRequest(body) {
  const resp = await fetch("https://api.authorize.net/xml/v1/request.api", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(15000),
  });
  // Authorize.Net prefixes its JSON with a byte-order mark.
  const text = (await resp.text()).replace(/^\uFEFF/, "");
  return JSON.parse(text);
}

const txnInFlight = new Set(); // transaction ids being recorded right now

const ANET_GOOD_STATUSES = new Set([
  "capturedPendingSettlement",
  "settledSuccessfully",
]);

/**
 * The webhook body is never trusted. This asks Authorize.Net directly whether
 * the transaction exists and was captured, and returns the amount and invoice
 * number from Authorize.Net's own record.
 *
 *   { ok: true, amount, invoiceNumber, status }
 *   { ok: false, final: true,  reason }  transaction exists but wasn't
 *                                        captured (declined, voided) —
 *                                        don't retry
 *   { ok: false, final: false, reason }  not found, held for review, or
 *                                        couldn't check — let it retry
 */
async function confirmAnetTransaction(transId) {
  const id = String(transId || "").trim();
  if (!/^\d{1,20}$/.test(id)) {
    return { ok: false, final: true, reason: "missing or malformed transaction id" };
  }
  if (!ANET_LOGIN || !ANET_KEY) {
    return { ok: false, final: false, reason: "Authorize.Net credentials missing" };
  }

  let data;
  try {
    data = await anetRequest({
      getTransactionDetailsRequest: {
        merchantAuthentication: { name: ANET_LOGIN, transactionKey: ANET_KEY },
        transId: id,
      },
    });
  } catch (e) {
    return { ok: false, final: false, reason: "lookup failed: " + e.message };
  }

  const msgs = (data && data.messages) || {};
  if (msgs.resultCode !== "Ok") {
    const m = (msgs.message && msgs.message[0]) || {};
    // Never final here. E00040 ("record cannot be found") is what a forged id
    // gets, but a real transaction can also show it for a moment while
    // Authorize.Net's reporting catches up. A retry costs nothing: forgers
    // aren't retried, and real ones get through on the next attempt.
    return {
      ok: false,
      final: false,
      reason: `Authorize.Net ${m.code || "?"} ${m.text || ""}`.trim(),
    };
  }

  const t = data.transaction || {};
  const status = String(t.transactionStatus || "");
  // Status alone decides. A payment released from a fraud hold keeps its
  // original responseCode (4) but moves to capturedPendingSettlement.
  if (!ANET_GOOD_STATUSES.has(status)) {
    // Held by a fraud filter: not money yet, but it may be released. Let
    // Authorize.Net retry (and fraud.approved, if subscribed, also lands here).
    const held = /PendingReview/i.test(status);
    return {
      ok: false,
      final: !held,
      reason: `not captured (status ${status || "?"}, responseCode ${t.responseCode})`,
    };
  }

  return {
    ok: true,
    status,
    amount: Number(t.authAmount || 0),
    invoiceNumber: String((t.order && t.order.invoiceNumber) || "").trim(),
  };
}

/**
 * Authorize.Net doesn't always put the Zoho invoice id in the same field.
 *
 *   Started by /pay          -> invoiceNumber IS the Zoho invoice id
 *   Started by Zoho Books    -> invoiceNumber is the human number (INV-002372)
 *                               and merchantReferenceId holds the Zoho id
 *
 * The Books-originated ones matter because **Books records those payments
 * itself**. The webhook arriving afterwards is a duplicate, not a gap. The old
 * code failed to resolve them and errored, which looked like a lost payment but
 * was actually the thing preventing a double-post.
 */
async function resolveZohoInvoiceId(verifiedInvoiceNumber) {
  // Always the invoice number from Authorize.Net's own record of the
  // transaction, never one taken from the webhook body.
  const raw = String(verifiedInvoiceNumber || "").trim();

  if (/^\d{6,}$/.test(raw)) return raw;
  if (raw) {
    try {
      const accessToken = await getZohoAccessToken();
      const url =
        `https://www.zohoapis.com/books/v3/invoices?organization_id=${ZOHO_ORG_ID}` +
        `&invoice_number=${encodeURIComponent(raw)}`;
      const resp = await fetch(url, {
        headers: { Authorization: `Zoho-oauthtoken ${accessToken}` },
      });
      const data = await resp.json();
      if (!resp.ok || data.code !== 0) throw new Error("Books returned " + resp.status + " code " + data.code);
      const hit = (data.invoices || []).find(
        (inv) => String(inv.invoice_number || "").trim() === raw
      );
      if (hit) {
        console.log("ℹ️ Resolved", raw, "->", hit.invoice_id);
        return hit.invoice_id;
      }
      console.log("❌ No Zoho invoice matches number", raw);
    } catch (e) {
      // Can't tell: let the caller ask Authorize.Net to retry.
      throw new Error("invoice number lookup failed: " + e.message);
    }
  }
  return "";
}

/**
 * Has this Authorize.Net transaction already been posted against the invoice?
 *
 * Covers every duplicate source at once: Books recording its own gateway
 * payments, Authorize.Net retrying a webhook, and us reprocessing. Keyed on the
 * transaction id, which we write into reference_number when we create a payment.
 */
async function paymentAlreadyRecorded(invoiceId, anetTxnId) {
  if (!anetTxnId) return false;
  try {
    const accessToken = await getZohoAccessToken();
    const url = `https://www.zohoapis.com/books/v3/invoices/${invoiceId}/payments?organization_id=${ZOHO_ORG_ID}`;
    const resp = await fetch(url, {
      headers: { Authorization: `Zoho-oauthtoken ${accessToken}` },
    });
    const data = await resp.json();
    if (!resp.ok || data.code !== 0) throw new Error("Books returned " + resp.status + " code " + data.code);
    const list = data.payments || [];
    const hit = list.find(
      (p) => String(p.reference_number || "").trim() === String(anetTxnId).trim()
    );
    if (hit) {
      console.log("ℹ️ Transaction", anetTxnId, "already recorded as payment",
        hit.payment_id, "- skipping.");
      return true;
    }
    return false;
  } catch (e) {
    // Can't tell. Recording anyway could post the payment twice, so the caller
    // asks Authorize.Net to retry instead.
    throw new Error("could not check existing payments: " + e.message);
  }
}

// =====================================================
// 0) BASELINE HARDENING FOR EVERY REQUEST
// =====================================================
app.disable("x-powered-by");
app.use((req, res, next) => {
  res.set("X-Content-Type-Options", "nosniff");
  res.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  // Signed links carry their token in the query string; never send it on.
  res.set("Referrer-Policy", "strict-origin-when-cross-origin");
  next();
});
// Every route, per client IP. Busy routes keep their own tighter limits too.
app.use(rateLimit(300, 60 * 1000));

// =====================================================
// 1) AUTHORIZE.NET WEBHOOK – RAW FIRST
// =====================================================
// Raw body BEFORE json() so the signature can be checked over the exact bytes.
app.post(
  "/anet-webhook",
  rateLimit(120, 60 * 1000),
  express.raw({ type: "*/*", limit: "64kb" }),
  async (req, res) => {
    console.log("=== ANet webhook hit ===");

    // --- Signature (logged; required only when ANET_ENFORCE_SIG=true) -------
    const sigHeader = req.headers["x-anet-signature"];
    let signatureOk = false;
    if (sigHeader && ANET_WEBHOOK_KEY) {
      const lower = String(sigHeader).toLowerCase();
      if (lower.startsWith("sha512=")) {
        const sentSig = lower.split("=", 2)[1];
        const computed = crypto
          .createHmac("sha512", Buffer.from(ANET_WEBHOOK_KEY, "hex"))
          .update(req.body)
          .digest("hex");
        const a = Buffer.from(computed.toLowerCase());
        const b = Buffer.from(String(sentSig).toLowerCase());
        signatureOk = a.length === b.length && crypto.timingSafeEqual(a, b);
      }
    }
    console.log(signatureOk ? "✅ Signature verified" : "❌ Signature not verified");
    if (!signatureOk && ANET_ENFORCE_SIG) {
      console.log("🚫 REJECTED — signature invalid and ANET_ENFORCE_SIG is on.");
      return res.status(200).send("bad signature");
    }

    let event;
    try {
      event = JSON.parse(req.body.toString());
    } catch (e) {
      console.log("❌ Could not parse webhook JSON");
      return res.status(200).send("bad json");
    }

    console.log("Event type:", event.eventType);
    // authcapture.created is the normal one. fraud.approved arrives when a
    // payment held by a fraud filter is released; both are confirmed below.
    const PAYMENT_EVENTS = [
      "net.authorize.payment.authcapture.created",
      "net.authorize.payment.fraud.approved",
    ];
    if (!PAYMENT_EVENTS.includes(event.eventType)) {
      console.log("Ignoring event:", event.eventType);
      return res.status(200).send("ignored");
    }

    const payload = event.payload || {};
    const anetTxnId = String(payload.id || "").trim();

    // --- Confirm with Authorize.Net. Nothing from the body is trusted. ------
    const check = await confirmAnetTransaction(anetTxnId);
    if (!check.ok) {
      if (check.final) {
        console.log("🚫 REJECTED — transaction", anetTxnId, "failed Authorize.Net check:", check.reason);
        return res.status(200).send("rejected");
      }
      // Couldn't reach a verdict. A non-200 makes Authorize.Net send it again
      // later, so a real payment isn't lost while the check is unavailable.
      console.error("⚠️ UNVERIFIED — could not confirm transaction", anetTxnId,
        "with Authorize.Net:", check.reason, "— asking Authorize.Net to retry.");
      return res.status(503).send("retry");
    }
    console.log("✅ Confirmed with Authorize.Net:", anetTxnId, check.status);

    if (payload.authAmount != null && Math.abs(Number(payload.authAmount) - check.amount) > 0.0001) {
      console.log("⚠️ Webhook amount", payload.authAmount,
        "differs from Authorize.Net record", check.amount, "— using Authorize.Net's.");
    }

    // One delivery per transaction at a time. Authorize.Net can send the same
    // payment twice close together (a retry, or authcapture plus fraud.approved);
    // without this both could pass the duplicate check and post twice.
    if (txnInFlight.has(anetTxnId)) {
      console.log("⏳ Transaction", anetTxnId, "already being recorded — asking for a retry.");
      return res.status(503).send("retry");
    }
    txnInFlight.add(anetTxnId);

    let recorded = false;
    let zohoInvoiceId = "";
    try {
      zohoInvoiceId = await resolveZohoInvoiceId(check.invoiceNumber);
      if (!zohoInvoiceId) {
        console.log("❌ Could not resolve a Zoho invoice for transaction", anetTxnId,
          "invoiceNumber:", check.invoiceNumber);
        return res.status(200).send("no invoice id");
      }

      const invoice = await getZohoInvoice(zohoInvoiceId);
      const pretty = invoice.invoice_number;
      const invoiceBalance = Number(invoice.balance || 0);
      const paymentAmount = check.amount;

      if (await paymentAlreadyRecorded(zohoInvoiceId, anetTxnId)) {
        // Nothing to do. Most often a Books-originated payment that Books already
        // posted, or an Authorize.Net webhook retry.
      } else if (invoiceBalance <= 0) {
        console.log(
          "ℹ️ Invoice has no balance left in Zoho, skipping payment. Invoice:",
          zohoInvoiceId
        );
      } else if (paymentAmount > invoiceBalance + 0.0001) {
        console.log(
          `ℹ️ Payment (${paymentAmount}) is more than invoice balance (${invoiceBalance}), skipping.`
        );
      } else {
        await createZohoPaymentForInvoiceAmount(invoice, paymentAmount, {
          reference_number: anetTxnId,
          description: `Invoice ${pretty} paid via Authorize.Net`,
        });
        recorded = true;
        console.log(
          "✅ Recorded payment in Zoho for",
          zohoInvoiceId,
          "amount",
          paymentAmount
        );
      }
    } catch (err) {
      // Not recorded. Authorize.Net retries on a non-200, and the duplicate
      // check (reference number = transaction id) stops a second post if the
      // first one actually landed.
      console.error("❌ Error recording payment in Zoho:", err.message, "— asking Authorize.Net to retry.");
      return res.status(503).send("retry");
    } finally {
      txnInFlight.delete(anetTxnId);
    }

    if (recorded) {
      // If this invoice came from an accepted quote, send the PAID invoice and
      // cancel the pending unpaid-invoice email. A failure here doesn't undo
      // the payment, so it never triggers a retry.
      try {
        await quoteFlow.afterPayment(zohoInvoiceId);
      } catch (err) {
        console.error("❌ After-payment step failed for", zohoInvoiceId, ":", err.message);
      }
    }

    return res.status(200).send("ok");
  }
);

// =====================================================
// 2) BASIC CORS + JSON FOR EVERYTHING ELSE
// =====================================================

// CORS — keep it dead simple so Render doesn't choke
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (ALLOWED_ORIGINS.has(origin)) {
    res.header("Access-Control-Allow-Origin", origin);
  }
  res.header("Vary", "Origin");
  res.header(
    "Access-Control-Allow-Methods",
    "GET,POST,OPTIONS"
  );
  res.header(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization, X-Requested-With"
  );
  if (req.method === "OPTIONS") {
    return res.sendStatus(200);
  }
  next();
});

// now we can parse JSON bodies for normal routes
app.use(express.json({ limit: "256kb" }));

// =====================================================
// 3) QUOTE ACCEPTANCE
// =====================================================
// Mounted here on purpose: the CORS middleware above only covers routes
// declared after it, so these inherit it.
// Branded invoice page (/i) + PDF download (/i/pdf) + Books link webhook.
const invoiceView = mountInvoiceView(app, {
  getZohoToken: getZohoAccessToken,
  ORG_ID: ZOHO_ORG_ID,
  LINK_SECRET: process.env.QUOTE_LINK_SECRET,
  BASE_URL,
});

const quoteFlow = mountAcceptQuote(app, {
  ENSURE_INVOICE_LINK: invoiceView.ensureLink,
  getZohoToken: getZohoAccessToken,
  ORG_ID: ZOHO_ORG_ID,
  LINK_SECRET: process.env.QUOTE_LINK_SECRET,
  PAY_BASE: BASE_URL,
  PAY_PATH: "/pay",
  QUOTE_PAGE: process.env.QUOTE_PAGE || "https://fdfloors.com/quote/",
  QUOTE_PAGE_PF:
    process.env.QUOTE_PAGE_PF || "https://pocatelloflooring.com/quote/",
  // CRM writes go through the Quote_Event standalone function with API-key
  // auth — same pattern as the Cloudflare Workers. ZOHO_REFRESH_TOKEN carries
  // Books scopes only.
  ZOHO_API_KEY: process.env.ZOHO_API_KEY,
  CRM_FN_URL: process.env.CRM_FN_URL,
  EMAIL_DELAY_MIN: process.env.EMAIL_DELAY_MIN,
  VOID_UNPAID_DAYS: process.env.VOID_UNPAID_DAYS,
});

// =============================
// HEALTH
// =============================
// The old /debug/* and /invoice/:id routes were removed: they could hand out a
// live Zoho token and raw customer invoices to anyone holding one shared key.
app.get("/", (req, res) => {
  res.send("✅ Zoho + Authorize.Net payment service is running.");
});

// =============================
// AUTHORIZE.NET TOKEN HELPER
// =============================
async function getAuthorizeNetToken({ amount, invoiceId, prettyNumber }) {
  if (!ANET_LOGIN || !ANET_KEY) {
    throw new Error("Authorize.Net credentials missing");
  }

  const successUrl = `${BASE_URL}/payment-success?invoice_id=${encodeURIComponent(
    invoiceId
  )}`;
  const cancelUrl = `${BASE_URL}/payment-cancelled?invoice_id=${encodeURIComponent(
    invoiceId
  )}`;

  const payload = {
    getHostedPaymentPageRequest: {
      merchantAuthentication: {
        name: ANET_LOGIN,
        transactionKey: ANET_KEY,
      },
      transactionRequest: {
        transactionType: "authCaptureTransaction",
        amount: Number(amount).toFixed(2),
        order: {
          invoiceNumber: invoiceId,
          description: prettyNumber ? `Invoice ${prettyNumber}` : "Invoice",
        },
      },
      hostedPaymentSettings: {
        setting: [
          {
            settingName: "hostedPaymentReturnOptions",
            settingValue: JSON.stringify({
              showReceipt: false,
              url: successUrl,
              urlText: "Continue",
              cancelUrl: cancelUrl,
              cancelUrlText: "Cancel",
            }),
          },
        ],
      },
    },
  };

  const resp = await fetch("https://api.authorize.net/xml/v1/request.api", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });

  const data = await resp.json();

  if (!data.token) {
    console.error("❌ Authorize.Net token error:", data);
    throw new Error("Authorize.Net did not return a token");
  }

  return data.token;
}

// =============================
// /pay ROUTE
// =============================
app.get("/pay", rateLimit(30, 60 * 1000), async (req, res) => {
  const invoiceId = String(req.query.invoice_id || "").trim();
  // Zoho invoice ids are long digit strings. Anything else never reaches Books.
  if (!/^\d{6,25}$/.test(invoiceId)) {
    return res.status(400).send("Missing or invalid invoice_id");
  }

  try {
    const invoice = await getZohoInvoice(invoiceId);
    const balance = Number(invoice.balance || 0);

    if (balance <= 0) {
      return res.status(400).send("<h2>This invoice is already paid.</h2>");
    }

    const amount = balance;
    const prettyNumber = invoice.invoice_number;

    const anetToken = await getAuthorizeNetToken({
      amount,
      invoiceId,
      prettyNumber,
    });

    res.send(`
      <html>
        <body>
          <h3>Redirecting to secure payment...</h3>
          <form id="anetForm" method="post" action="https://accept.authorize.net/payment/payment">
            <input type="hidden" name="token" value="${esc(anetToken)}" />
          </form>
          <script>
            document.getElementById('anetForm').submit();
          </script>
        </body>
      </html>
    `);
  } catch (e) {
    console.error("Error starting payment:", e.message);
    res.status(500).send("<h2>Sorry, we couldn't start the payment. Please call us and we'll help.</h2>");
  }
});

// =============================
// SUCCESS / CANCEL
// =============================
app.get("/payment-success", (req, res) => {
  // Quote payments can hand back a ?back= URL so the customer lands on the
  // branded confirmation instead of this bare page. Prefix-checked to keep
  // it from becoming an open redirect.
  const back = String(req.query.back || "");
  const backOk = ["https://fdfloors.com/", "https://www.fdfloors.com/",
                  "https://pocatelloflooring.com/", "https://www.pocatelloflooring.com/"];
  if (backOk.some((prefix) => back.startsWith(prefix))) {
    return res.redirect(302, back);
  }
  res.send("<h2>Payment successful.</h2>");
});
app.get("/payment-cancelled", (req, res) => {
  res.send("<h2>Payment cancelled.</h2>");
});

// =====================================================
// (removed) POST /quote + CRM helpers
//
// Dead code. The BigCommerce cart quote form has always gone
//   cart.html -> fdf-quote-proxy.jordan-7f1.workers.dev -> website_quote_request
// authenticating with zapikey, never through here. This endpoint was public,
// unused, and created CRM records if it had worked.
// =====================================================

// =============================
// STARTUP CHECKS
// =============================
if (!process.env.QUOTE_LINK_SECRET) {
  console.warn("⚠️  QUOTE_LINK_SECRET not set — quote links will not validate");
}
if (!process.env.ZOHO_API_KEY) {
  console.warn("⚠️  ZOHO_API_KEY not set — no CRM notes or Quote_Response updates");
}
console.log(
  "Webhook payments are confirmed with Authorize.Net before recording." +
    (ANET_ENFORCE_SIG ? " Signature also required." : " Signature logged, not required.")
);

// Confirms the Transaction Details API is on. Without it every webhook is
// answered 503 and nothing is recorded, so say so loudly at boot.
async function checkTransactionDetailsApi() {
  if (!ANET_LOGIN || !ANET_KEY) {
    console.error("🚨 ANET_LOGIN / ANET_KEY missing — webhook payments cannot be confirmed.");
    return;
  }
  try {
    const r = await anetRequest({
      getUnsettledTransactionListRequest: {
        merchantAuthentication: { name: ANET_LOGIN, transactionKey: ANET_KEY },
        paging: { limit: 1, offset: 1 },
      },
    });
    const m = r && r.messages;
    if (m && m.resultCode === "Ok") {
      console.log("✅ Authorize.Net Transaction Details API reachable.");
    } else {
      const msg = m && m.message && m.message[0];
      console.error(
        "🚨 Authorize.Net Transaction Details API check failed:",
        msg ? `${msg.code} ${msg.text}` : "unknown",
        "— webhook payments will NOT be recorded until this works. " +
          "Turn it on in Authorize.Net: Account > Settings > Transaction Details API."
      );
    }
  } catch (e) {
    console.error("🚨 Could not reach Authorize.Net for the startup check:", e.message);
  }
}
checkTransactionDetailsApi();

// =============================
// START SERVER
// =============================
app.listen(PORT, () => {
  console.log(`server running on port ${PORT}`);
});
