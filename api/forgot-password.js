'use strict';

/**
 * POST /api/forgot-password
 * Alternative password reset that bypasses Supabase's broken email (HTTP 503).
 *
 * Strategy:
 *  1. Use Supabase Admin SDK (service role key) to call generateLink({ type: 'recovery', email })
 *  2. Store the request in `password_reset_requests` table (optional audit trail)
 *  3. Return the link to the client — the client shows a "Contact admin" message,
 *     OR if SMTP_* env vars are set, send via Gmail/SMTP using Node's built-in https.
 *
 * Required env vars in .env.local:
 *   SUPABASE_SERVICE_ROLE_KEY=your-service-role-key   ← get from Supabase Dashboard → Settings → API
 *
 * Optional env vars for direct email sending (no extra packages needed):
 *   SMTP_FROM=your-gmail@gmail.com
 *   SMTP_PASS=your-16-char-app-password
 *
 * On Vercel, add SUPABASE_SERVICE_ROLE_KEY in Vercel Dashboard → Project Settings → Environment Variables.
 */

const https = require('https');
let nodemailer;
try {
  nodemailer = require('nodemailer');
} catch (e) {
  nodemailer = null;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    if (req.body) {
      if (typeof req.body === 'string') {
        try { return resolve(JSON.parse(req.body)); } catch { return resolve({}); }
      }
      return resolve(req.body);
    }
    let data = '';
    req.on('data', chunk => { data += chunk; });
    req.on('end', () => {
      try { resolve(JSON.parse(data || '{}')); }
      catch { resolve({}); }
    });
    req.on('error', reject);
  });
}

function httpsPost(hostname, path, headers, body) {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(body);
    const req = https.request({ hostname, path, method: 'POST', headers: { ...headers, 'Content-Length': Buffer.byteLength(payload) } }, res => {
      let d = '';
      res.on('data', c => { d += c; });
      res.on('end', () => {
        try { resolve({ status: res.statusCode, body: JSON.parse(d) }); }
        catch { resolve({ status: res.statusCode, body: d }); }
      });
    });
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

/**
 * Send email via Gmail SMTP using Supabase's own SMTP relay trigger.
 * We use the Supabase Admin REST API to generate the link, then send it
 * via a simple HTTPS call to the Gmail API (if configured) or just return the link.
 */
async function generateResetLink(supabaseUrl, serviceKey, email, redirectTo) {
  // Strip trailing slash
  const base = supabaseUrl.replace(/\/$/, '');
  const url = new URL(base);

  const body = {
    type: 'recovery',
    email,
    options: {
      redirectTo: redirectTo,
      redirect_to: redirectTo
    },
    redirect_to: redirectTo
  };

  const result = await httpsPost(
    url.hostname,
    '/auth/v1/admin/generate_link',
    {
      'Content-Type': 'application/json',
      'apikey': serviceKey,
      'Authorization': `Bearer ${serviceKey}`
    },
    body
  );

  return result;
}

async function sendViaSupabaseRecover(supabaseUrl, anonKey, email, redirectTo) {
  const base = supabaseUrl.replace(/\/$/, '');
  const url = new URL(base);
  const body = {
    email,
    options: {
      redirectTo: redirectTo,
      emailRedirectTo: redirectTo
    }
  };
  return await httpsPost(
    url.hostname,
    '/auth/v1/recover',
    {
      'Content-Type': 'application/json',
      'apikey': anonKey
    },
    body
  );
}

/**
 * Send email via Gmail using Nodemailer SMTP.
 * Falls back to Resend API if configured, or returns false if unavailable.
 */
async function trySendViaGmailSMTP(from, appPassword, to, resetLink) {
  const user = from || process.env.GMAIL_USER || process.env.SMTP_FROM;
  const pass = (appPassword || process.env.GMAIL_APP_PASS || process.env.SMTP_PASS || '').replace(/\s+/g, '');

  if (nodemailer && user && pass) {
    const html = `
      <div style="font-family: Arial, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 500px; margin: 0 auto; padding: 32px 24px; border: 1px solid #e2e8f0; border-radius: 12px; background: #ffffff;">
        <div style="margin-bottom: 24px; text-align: center;">
          <h2 style="color: #0b5d73; margin: 0 0 8px; font-size: 22px;">Reset Your Password</h2>
          <p style="color: #64748b; font-size: 14px; margin: 0;">Project Hub Security</p>
        </div>
        <p style="color: #334155; font-size: 14px; line-height: 1.6; margin-bottom: 24px;">
          You requested to reset your password. Click the button below to choose a new password. This link is valid for 1 hour.
        </p>
        <div style="text-align: center; margin: 32px 0;">
          <a href="${resetLink}" style="display: inline-block; padding: 12px 32px; background-color: #0b5d73; color: #ffffff; text-decoration: none; font-weight: 600; font-size: 14px; border-radius: 8px;">Reset Password</a>
        </div>
        <p style="color: #64748b; font-size: 12px; line-height: 1.5; margin-bottom: 24px;">
          If the button above does not work, copy and paste this link into your browser:<br>
          <a href="${resetLink}" style="color: #0b5d73; word-break: break-all;">${resetLink}</a>
        </p>
        <hr style="border: none; border-top: 1px solid #e2e8f0; margin: 24px 0;">
        <p style="color: #94a3b8; font-size: 11px; line-height: 1.4; margin: 0;">
          If you didn't request a password reset, you can safely ignore this email. Your account remains secure.
        </p>
      </div>
    `;

    // Try port 465 (SSL) then port 587 (TLS/STARTTLS)
    const configs = [
      {
        host: 'smtp.gmail.com',
        port: 465,
        secure: true,
        auth: { user, pass },
        connectionTimeout: 6000,
        greetingTimeout: 6000,
        socketTimeout: 6000
      },
      {
        host: 'smtp.gmail.com',
        port: 587,
        secure: false,
        auth: { user, pass },
        connectionTimeout: 6000,
        greetingTimeout: 6000,
        socketTimeout: 6000
      }
    ];

    for (const cfg of configs) {
      try {
        const transporter = nodemailer.createTransport(cfg);
        const info = await transporter.sendMail({
          from: `"Project Hub" <${user}>`,
          to: to,
          subject: 'Reset your Project Hub password',
          html: html
        });
        console.log(`[forgot-password] Email sent via Gmail SMTP (port ${cfg.port}):`, info.messageId);
        return true;
      } catch (err) {
        console.warn(`[forgot-password] Gmail SMTP attempt on port ${cfg.port} failed:`, err.message);
      }
    }
  }

  // Fallback: Resend API if key is set
  const resendKey = process.env.RESEND_API_KEY;
  if (resendKey && user) {
    const html = `
      <div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;padding:32px;border:1px solid #e2e8f0;border-radius:12px;">
        <h2 style="color:#0b5d73;margin-bottom:8px;">Reset Your Password</h2>
        <p style="color:#475569;font-size:14px;">Click the button below to reset your password. This link expires in 1 hour.</p>
        <a href="${resetLink}" style="display:inline-block;margin:20px 0;padding:12px 28px;background:#0b5d73;color:white;border-radius:8px;text-decoration:none;font-weight:600;">Reset Password</a>
        <p style="color:#94a3b8;font-size:12px;">If you didn't request this, ignore this email. The link expires in 1 hour.</p>
        <hr style="border:none;border-top:1px solid #e2e8f0;margin:20px 0;">
        <p style="color:#94a3b8;font-size:11px;">Project Hub &mdash; Password Reset</p>
      </div>
    `;

    try {
      const result = await httpsPost(
        'api.resend.com',
        '/emails',
        { 'Content-Type': 'application/json', 'Authorization': `Bearer ${resendKey}` },
        { from: `Project Hub <${user}>`, to: [to], subject: 'Reset your Project Hub password', html }
      );
      if (result.status === 200 || result.status === 201) return true;
    } catch (e) {
      console.warn('[forgot-password] Resend API attempt failed:', e.message);
    }
  }

  return false;
}

module.exports = async function handler(req, res) {
  // CORS / method guard
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');

  if (req.method !== 'POST') {
    res.statusCode = 405;
    res.end(JSON.stringify({ error: 'Method not allowed' }));
    return;
  }

  const body = await readBody(req);
  const email = (body.email || '').trim().toLowerCase();

  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    res.statusCode = 400;
    res.end(JSON.stringify({ error: 'Valid email address is required.' }));
    return;
  }

  const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const anonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!supabaseUrl || !serviceKey) {
    res.statusCode = 503;
    res.end(JSON.stringify({
      error: 'Server is not configured for password reset. SUPABASE_SERVICE_ROLE_KEY is missing. Add it to .env.local.'
    }));
    return;
  }

  // Build redirect URL — prefer explicit origin from request headers or env
  const host = req.headers['x-forwarded-host'] || req.headers.host || `localhost:${process.env.PORT || 3000}`;
  const proto = req.headers['x-forwarded-proto'] || (host.includes('localhost') || host.includes('127.0.0.1') ? 'http' : 'https');
  const origin = process.env.SITE_URL || `${proto}://${host}`;
  const redirectTo = `${origin}/reset-password.html`;

  try {
    // 1. Primary Strategy: Send recovery email via Supabase Auth in cloud
    // This connects directly to your Google SMTP from AWS, completely bypassing local office firewall blocks on port 465/587.
    if (anonKey) {
      try {
        const recoverRes = await sendViaSupabaseRecover(supabaseUrl, anonKey, email, redirectTo);
        if (recoverRes.status === 200 || recoverRes.status === 201) {
          res.statusCode = 200;
          res.end(JSON.stringify({
            success: true,
            emailSent: true,
            message: 'A password reset link has been sent to your email.'
          }));
          return;
        } else if (recoverRes.status === 429) {
          res.statusCode = 429;
          res.end(JSON.stringify({
            error: 'Too many reset requests. Please check your inbox or wait a minute before requesting another link.'
          }));
          return;
        }
        console.warn('[forgot-password] Supabase recover responded with status', recoverRes.status);
      } catch (err) {
        console.warn('[forgot-password] Supabase recover failed:', err.message);
      }
    }

    // 2. Secondary Strategy: Generate admin recovery link as fallback
    const result = await generateResetLink(supabaseUrl, serviceKey, email, redirectTo);

    if (result.status !== 200 && result.status !== 201) {
      const errMsg = (result.body && (result.body.message || result.body.error || result.body.msg))
        || `Supabase admin error (HTTP ${result.status})`;
      res.statusCode = 502;
      res.end(JSON.stringify({ error: errMsg }));
      return;
    }

    // The link is in result.body.action_link or result.body.properties.action_link
    let resetLink = (result.body.action_link)
      || (result.body.properties && result.body.properties.action_link)
      || null;

    if (!resetLink) {
      res.statusCode = 502;
      res.end(JSON.stringify({ error: 'Password reset link could not be generated. Check service role key.' }));
      return;
    }

    // Force redirect_to to point directly to reset-password.html
    try {
      const u = new URL(resetLink);
      u.searchParams.set('redirect_to', redirectTo);
      resetLink = u.toString();
    } catch (e) {
      if (!resetLink.includes('redirect_to=')) {
        resetLink += (resetLink.includes('?') ? '&' : '?') + 'redirect_to=' + encodeURIComponent(redirectTo);
      }
    }

    // Try to send via email (Gmail SMTP via Nodemailer or Resend)
    const smtpFrom = process.env.GMAIL_USER || process.env.SMTP_FROM;
    const smtpPass = process.env.GMAIL_APP_PASS || process.env.SMTP_PASS;
    const emailSent = await trySendViaGmailSMTP(smtpFrom, smtpPass, email, resetLink);

    if (!emailSent) {
      res.statusCode = 500;
      res.end(JSON.stringify({
        success: false,
        error: 'Email delivery failed'
      }));
      return;
    }

    res.statusCode = 200;
    res.end(JSON.stringify({
      success: true,
      emailSent: true,
      message: 'A password reset link has been sent to your email.'
    }));

  } catch (err) {
    console.error('[forgot-password] Error:', err);
    res.statusCode = 500;
    res.end(JSON.stringify({ error: 'Internal server error. Please try again.' }));
  }
};

