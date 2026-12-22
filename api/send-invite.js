'use strict';

/**
 * POST /api/send-invite
 * Sends a custom branded email invitation to a team member using Nodemailer (Gmail / SMTP)
 * with fallback to Resend API.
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
    const req = https.request({
      hostname,
      path,
      method: 'POST',
      headers: { ...headers, 'Content-Length': Buffer.byteLength(payload) }
    }, res => {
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
 * Build branded invitation email template
 */
function buildInviteEmailHtml({ name, role, projectName, inviterName, inviteUrl }) {
  const safeName = name ? String(name).trim() : 'Team Member';
  const safeRole = role ? String(role).trim() : 'Team Member';
  const safeProject = (projectName && projectName !== 'Project Workspace') ? String(projectName).trim() : 'Project Hub';
  const safeInviter = inviterName ? String(inviterName).trim() : 'The Project Manager';
  const link = inviteUrl || '#';

  return `
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>You're invited to join ${safeProject}</title>
</head>
<body style="margin: 0; padding: 0; background-color: #f8fafc; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #1e293b;">
  <table width="100%" border="0" cellspacing="0" cellpadding="0" style="background-color: #f8fafc; padding: 40px 16px;">
    <tr>
      <td align="center">
        <table width="100%" border="0" cellspacing="0" cellpadding="0" style="max-width: 560px; background-color: #ffffff; border: 1px solid #e2e8f0; border-radius: 16px; overflow: hidden; box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.05), 0 2px 4px -2px rgba(0, 0, 0, 0.05);">
          <!-- Header Banner -->
          <tr>
            <td style="background-color: #0b5d73; padding: 32px 36px; text-align: left;">
              <table width="100%" border="0" cellspacing="0" cellpadding="0">
                <tr>
                  <td>
                    <span style="display: inline-block; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 1px; color: #99f6e4; background-color: rgba(255, 255, 255, 0.12); padding: 4px 10px; border-radius: 9999px; margin-bottom: 12px;">Team Invitation</span>
                    <h1 style="margin: 0; font-size: 22px; font-weight: 700; color: #ffffff; line-height: 1.3;">Join ${safeProject}</h1>
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- Body Content -->
          <tr>
            <td style="padding: 36px 36px 28px 36px;">
              <p style="margin: 0 0 16px 0; font-size: 15px; line-height: 1.6; color: #334155;">
                Hello <strong>${safeName}</strong>,
              </p>
              <p style="margin: 0 0 24px 0; font-size: 15px; line-height: 1.6; color: #334155;">
                <strong>${safeInviter}</strong> has invited you to collaborate on <strong>${safeProject}</strong> as a <strong>${safeRole}</strong>.
              </p>

              <!-- Project Role Info Box -->
              <table width="100%" border="0" cellspacing="0" cellpadding="0" style="background-color: #f1f5f9; border-radius: 10px; padding: 18px 20px; margin-bottom: 30px;">
                <tr>
                  <td style="font-size: 13px; color: #64748b; padding-bottom: 6px;">Project:</td>
                  <td align="right" style="font-size: 13.5px; font-weight: 600; color: #0f172a; padding-bottom: 6px;">${safeProject}</td>
                </tr>
                <tr>
                  <td style="font-size: 13px; color: #64748b; padding-bottom: 6px;">Assigned Role:</td>
                  <td align="right" style="font-size: 13.5px; font-weight: 600; color: #0b5d73; padding-bottom: 6px;">${safeRole}</td>
                </tr>
                <tr>
                  <td style="font-size: 13px; color: #64748b;">Invited by:</td>
                  <td align="right" style="font-size: 13.5px; font-weight: 600; color: #0f172a;">${safeInviter}</td>
                </tr>
              </table>

              <!-- Call to Action Button -->
              <table width="100%" border="0" cellspacing="0" cellpadding="0" style="margin-bottom: 30px;">
                <tr>
                  <td align="center">
                    <a href="${link}" target="_blank" style="display: inline-block; background-color: #0b5d73; color: #ffffff; text-decoration: none; font-size: 15px; font-weight: 600; padding: 14px 34px; border-radius: 8px; box-shadow: 0 2px 4px rgba(11, 93, 115, 0.25);">
                      Accept &amp; Open Project Hub &rarr;
                    </a>
                  </td>
                </tr>
              </table>

              <p style="margin: 0 0 12px 0; font-size: 13px; line-height: 1.5; color: #64748b;">
                If the button above does not open directly, copy and paste this link into your web browser:
              </p>
              <p style="margin: 0 0 24px 0; font-size: 12px; line-height: 1.5; word-break: break-all; color: #0b5d73;">
                <a href="${link}" style="color: #0b5d73;">${link}</a>
              </p>

              <hr style="border: none; border-top: 1px solid #e2e8f0; margin: 24px 0 20px 0;">

              <p style="margin: 0; font-size: 12px; line-height: 1.5; color: #94a3b8;">
                This invitation was sent specifically to you. If you were not expecting this invitation, you can safely ignore this email.
              </p>
            </td>
          </tr>

          <!-- Footer -->
          <tr>
            <td style="background-color: #f8fafc; padding: 20px 36px; border-top: 1px solid #e2e8f0; text-align: center;">
              <p style="margin: 0; font-size: 12px; color: #94a3b8;">
                &copy; ${new Date().getFullYear()} Project Hub. All rights reserved.
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>
  `;
}

/**
 * Send email using Nodemailer with fallback configurations
 */
async function sendInviteMail({ to, subject, html, text }) {
  const brevoKey = process.env.BREVO_API_KEY;
  const brevoSenderEmail = process.env.BREVO_SENDER_EMAIL || process.env.GMAIL_USER || 'jugulbadigul@gmail.com';
  const brevoSenderName = process.env.MAIL_FROM_NAME || 'ITPSS Project Hub';

  // 1. If Brevo API key is available, use Brevo HTTPS REST API (port 443) - works across all firewalls
  if (brevoKey) {
    try {
      const res = await httpsPost(
        'api.brevo.com',
        '/v3/smtp/email',
        { 'api-key': brevoKey, 'Content-Type': 'application/json', 'accept': 'application/json' },
        {
          sender: { name: brevoSenderName, email: brevoSenderEmail },
          to: [{ email: to }],
          subject,
          htmlContent: html,
          textContent: text || 'You have been invited to join Project Hub.'
        }
      );
      if (res.status === 200 || res.status === 201) {
        console.log(`[send-invite] Email sent via Brevo API to ${to}:`, res.body && res.body.messageId);
        return { success: true, provider: 'brevo', id: res.body && res.body.messageId };
      }
      const errMsg = (res.body && (res.body.message || res.body.error)) || `Brevo returned status ${res.status}`;
      console.warn('[send-invite] Brevo API notice:', errMsg);
      return { success: false, error: errMsg };
    } catch (err) {
      console.warn('[send-invite] Brevo API error:', err.message);
    }
  }

  const user = process.env.GMAIL_USER || process.env.SMTP_FROM || process.env.SMTP_USER;
  const pass = (process.env.GMAIL_APP_PASS || process.env.SMTP_PASS || '').replace(/\s+/g, '');
  const customHost = process.env.SMTP_HOST;
  const customPort = Number(process.env.SMTP_PORT) || 587;
  const resendKey = process.env.RESEND_API_KEY;

  // 2. If Resend API key is available, use HTTPS (port 443)
  if (resendKey) {
    const resendFrom = process.env.RESEND_FROM || 'Project Hub <onboarding@resend.dev>';
    try {
      const res = await httpsPost(
        'api.resend.com',
        '/emails',
        { 'Content-Type': 'application/json', 'Authorization': `Bearer ${resendKey}` },
        {
          from: resendFrom,
          to: [to],
          subject,
          html
        }
      );
      if (res.status === 200 || res.status === 201) {
        console.log(`[send-invite] Email sent via Resend API to ${to}:`, res.body && res.body.id);
        return { success: true, provider: 'resend', id: res.body && res.body.id };
      }
      const errMsg = (res.body && res.body.message) || `Resend returned status ${res.status}`;
      console.warn('[send-invite] Resend API notice:', errMsg);
      return { success: false, error: errMsg };
    } catch (err) {
      console.warn('[send-invite] Resend API attempt error:', err.message);
    }
  }

  // 2. Try Nodemailer with SMTP
  if (nodemailer && user && pass) {
    const configs = [];

    // Custom host if specified
    if (customHost) {
      configs.push({
        host: customHost,
        port: customPort,
        secure: customPort === 465,
        auth: { user, pass },
        connectionTimeout: 4000,
        greetingTimeout: 4000,
        socketTimeout: 4000
      });
    }

    // Standard Gmail SMTP ports (SSL 465 then STARTTLS 587)
    configs.push(
      {
        host: 'smtp.gmail.com',
        port: 465,
        secure: true,
        auth: { user, pass },
        connectionTimeout: 4000,
        greetingTimeout: 4000,
        socketTimeout: 4000
      },
      {
        host: 'smtp.gmail.com',
        port: 587,
        secure: false,
        auth: { user, pass },
        connectionTimeout: 4000,
        greetingTimeout: 4000,
        socketTimeout: 4000
      }
    );

    let lastError = null;
    for (const cfg of configs) {
      try {
        const transporter = nodemailer.createTransport(cfg);
        const info = await transporter.sendMail({
          from: `"Project Hub" <${user}>`,
          to,
          subject,
          text: text || 'You have been invited to join Project Hub workspace.',
          html
        });
        console.log(`[send-invite] Email sent successfully to ${to} via port ${cfg.port}:`, info.messageId);
        return { success: true, messageId: info.messageId };
      } catch (err) {
        lastError = err;
        console.warn(`[send-invite] Attempt on port ${cfg.port} failed:`, err.message);
      }
    }

    if (lastError) {
      return { success: false, error: lastError.message };
    }
  }

  return {
    success: false,
    error: 'Direct SMTP connections (ports 465/587) timed out on this network. Please add RESEND_API_KEY in .env.local to send via HTTPS, or copy the invite link below.'
  };
}

module.exports = async function handler(req, res) {
  // Set CORS headers
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

  if (req.method === 'OPTIONS') {
    res.statusCode = 204;
    res.end();
    return;
  }

  if (req.method !== 'POST') {
    res.statusCode = 405;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ error: 'Method Not Allowed' }));
    return;
  }

  // Verify Supabase JWT (or pre-authenticated local SQLite user from server.js)
  let authUser = req._sqliteUser || null;
  if (!authUser) {
    const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
    const supabaseAnonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
    const authHeader = req.headers['authorization'] || '';
    const token = authHeader.replace(/^Bearer\s+/i, '').trim();
    if (!token || !supabaseUrl || !supabaseAnonKey) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ success: false, error: 'Unauthorized' }));
      return;
    }
    authUser = await new Promise((resolve) => {
      try {
        const r = https.request({
          hostname: new URL(supabaseUrl).hostname,
          path: '/auth/v1/user',
          method: 'GET',
          headers: { 'Authorization': 'Bearer ' + token, 'apikey': supabaseAnonKey }
        }, (authRes) => {
          let d = '';
          authRes.on('data', c => { d += c; });
          authRes.on('end', () => {
            if (authRes.statusCode === 200) {
              try { resolve(JSON.parse(d)); } catch { resolve(null); }
            } else { resolve(null); }
          });
        });
        r.on('error', () => resolve(null));
        r.end();
      } catch { resolve(null); }
    });
  }
  if (!authUser) {
    res.statusCode = 401;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ success: false, error: 'Unauthorized' }));
    return;
  }

  try {
    const body = await readBody(req);
    const { email, name, role, projectName, inviterName, projectId } = body;

    if (!email || typeof email !== 'string' || !email.includes('@')) {
      res.statusCode = 400;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ success: false, error: 'Valid email address is required.' }));
      return;
    }

    // Determine host and protocol for workspace link
    const host = req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000';
    const isLocalOrIp = host.includes('localhost') || host.includes('127.0.0.1') || /^[\d.]+(:|\b)/.test(host);
    const proto = req.headers['x-forwarded-proto'] || (isLocalOrIp ? 'http' : 'https');
    const inviteUrl = `${proto}://${host}/project-dashboard.html${projectId ? `?project_id=${projectId}` : ''}`;

    const displayProject = (projectName && projectName !== 'Project Workspace') ? projectName : 'Project Hub';
    const subject = `You're invited to join ${displayProject}`;
    const html = buildInviteEmailHtml({
      name,
      role,
      projectName: displayProject,
      inviterName,
      inviteUrl
    });

    const sendResult = await sendInviteMail({
      to: email.trim(),
      subject,
      html,
      text: `Hello ${name || 'Team Member'},\n\n${inviterName || 'The Project Manager'} has invited you to join ${displayProject} as ${role || 'Team Member'}.\n\nAccess Project Hub: ${inviteUrl}\n\nProject Hub Team`
    });

    res.statusCode = sendResult.success ? 200 : 200; // Return 200 with success status so frontend can handle gracefully
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({
      success: sendResult.success,
      message: sendResult.success ? 'Invitation email sent successfully.' : (sendResult.error || 'Failed to send email.'),
      inviteUrl,
      error: sendResult.error || null
    }));
  } catch (err) {
    console.error('[/api/send-invite error]:', err);
    res.statusCode = 500;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ success: false, error: err.message || 'Internal Server Error' }));
  }
};
