import crypto from 'node:crypto';
import SpamScanner from 'spamscanner';
import MailComposer from 'nodemailer/lib/mail-composer/index.js';

export const MAX_BATCH_SIZE = 10;
export const MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024;
export const DUMMY_TURNSTILE_SECRET = '1x0000000000000000000000000000000AA';

const EMAIL_REGEX = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;
const CONTROL_CHARS_REGEX = /[\u0000-\u001F\u007F]+/g;
const BIDI_CONTROL_REGEX = /[\u202A-\u202E\u2066-\u2069]/g;
const BLOCKED_ATTACHMENT_TYPES = new Set([
  'executable',
  'disguised_executable',
  'double_extension',
  'rtl_override',
  'executable_in_archive',
  'script_in_archive',
  'risky_attachment',
  'encrypted_archive',
  'macro',
  'pdf_active',
  'rtf_object',
]);

let sharedScanner = null;

/**
 * Strip CR/LF and ASCII control characters to prevent SMTP header injection.
 * @param {string} value
 * @returns {string}
 */
export function sanitizeHeaderText(value) {
  if (typeof value !== 'string') return '';
  return value.replace(CONTROL_CHARS_REGEX, ' ').replace(/\s+/g, ' ').trim();
}

/**
 * Validate and normalize an email address.
 * @param {string} value
 * @returns {string|null}
 */
export function normalizeEmail(value) {
  const cleaned = sanitizeHeaderText(value).toLowerCase();
  if (!cleaned || cleaned.length > 254 || !EMAIL_REGEX.test(cleaned)) {
    return null;
  }
  return cleaned;
}

/**
 * Sanitize an attachment filename by removing paths, quotes, and bidi overrides.
 * @param {string} filename
 * @returns {string}
 */
export function sanitizeFilename(filename) {
  const base = sanitizeHeaderText(String(filename || ''))
    .replace(BIDI_CONTROL_REGEX, '')
    .replace(/[/\\]+/g, '_')
    .replace(/["<>:|?*]+/g, '_')
    .trim();
  return base || 'attachment';
}

/**
 * Escape HTML special characters so plain text cannot inject malformed tags.
 * @param {string} text
 * @returns {string}
 */
export function escapeHtml(text) {
  return String(text)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/**
 * Build a clean, standards-compliant HTML body matching plain-text content 1:1.
 * @param {string} plainText
 * @returns {string}
 */
export function buildHtmlEmail(plainText) {
  const normalized = String(plainText || '').replace(/\r\n?/g, '\n').trim();
  const paragraphs = normalized
    ? normalized.split(/\n{2,}/).map(block => `<p style="margin: 0 0 16px 0;">${escapeHtml(block).replace(/\n/g, '<br>')}</p>`)
    : ['<p style="margin: 0;"></p>'];

  return [
    '<!DOCTYPE html>',
    '<html lang="en">',
    '<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"></head>',
    '<body style="margin: 0; padding: 16px; font-family: -apple-system, BlinkMacSystemFont, \'Segoe UI\', Roboto, Arial, sans-serif; font-size: 15px; line-height: 1.6; color: #1f2937; background-color: #ffffff;">',
    ...paragraphs,
    '</body>',
    '</html>'
  ].join('\n');
}

/**
 * Validate, normalize, deduplicate, and bound a batch of recipient emails.
 * @param {unknown} rawRecipients
 * @param {number} [maxBatch]
 * @returns {{valid: boolean, recipients: string[], invalid: string[], error?: string}}
 */
export function validateAndNormalizeRecipients(rawRecipients, maxBatch = MAX_BATCH_SIZE) {
  if (!Array.isArray(rawRecipients) || rawRecipients.length === 0) {
    return { valid: false, recipients: [], invalid: [], error: 'At least one recipient is required.' };
  }

  const deduped = [];
  const seen = new Set();
  const invalid = [];

  for (const entry of rawRecipients) {
    const normalized = normalizeEmail(entry);
    if (!normalized) {
      invalid.push(String(entry || '').slice(0, 80));
      continue;
    }
    if (!seen.has(normalized)) {
      seen.add(normalized);
      deduped.push(normalized);
    }
  }

  if (invalid.length > 0) {
    return {
      valid: false,
      recipients: deduped,
      invalid,
      error: `Invalid recipient address${invalid.length > 1 ? 'es' : ''}: ${invalid.slice(0, 3).join(', ')}`
    };
  }

  if (deduped.length > maxBatch) {
    return {
      valid: false,
      recipients: deduped,
      invalid: [],
      error: `Batch too large. Max ${maxBatch} recipients per batch.`
    };
  }

  return { valid: true, recipients: deduped, invalid: [] };
}

/**
 * Validate and decode base64 attachments within the 25MB limit.
 * @param {unknown} rawAttachments
 * @param {number} [maxTotalBytes]
 * @returns {{valid: boolean, attachments: Array<{filename: string, content: Buffer, contentType: string}>, error?: string}}
 */
export function prepareAttachments(rawAttachments, maxTotalBytes = MAX_ATTACHMENT_BYTES) {
  if (!rawAttachments || (Array.isArray(rawAttachments) && rawAttachments.length === 0)) {
    return { valid: true, attachments: [] };
  }

  if (!Array.isArray(rawAttachments)) {
    return { valid: false, attachments: [], error: 'Attachments must be an array.' };
  }

  let totalBytes = 0;
  const prepared = [];

  for (const att of rawAttachments) {
    if (!att || typeof att.content !== 'string') {
      return { valid: false, attachments: [], error: 'Invalid attachment payload.' };
    }

    const cleanedBase64 = att.content.replace(/\s+/g, '');
    const buffer = Buffer.from(cleanedBase64, 'base64');
    totalBytes += buffer.length;

    if (totalBytes > maxTotalBytes) {
      return {
        valid: false,
        attachments: [],
        error: `Total attachments exceed the ${Math.round(maxTotalBytes / (1024 * 1024))}MB limit.`
      };
    }

    const contentType = sanitizeHeaderText(att.contentType || 'application/octet-stream') || 'application/octet-stream';
    prepared.push({
      filename: sanitizeFilename(att.filename),
      content: buffer,
      contentType
    });
  }

  return { valid: true, attachments: prepared };
}

/**
 * Construct RFC 5322 compliant Nodemailer options with proper Message-ID, Date, and HTML parity.
 * @param {object} params
 * @returns {object}
 */
export function buildMailOptions({ email, senderName, subject, messageBody, recipient, attachments = [] }) {
  const cleanEmail = normalizeEmail(email);
  if (!cleanEmail) {
    throw new Error('Valid sender email is required.');
  }

  const cleanRecipient = normalizeEmail(recipient);
  if (!cleanRecipient) {
    throw new Error('Valid recipient email is required.');
  }

  const cleanSenderName = sanitizeHeaderText(senderName);
  const cleanSubject = sanitizeHeaderText(subject);
  const normalizedBody = String(messageBody || '').replace(/\r\n?/g, '\n').trim();
  const domain = cleanEmail.split('@')[1] || 'gmail.com';

  const mailOptions = {
    from: cleanSenderName ? { name: cleanSenderName, address: cleanEmail } : cleanEmail,
    to: cleanRecipient,
    replyTo: cleanEmail,
    subject: cleanSubject,
    date: new Date(),
    messageId: `<${Date.now()}.${crypto.randomUUID()}@${domain}>`,
    text: normalizedBody,
    html: buildHtmlEmail(normalizedBody)
  };

  if (attachments.length > 0) {
    mailOptions.attachments = attachments;
  }

  return mailOptions;
}

/**
 * Return the singleton SpamScanner instance configured for outbound submission checks.
 * @returns {SpamScanner}
 */
export function getSpamScanner() {
  if (!sharedScanner) {
    const threshold = Number.parseFloat(process.env.SPAM_THRESHOLD || '5');
    const rejectThreshold = Number.parseFloat(process.env.SPAM_REJECT_THRESHOLD || '15');

    sharedScanner = new SpamScanner({
      threshold: Number.isFinite(threshold) ? threshold : 5,
      rejectThreshold: Number.isFinite(rejectThreshold) ? rejectThreshold : 15,
      attachments: true,
      macros: true,
      qrCodes: true,
      arbitrary: true,
      phishing: {
        authenticatedSender: true,
        attachments: true,
        hostsInText: true,
        cloudflare: process.env.SPAM_CLOUDFLARE !== 'false',
        adult: process.env.SPAM_ADULT !== 'false'
      }
    });
  }
  return sharedScanner;
}

/**
 * Collect deliverability tips and blocking reasons from a SpamScanner result.
 * @param {object} scanResult
 * @returns {{blocked: boolean, findings: Array<object>, tips: string[]}}
 */
function evaluateScanResult(scanResult) {
  const results = scanResult.results || {};
  const phishing = results.phishing || [];
  const executables = results.executables || [];
  const macros = results.macros || [];
  const attachments = results.attachments || [];
  const arbitraryRules = results.arbitrary?.rules || [];
  const obfuscation = results.obfuscation || {};

  const blockedAttachments = attachments.filter(item =>
    BLOCKED_ATTACHMENT_TYPES.has(item.type) || (item.type === 'html_attachment' && item.active)
  );
  const hasHighSeverityRule = arbitraryRules.some(rule => rule.score >= 2);
  const hasObfuscation = obfuscation.invisible >= 3 || obfuscation.mixed >= 2 || Boolean(obfuscation.styled) || Boolean(obfuscation.qrCode);

  const blocked = Boolean(
    scanResult.isSpam
    || executables.length > 0
    || macros.length > 0
    || phishing.length > 0
    || blockedAttachments.length > 0
    || hasHighSeverityRule
    || hasObfuscation
    || Boolean(results.parseError)
  );

  const findings = [
    ...phishing.map(item => ({ category: 'phishing', type: item.type, message: String(item.message || item) })),
    ...executables.map(item => ({ category: 'executable', type: item.type, message: String(item.message || item) })),
    ...macros.map(item => ({ category: 'macro', type: item.type, message: String(item.message || item) })),
    ...blockedAttachments
      .filter(item => !executables.some(e => e.message === item.message) && !macros.some(m => m.message === item.message))
      .map(item => ({ category: 'attachment', type: item.type, message: String(item.message || item) })),
    ...arbitraryRules.map(rule => ({ category: 'rule', type: rule.name, message: rule.message }))
  ];

  const tips = [];
  if (scanResult.tests?.some(t => t.name.startsWith('BAYES_') && t.score > 0)) {
    tips.push('Use clear, conversational wording and avoid promotional buzzwords, excessive urgency, or unsolicited sales language.');
  }
  if (phishing.length > 0) {
    tips.push('Remove suspicious/lookalike domains and ensure visible link text matches the actual destination URL.');
  }
  if (executables.length > 0 || macros.length > 0 || blockedAttachments.length > 0) {
    tips.push('Remove executable, script, macro-enabled Office, encrypted archive, or active PDF/HTML attachments that trigger mail filters.');
  }
  if (arbitraryRules.some(r => r.name.startsWith('FROM_NAME_'))) {
    tips.push('Use your real sender name rather than a third-party brand name or another email address in the Sender Name field.');
  }
  if (hasObfuscation) {
    tips.push('Remove invisible Unicode characters, mixed-script characters, styled mathematical text, or HTML-drawn QR codes.');
  }
  if (!blocked && tips.length === 0) {
    tips.push('Email passed SpamScanner checks cleanly with valid RFC 5322 headers and plain-text/HTML parity.');
  }

  return { blocked, findings, tips };
}

/**
 * Build the exact RFC 5322 email and scan it using SpamScanner before sending.
 * @param {object} draft
 * @param {SpamScanner} [scanner]
 * @returns {Promise<object>}
 */
export async function scanOutgoingMessage(draft, scanner = getSpamScanner()) {
  const cleanEmail = normalizeEmail(draft.email);
  if (!cleanEmail) {
    throw new Error('Valid sender email is required for spam scanning.');
  }

  const sampleRecipient = normalizeEmail(draft.recipients?.[0]) || cleanEmail;
  const mailOptions = buildMailOptions({
    email: cleanEmail,
    senderName: draft.senderName,
    subject: draft.subject,
    messageBody: draft.messageBody,
    recipient: sampleRecipient,
    attachments: draft.attachments || []
  });

  const rawBuffer = await new MailComposer(mailOptions).compile().build();
  const scanResult = await scanner.scan(rawBuffer, {
    session: {
      envelope: {
        mailFrom: { address: cleanEmail },
        rcptTo: [{ address: sampleRecipient }]
      }
    }
  });

  const evaluation = evaluateScanResult(scanResult);
  const reason = evaluation.blocked
    ? (evaluation.findings[0]?.message
        || scanResult.tests.find(t => t.score > 0)?.description
        || `Message flagged by SpamScanner (score ${scanResult.score.toFixed(2)} >= ${scanResult.threshold})`)
    : null;

  return {
    allowed: !evaluation.blocked,
    blocked: evaluation.blocked,
    reason,
    summary: {
      isSpam: scanResult.isSpam,
      score: scanResult.score,
      threshold: scanResult.threshold,
      rejectThreshold: scanResult.rejectThreshold,
      action: scanResult.action,
      language: scanResult.language,
      links: scanResult.links || [],
      tests: (scanResult.tests || []).map(t => ({
        name: t.name,
        score: t.score,
        description: t.description
      })),
      findings: evaluation.findings,
      tips: evaluation.tips,
      scanTimeMs: scanResult.metrics?.totalTime ?? null
    }
  };
}

/**
 * Verify a Cloudflare Turnstile token against siteverify.
 * @param {string} token
 * @param {string} secret
 * @param {string|undefined} remoteIp
 * @returns {Promise<{success: boolean, error?: string}>}
 */
export async function verifyTurnstileToken(token, secret, remoteIp) {
  if (!token || typeof token !== 'string') {
    return { success: false, error: 'Spam protection token missing.' };
  }

  const formData = new FormData();
  formData.append('secret', secret);
  formData.append('response', token);
  if (remoteIp) {
    formData.append('remoteip', remoteIp);
  }

  try {
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: formData
    });
    const data = await res.json();
    if (data.success) {
      return { success: true };
    }
    return {
      success: false,
      error: `Spam check failed (${(data['error-codes'] || []).join(', ') || 'invalid token'})`
    };
  } catch (err) {
    // Allow local offline dev only when using Cloudflare's documented dummy secret
    if (secret === DUMMY_TURNSTILE_SECRET) {
      return { success: true };
    }
    return { success: false, error: `Turnstile verification unreachable: ${err.message}` };
  }
}

