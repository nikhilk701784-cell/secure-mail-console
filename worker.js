import { connect } from 'cloudflare:sockets';

const DEFAULT_TURNSTILE_SECRET = '1x0000000000000000000000000000000AA';
const MAX_RECIPIENTS_PER_BATCH = 10;
const MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024;
const SMTP_PORT = 465;
const SMTP_HOST = 'smtp.gmail.com';
const SEND_DELAY_MS = 350;

const EMAIL_REGEX = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;
const CONTROL_CHARS_REGEX = /[\u0000-\u001F\u007F]+/g;
const BIDI_CONTROL_REGEX = /[\u202A-\u202E\u2066-\u2069]/g;
const INVISIBLE_CHARS_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const GTUBE_STRING = 'XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X';

const BLOCKED_EXTENSIONS = new Set([
  'ade', 'adp', 'apk', 'app', 'appimage', 'appinstaller', 'application', 'appref-ms',
  'appx', 'appxbundle', 'asp', 'aspx', 'asx', 'bas', 'bat', 'bgi', 'cab', 'cer', 'chm',
  'cmd', 'cnt', 'com', 'command', 'cpl', 'csh', 'der', 'diagcab', 'dll', 'dmg', 'docm',
  'dotm', 'elf', 'exe', 'fxp', 'gadget', 'grp', 'hlp', 'hpj', 'hta', 'htc', 'img',
  'inf', 'ins', 'ipa', 'iqy', 'iso', 'isp', 'its', 'jar', 'jnlp', 'js', 'jse', 'ksh',
  'library-ms', 'lnk', 'mad', 'maf', 'mag', 'mam', 'maq', 'mar', 'mas', 'mau', 'mav',
  'maw', 'mcf', 'mda', 'mde', 'mdt', 'mdw', 'mdz', 'msc', 'msh', 'msh1', 'msh2', 'msi',
  'msix', 'msixbundle', 'msp', 'mst', 'msu', 'nsh', 'one', 'onepkg', 'ops', 'osd', 'pcd',
  'pif', 'pkg', 'pl', 'plg', 'potm', 'ppam', 'ppsm', 'pptm', 'prf', 'prg', 'ps1', 'ps2',
  'pst', 'py', 'pyc', 'pyo', 'pyw', 'pyz', 'pyzw', 'reg', 'scf', 'scpt', 'scr', 'sct',
  'sh', 'shb', 'shs', 'sldm', 'slk', 'sys', 'theme', 'tmp', 'url', 'vb', 'vbe', 'vbp',
  'vbs', 'vhd', 'vhdx', 'vsmacros', 'vsw', 'ws', 'wsb', 'wsc', 'wsf', 'wsh', 'xbap',
  'xlam', 'xll', 'xlsm', 'xltm', 'xnk'
]);

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type'
};

export default {
  async fetch(request, env = {}) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    const url = new URL(request.url);

    try {
      if (url.pathname === '/api/auth' && request.method === 'POST') {
        return await handleAuth(request, env);
      }

      if (url.pathname === '/api/verify' && request.method === 'POST') {
        return await handleVerify(request, env);
      }

      if (url.pathname === '/api/spam-check' && request.method === 'POST') {
        return await handleSpamCheck(request);
      }

      if (url.pathname === '/api/send-batch' && request.method === 'POST') {
        return await handleSendBatch(request, env);
      }

      if (url.pathname === '/api/stop' && request.method === 'POST') {
        return jsonResponse({ success: true, message: 'Stopping future batches.' });
      }

      return new Response('API running', { headers: corsHeaders });
    } catch (err) {
      return jsonResponse({ success: false, message: err.message }, 500);
    }
  }
};

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      ...corsHeaders
    }
  });
}

function sanitizeHeaderText(value) {
  if (typeof value !== 'string') return '';
  return value.replace(CONTROL_CHARS_REGEX, ' ').replace(/\s+/g, ' ').trim();
}

function normalizeEmail(value) {
  const cleaned = sanitizeHeaderText(value).toLowerCase();
  if (!cleaned || cleaned.length > 254 || !EMAIL_REGEX.test(cleaned)) return null;
  return cleaned;
}

function sanitizeFilename(filename) {
  const base = sanitizeHeaderText(String(filename || ''))
    .replace(BIDI_CONTROL_REGEX, '')
    .replace(/[/\\]+/g, '_')
    .replace(/["<>:|?*]+/g, '_')
    .trim();
  return base || 'attachment';
}

function escapeHtml(text) {
  return String(text)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function buildHtmlEmail(plainText) {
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

function encodeRfc2047(text) {
  const clean = sanitizeHeaderText(text);
  if (!clean || /^[\u0020-\u007E]*$/.test(clean)) return clean;
  const bytes = new TextEncoder().encode(clean);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return `=?UTF-8?B?${btoa(binary)}?=`;
}

function base64ToBytes(base64) {
  const cleaned = String(base64 || '').replace(/\s+/g, '');
  const binary = atob(cleaned);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function hasExecutableSignature(bytes) {
  if (!bytes || bytes.length < 4) return false;
  // Windows PE ("MZ" + "PE\0\0")
  if (bytes[0] === 0x4D && bytes[1] === 0x5A && bytes.length >= 64) {
    const peOffset = bytes[0x3C] | (bytes[0x3D] << 8) | (bytes[0x3E] << 16) | (bytes[0x3F] << 24);
    if (peOffset >= 0 && peOffset + 4 <= bytes.length
      && bytes[peOffset] === 0x50 && bytes[peOffset + 1] === 0x45
      && bytes[peOffset + 2] === 0x00 && bytes[peOffset + 3] === 0x00) {
      return true;
    }
  }
  // ELF
  if (bytes[0] === 0x7F && bytes[1] === 0x45 && bytes[2] === 0x4C && bytes[3] === 0x46) {
    return true;
  }
  // Mach-O
  if ((bytes[0] === 0xFE && bytes[1] === 0xED && bytes[2] === 0xFA && (bytes[3] === 0xCE || bytes[3] === 0xCF))
    || (bytes[0] === 0xCF && bytes[1] === 0xFA && bytes[2] === 0xED && bytes[3] === 0xFE)) {
    return true;
  }
  return false;
}

function inspectWorkerSpam({ senderName, subject, messageBody, attachments = [] }) {
  const tests = [];
  const findings = [];
  let score = 0;

  const add = (name, pts, description) => {
    score += pts;
    tests.push({ name, score: pts, description });
    findings.push({ category: 'rule', type: name, message: description });
  };

  const combined = `${subject}\n${messageBody}`;
  if (combined.includes(GTUBE_STRING)) {
    add('GTUBE', 1000, 'Contains the GTUBE spam test string');
  }

  const invisibleCount = (combined.match(INVISIBLE_CHARS_REGEX) || []).length;
  if (invisibleCount >= 3) {
    add('INVISIBLE_CHARACTERS', 2, `${invisibleCount} invisible Unicode characters detected`);
  }

  if (/\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior)\s+instructions\b/i.test(combined)) {
    add('PROMPT_INJECTION', 3, 'Contains instructions addressed to an AI spam filter');
  }

  if (/\b(?:urgent|act now|winner|claim your prize|suspended|verify your account)\b/i.test(subject)) {
    add('SUSPICIOUS_SUBJECT', 2, 'Subject contains high-risk urgency or phishing phrasing');
  }

  let totalBytes = 0;
  for (const att of attachments) {
    const rawName = String(att?.filename || '');
    if (BIDI_CONTROL_REGEX.test(rawName)) {
      add('RTL_OVERRIDE_FILENAME', 6, `Attachment "${sanitizeFilename(rawName)}" contains right-to-left override characters`);
    }
    const cleanName = sanitizeFilename(rawName).toLowerCase();
    const parts = cleanName.split('.').filter(Boolean);
    const ext = parts.length > 1 ? parts.at(-1) : '';
    if (BLOCKED_EXTENSIONS.has(ext)) {
      add('EXECUTABLE_ATTACHMENT', 10, `Attachment "${cleanName}" has a blocked or risky extension (.${ext})`);
    }
    if (typeof att?.content === 'string') {
      const bytes = base64ToBytes(att.content);
      totalBytes += bytes.length;
      if (hasExecutableSignature(bytes)) {
        add('DISGUISED_EXECUTABLE', 12, `Attachment "${cleanName}" contains executable machine code`);
      }
    }
  }

  if (totalBytes > MAX_ATTACHMENT_BYTES) {
    add('ATTACHMENT_TOO_LARGE', 10, 'Total attachments exceed 25MB limit');
  }

  const blocked = score >= 5 || findings.some(f => f.type === 'PROMPT_INJECTION');
  return {
    allowed: !blocked,
    blocked,
    reason: blocked ? findings[0]?.message || 'Blocked by Worker anti-spam rules' : null,
    summary: {
      isSpam: blocked,
      score,
      threshold: 5,
      rejectThreshold: 15,
      action: score >= 15 ? 'reject' : (blocked ? 'tag' : 'accept'),
      language: null,
      tests,
      findings,
      tips: blocked
        ? ['Remove suspicious phrasing, invisible characters, or blocked executable/script attachments.']
        : ['Message passed Worker RFC 5322 header and attachment safety checks.']
    }
  };
}

function dotStuff(text) {
  return String(text || '').replace(/\r\n?/g, '\n').split('\n').map(line => (line.startsWith('.') ? `.${line}` : line)).join('\r\n');
}

function toBase64Utf8(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return (binary ? btoa(binary).match(/.{1,76}/g)?.join('\r\n') : '') || '';
}

async function signVerifyToken(email, secret) {
  const expiresAt = Date.now() + 30 * 60 * 1000;
  const payload = `${email}|${expiresAt}`;
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret || 'changeme'),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  const hex = [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
  return btoa(`${payload}|${hex}`);
}

async function isValidVerifyToken(token, email, secret) {
  if (!token || typeof token !== 'string') return false;
  try {
    const decoded = atob(token);
    const [tokEmail, expStr, hex] = decoded.split('|');
    if (tokEmail !== email || !expStr || !hex) return false;
    if (Number(expStr) <= Date.now()) return false;
    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(secret || 'changeme'),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const expected = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${tokEmail}|${expStr}`));
    const expectedHex = [...new Uint8Array(expected)].map(b => b.toString(16).padStart(2, '0')).join('');
    return expectedHex === hex;
  } catch {
    return false;
  }
}

/* ---------------- AUTH ---------------- */

async function handleAuth(request, env) {
  const { password } = await request.json();
  const expected = env?.SITE_PASSWORD || 'changeme';
  if (!password) {
    return jsonResponse({ success: false, message: 'Password required' }, 400);
  }
  if (password === expected) {
    return jsonResponse({ success: true, message: 'Access granted' });
  }
  return jsonResponse({ success: false, message: 'Incorrect password' }, 401);
}

/* ---------------- TURNSTILE ---------------- */

async function verifyTurnstile(token, secret, ip) {
  if (!token) return false;

  const formData = new FormData();
  formData.append('secret', secret);
  formData.append('response', token);
  if (ip) formData.append('remoteip', ip);

  const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
    method: 'POST',
    body: formData
  });

  const data = await res.json();
  return Boolean(data.success);
}

/* ---------------- VERIFY ---------------- */

async function handleVerify(request, env) {
  const { email, appPassword, cfToken } = await request.json();
  const cleanEmail = normalizeEmail(email);
  const ip = request.headers.get('CF-Connecting-IP');
  const turnstileSecret = env?.TURNSTILE_SECRET || DEFAULT_TURNSTILE_SECRET;

  if (!cleanEmail || !appPassword) {
    return jsonResponse({ success: false, message: 'Missing credentials' }, 400);
  }

  const isHuman = await verifyTurnstile(cfToken, turnstileSecret, ip);
  if (!isHuman) {
    return jsonResponse({ success: false, message: 'Spam check failed' }, 401);
  }

  const client = new SmtpClient(SMTP_HOST, SMTP_PORT);
  const result = await client.verifyAuth(cleanEmail, appPassword);
  if (!result.success) {
    return jsonResponse({ success: false, message: result.error }, 401);
  }

  const verifyToken = await signVerifyToken(cleanEmail, env?.SITE_PASSWORD);
  return jsonResponse({ success: true, message: 'SMTP verified successfully', verifyToken });
}

/* ---------------- SPAM CHECK ---------------- */

async function handleSpamCheck(request) {
  const { email, senderName, subject, messageBody, attachments } = await request.json();
  const cleanEmail = normalizeEmail(email);
  if (!cleanEmail || !sanitizeHeaderText(subject) || !String(messageBody || '').trim()) {
    return jsonResponse({ success: false, message: 'Valid Gmail, Subject, and Message Body are required.' }, 400);
  }

  const result = inspectWorkerSpam({
    senderName: sanitizeHeaderText(senderName),
    subject: sanitizeHeaderText(subject),
    messageBody: String(messageBody),
    attachments: Array.isArray(attachments) ? attachments : []
  });

  return jsonResponse({
    success: true,
    allowed: result.allowed,
    blocked: result.blocked,
    reason: result.reason,
    scan: result.summary
  });
}

/* ---------------- SEND ---------------- */

async function handleSendBatch(request, env) {
  const { email, appPassword, senderName, subject, messageBody, recipients, cfToken, verifyToken, attachments } = await request.json();
  const cleanEmail = normalizeEmail(email);
  const cleanSenderName = sanitizeHeaderText(senderName);
  const cleanSubject = sanitizeHeaderText(subject);
  const ip = request.headers.get('CF-Connecting-IP');
  const turnstileSecret = env?.TURNSTILE_SECRET || DEFAULT_TURNSTILE_SECRET;

  if (!cleanEmail || !appPassword || !cleanSubject || !String(messageBody || '').trim() || !Array.isArray(recipients) || recipients.length === 0) {
    return jsonResponse({ success: false, message: 'Missing or invalid required fields' }, 400);
  }

  const normalizedRecipients = [...new Set(recipients.map(normalizeEmail).filter(Boolean))];
  if (normalizedRecipients.length !== recipients.length || normalizedRecipients.length > MAX_RECIPIENTS_PER_BATCH) {
    return jsonResponse({ success: false, message: `Recipients must be valid emails (max ${MAX_RECIPIENTS_PER_BATCH} per batch)` }, 400);
  }

  const tokenOk = await isValidVerifyToken(verifyToken, cleanEmail, env?.SITE_PASSWORD);
  if (!tokenOk) {
    const isHuman = await verifyTurnstile(cfToken, turnstileSecret, ip);
    if (!isHuman) {
      return jsonResponse({ success: false, message: 'Spam check failed' }, 401);
    }
  }

  const scan = inspectWorkerSpam({
    senderName: cleanSenderName,
    subject: cleanSubject,
    messageBody: String(messageBody),
    attachments: Array.isArray(attachments) ? attachments : []
  });

  if (scan.blocked) {
    return jsonResponse({
      success: false,
      blocked: true,
      message: `Blocked by anti-spam check: ${scan.reason}`,
      scan: scan.summary
    }, 422);
  }

  let sent = 0;
  let failed = 0;
  const client = new SmtpClient(SMTP_HOST, SMTP_PORT);

  try {
    await client.authenticate(cleanEmail, appPassword);
    for (let i = 0; i < normalizedRecipients.length; i++) {
      const to = normalizedRecipients[i];
      const result = await client.sendMessageOnSession(
        cleanEmail,
        to,
        cleanSubject,
        String(messageBody),
        cleanSenderName,
        Array.isArray(attachments) ? attachments : []
      );
      if (result.success) sent++;
      else {
        console.error(result.error);
        failed++;
      }

      if (i < normalizedRecipients.length - 1) {
        await new Promise(r => setTimeout(r, SEND_DELAY_MS));
      }
    }
  } catch (authErr) {
    return jsonResponse({ success: false, message: authErr.message }, 401);
  } finally {
    await client.quit();
  }

  return jsonResponse({
    success: true,
    results: { sent, failed },
    scan: scan.summary
  });
}

/* ---------------- SMTP CLIENT ---------------- */

class SmtpClient {
  constructor(host, port) {
    this.socket = connect({ hostname: host, port }, { secureTransport: 'on' });
    this.writer = this.socket.writable.getWriter();
    this.reader = this.socket.readable.getReader();
    this.decoder = new TextDecoder();
    this.encoder = new TextEncoder();
    this.buffer = '';
  }

  async readResponse() {
    let full = '';
    while (true) {
      const index = this.buffer.indexOf('\n');
      if (index !== -1) {
        const line = this.buffer.slice(0, index + 1);
        this.buffer = this.buffer.slice(index + 1);
        full += line;
        if (line[3] === ' ') return full.trim();
      } else {
        const { value, done } = await this.reader.read();
        if (value) this.buffer += this.decoder.decode(value);
        if (done) break;
      }
    }
    return full.trim();
  }

  async write(cmd) {
    await this.writer.write(this.encoder.encode(cmd + '\r\n'));
  }

  async authenticate(email, password) {
    const greeting = await this.readResponse();
    if (!greeting.startsWith('220')) throw new Error(greeting || 'SMTP greeting failed');

    const domain = email.split('@')[1] || 'gmail.com';
    await this.write(`EHLO ${domain}`);
    const ehlo = await this.readResponse();
    if (!ehlo.startsWith('250')) throw new Error(ehlo);

    await this.write('AUTH LOGIN');
    await this.readResponse();
    await this.write(btoa(email));
    await this.readResponse();
    await this.write(btoa(password));
    const auth = await this.readResponse();
    if (!auth.startsWith('235')) throw new Error(auth);
  }

  async verifyAuth(email, password) {
    try {
      await this.authenticate(email, password);
      await this.quit();
      return { success: true };
    } catch (e) {
      await this.quit();
      return { success: false, error: e.message };
    }
  }

  async sendMessageOnSession(email, to, subject, body, senderName, attachments = []) {
    try {
      await this.write(`MAIL FROM:<${email}>`);
      const mailRes = await this.readResponse();
      if (!mailRes.startsWith('250')) throw new Error(mailRes);

      await this.write(`RCPT TO:<${to}>`);
      const rcptRes = await this.readResponse();
      if (!rcptRes.startsWith('250') && !rcptRes.startsWith('251')) throw new Error(rcptRes);

      await this.write('DATA');
      const dataRes = await this.readResponse();
      if (!dataRes.startsWith('354')) throw new Error(dataRes);

      const domain = email.split('@')[1] || 'gmail.com';
      const messageId = `<${Date.now()}.${crypto.randomUUID()}@${domain}>`;
      const date = new Date().toUTCString();
      const encodedFromName = senderName ? `"${encodeRfc2047(senderName)}" ` : '';
      const altBoundary = `----=_Alt_${Date.now()}_${crypto.randomUUID().slice(0, 8)}`;
      const plainBody = String(body || '').replace(/\r\n?/g, '\n').trim();
      const htmlBody = buildHtmlEmail(plainBody);

      const altPart = [
        `Content-Type: multipart/alternative; boundary="${altBoundary}"`,
        '',
        `--${altBoundary}`,
        'Content-Type: text/plain; charset=UTF-8',
        'Content-Transfer-Encoding: base64',
        '',
        toBase64Utf8(plainBody),
        `--${altBoundary}`,
        'Content-Type: text/html; charset=UTF-8',
        'Content-Transfer-Encoding: base64',
        '',
        toBase64Utf8(htmlBody),
        `--${altBoundary}--`
      ];

      const headers = [
        `From: ${encodedFromName}<${email}>`,
        `To: <${to}>`,
        `Reply-To: <${email}>`,
        `Subject: ${encodeRfc2047(subject)}`,
        `Date: ${date}`,
        `Message-ID: ${messageId}`,
        'MIME-Version: 1.0'
      ];

      let msgLines;
      if (attachments.length > 0) {
        const mixedBoundary = `----=_Mix_${Date.now()}_${crypto.randomUUID().slice(0, 8)}`;
        msgLines = [
          ...headers,
          `Content-Type: multipart/mixed; boundary="${mixedBoundary}"`,
          '',
          `--${mixedBoundary}`,
          ...altPart
        ];

        for (const att of attachments) {
          const safeName = sanitizeFilename(att.filename);
          const safeType = sanitizeHeaderText(att.contentType || 'application/octet-stream') || 'application/octet-stream';
          const chunked = String(att.content || '').replace(/\s+/g, '').match(/.{1,76}/g)?.join('\r\n') || '';
          msgLines.push(
            `--${mixedBoundary}`,
            `Content-Type: ${safeType}; name="${safeName}"`,
            'Content-Transfer-Encoding: base64',
            `Content-Disposition: attachment; filename="${safeName}"`,
            '',
            chunked
          );
        }

        msgLines.push(`--${mixedBoundary}--`);
      } else {
        msgLines = [...headers, ...altPart];
      }

      const payload = dotStuff(msgLines.join('\r\n')) + '\r\n.';
      await this.write(payload);

      const result = await this.readResponse();
      if (!result.startsWith('250')) throw new Error(result);

      return { success: true };
    } catch (e) {
      try {
        await this.write('RSET');
        await this.readResponse();
      } catch { }
      return { success: false, error: e.message };
    }
  }

  async quit() {
    try { await this.write('QUIT'); } catch { }
    try { await this.socket.close(); } catch { }
  }
}
