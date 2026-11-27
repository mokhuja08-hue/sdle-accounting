// Receives Resend "email.received" webhooks, pulls the invoice attachments,
// and hands them to the Apps Script invoice pipeline (Drive + Wafeq).
const crypto = require('crypto');

function readRaw(req) {
  if (req.readableEnded && req.body !== undefined) {
    const b = req.body;
    return Promise.resolve(Buffer.isBuffer(b) ? b : Buffer.from(typeof b === 'string' ? b : JSON.stringify(b)));
  }
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (d) => chunks.push(d));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

// Standard Svix signature check (Resend webhooks are signed with Svix).
function verify(raw, headers, secret) {
  const id = headers['svix-id'];
  const ts = headers['svix-timestamp'];
  const sigs = headers['svix-signature'];
  if (!id || !ts || !sigs || !secret) return false;
  if (Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false;
  const key = Buffer.from(secret.replace(/^whsec_/, ''), 'base64');
  const expected = crypto
    .createHmac('sha256', key)
    .update(`${id}.${ts}.${raw.toString('utf8')}`)
    .digest('base64');
  return sigs.split(' ').some((s) => {
    const [v, sig] = s.split(',');
    if (v !== 'v1' || !sig) return false;
    const a = Buffer.from(sig);
    const b = Buffer.from(expected);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  });
}

async function resend(path) {
  const r = await fetch('https://api.resend.com' + path, {
    headers: { Authorization: 'Bearer ' + process.env.RESEND_API_KEY },
  });
  if (!r.ok) throw new Error('Resend ' + path + ' -> ' + r.status);
  return r.json();
}

function wanted(a) {
  const type = (a.content_type || '').toLowerCase();
  if (type === 'application/pdf') return true;
  const isImage = /^image\/(png|jpe?g)$/.test(type);
  return isImage && a.content_disposition === 'attachment' && (a.size || 0) > 30000;
}

// The address an invoice is sent to says who paid it (and which Wafeq account it books to).
const DOMAIN = (process.env.INBOUND_DOMAIN || 'mail.sdleladders.com').toLowerCase();
const ROUTES = {
  acc220: { payer: 'Mohammed', account: '220' },
  acc221: { payer: 'Rakan', account: '221' },
  acc1114: { payer: 'Company bank account', account: '1114' },
};

function route(addresses) {
  for (const raw of addresses || []) {
    const m = String(raw).toLowerCase().match(/([a-z0-9._+-]+)@([a-z0-9.-]+)/);
    if (m && m[2] === DOMAIN && ROUTES[m[1]]) return Object.assign({ address: m[0] }, ROUTES[m[1]]);
  }
  return null;
}

module.exports = async (req, res) => {
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST only' });

  const raw = await readRaw(req);
  if (!verify(raw, req.headers, process.env.RESEND_WEBHOOK_SECRET)) {
    // Diagnostics only (no secret values): helps tell a wrong secret from a re-read body.
    const s = process.env.RESEND_WEBHOOK_SECRET || '';
    return res.status(401).json({
      error: 'bad signature',
      raw_bytes: raw.length,
      body_prebuffered: req.body !== undefined,
      secret_prefix_ok: s.startsWith('whsec_'),
      secret_len: s.length,
      has_headers: !!(req.headers['svix-id'] && req.headers['svix-timestamp'] && req.headers['svix-signature']),
    });
  }

  const event = JSON.parse(raw.toString('utf8'));
  if (event.type !== 'email.received') return res.status(200).json({ ignored: event.type });

  try {
    const emailId = event.data.email_id;
    const target = route([].concat(event.data.received_for || [], event.data.to || []));
    if (!target) return res.status(200).json({ ignored: 'address not used for accounting' });
    const email = await resend('/emails/receiving/' + emailId);
    const list = await resend('/emails/receiving/' + emailId + '/attachments');
    const meta = {};
    (email.attachments || []).forEach((a) => (meta[a.id] = a));

    const attachments = [];
    for (const a of list.data || []) {
      const m = Object.assign({}, meta[a.id] || {}, a);
      if (!wanted(m) || !a.download_url) continue;
      const f = await fetch(a.download_url);
      if (!f.ok) throw new Error('download ' + a.filename + ' -> ' + f.status);
      const buf = Buffer.from(await f.arrayBuffer());
      attachments.push({
        filename: a.filename,
        content_type: m.content_type,
        base64: buf.toString('base64'),
      });
    }

    const payload = {
      secret: process.env.INBOUND_SECRET,
      email_id: emailId,
      payer: target.payer,
      payer_account: target.account,
      sent_to: target.address,
      from: email.from,
      to: email.to,
      subject: email.subject,
      received_at: email.created_at || event.created_at,
      text: (email.text || '').slice(0, 4000),
      attachments,
    };

    const r = await fetch(process.env.APPS_SCRIPT_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain;charset=utf-8' },
      body: JSON.stringify(payload),
      redirect: 'follow',
    });
    const out = await r.text();
    if (!r.ok) throw new Error('apps script -> ' + r.status);
    return res.status(200).json({ ok: true, attachments: attachments.length, result: out.slice(0, 500) });
  } catch (e) {
    // Non-2xx makes Resend retry; the Apps Script side de-duplicates by email_id.
    return res.status(502).json({ error: String(e.message || e) });
  }
};

// Keep the body untouched so the Svix signature is checked against the exact bytes.
module.exports.config = { api: { bodyParser: false } };
