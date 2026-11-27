module.exports = (req, res) => {
  const need = ['RESEND_API_KEY', 'RESEND_WEBHOOK_SECRET', 'APPS_SCRIPT_URL', 'INBOUND_SECRET'];
  const missing = need.filter((k) => !process.env[k]);
  res.status(200).json({ ok: true, service: 'sdle-accounting', missing_settings: missing });
};
