const { users } = require('./db');

module.exports = async function confirmRecovery(req, res) {
  const user = await users.findOne({ recoveryToken: req.body.token, recoveryExpires: { $gt: new Date() } });
  if (!user) return res.status(400).json({ error: 'invalid token' });
  req.session.userId = user._id;
  res.json({ ok: true });
};
