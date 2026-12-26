const crypto = require('crypto');
const { invites } = require('./db');

module.exports = async function acceptInvite(req, res) {
  const token = req.body.token;
  if (typeof token !== 'string' || !/^[a-f0-9]{64}$/.test(token)) {
    return res.status(400).json({ error: 'invalid token' });
  }
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const invite = await invites.findOne({ tokenHash, usedAt: null });
  if (!invite) return res.status(400).json({ error: 'invalid token' });
  res.json({ team: invite.team });
};
