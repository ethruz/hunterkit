import type { Request, Response } from 'express';

const TOKEN_URL = process.env.SSO_TOKEN_URL as string;

export async function ssoCallback(req: Request & { session: any }, res: Response) {
  const { code, state } = req.query;
  if (typeof code !== 'string' || typeof state !== 'string' || state !== req.session.ssoState) {
    return res.status(400).send('invalid request');
  }
  delete req.session.ssoState;
  const tokenRes = await fetch(TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code, client_id: process.env.SSO_CLIENT_ID as string })
  });
  if (!tokenRes.ok) return res.status(502).send('sign-in failed');
  req.session.tokens = await tokenRes.json();
  res.redirect('/home');
}
