import type { Request, Response } from 'express';

const APP_ORIGIN = new URL(process.env.APP_ORIGIN as string).origin;

export function continueAfterSignin(req: Request, res: Response) {
  const raw = typeof req.query.continue === 'string' ? req.query.continue : '/home';
  let target = '/home';
  try {
    const parsed = new URL(raw, APP_ORIGIN);
    if (parsed.origin === APP_ORIGIN) target = parsed.pathname + parsed.search;
  } catch {
    target = '/home';
  }
  res.redirect(target);
}
