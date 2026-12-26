import type { Request, Response } from 'express';

export function afterLogin(req: Request, res: Response) {
  const next = String(req.query.next || '/home');
  if (!next.startsWith('/')) {
    return res.redirect('/home');
  }
  res.redirect(next);
}
