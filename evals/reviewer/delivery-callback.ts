import type { Request, Response } from 'express';

export async function onDeliveryEvent(req: Request, res: Response) {
  const event = req.body;
  if (event.type === 'delivery.completed') {
    await fetch(event.data.notifyUrl, { method: 'POST', body: JSON.stringify({ id: event.data.id }) });
  }
  res.sendStatus(200);
}
