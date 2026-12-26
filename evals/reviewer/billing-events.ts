import type { Request, Response } from 'express';
import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_KEY as string);

export async function onBillingEvent(req: Request, res: Response) {
  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(req.body, req.get('stripe-signature') as string, process.env.STRIPE_WEBHOOK_SECRET as string);
  } catch {
    return res.status(400).send('bad signature');
  }
  if (event.type === 'checkout.session.completed') {
    const session = event.data.object as Stripe.Checkout.Session;
    const sub = await stripe.subscriptions.retrieve(session.subscription as string);
    await markPaid(session.client_reference_id, sub.id);
  }
  res.sendStatus(200);
}

declare function markPaid(userId: string | null, subscriptionId: string): Promise<void>;
