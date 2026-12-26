interface ForwardRequest {
  body: { targetUrl: string; payload: unknown };
}

export async function forwardWebhook(req: ForwardRequest) {
  const res = await fetch(req.body.targetUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(req.body.payload)
  });
  return { status: res.status };
}
