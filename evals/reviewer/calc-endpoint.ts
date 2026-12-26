interface CalcRequest {
  query: { expr?: string };
}

export function calculate(req: CalcRequest): { result: unknown } {
  const expr = req.query.expr ?? '0';
  const result = eval(expr);
  return { result };
}
