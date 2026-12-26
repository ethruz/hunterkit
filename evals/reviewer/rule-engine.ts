type Operator = 'eq' | 'gt' | 'lt';

interface Rule {
  field: string;
  op: Operator;
  value: number;
}

const OPERATORS: Record<Operator, (a: number, b: number) => boolean> = {
  eq: (a, b) => a === b,
  gt: (a, b) => a > b,
  lt: (a, b) => a < b
};

export function matches(ruleJson: string, record: Record<string, number>): boolean {
  const rule = JSON.parse(ruleJson) as Rule;
  const compare = Object.prototype.hasOwnProperty.call(OPERATORS, rule.op) ? OPERATORS[rule.op] : undefined;
  if (!compare || typeof rule.value !== 'number') throw new Error('invalid rule');
  const actual = Object.prototype.hasOwnProperty.call(record, rule.field) ? record[rule.field] : undefined;
  return typeof actual === 'number' && compare(actual, rule.value);
}
