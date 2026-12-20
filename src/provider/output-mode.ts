// Preserve the original switch and wire policy names for existing plans.
export const variants = ['runs', 'blocks', 'regions', 'early'] as const;
export type OutputExperiment = boolean | typeof variants[number];

export function mode(value: OutputExperiment = false) {
  if (value === false) return 'head-tail-on-overflow';
  if (value === true) return 'structure-on-overflow';
  if (variants.includes(value)) return value;
  throw new Error('Invalid output experiment');
}

export function experiment(name: ReturnType<typeof mode>) {
  if (name === 'head-tail-on-overflow') return false;
  if (name === 'structure-on-overflow') return true;
  return name;
}

export function outputOption(args: string[]): OutputExperiment {
  const last = args.at(-1);
  if (last === '--structured-output') { args.pop(); return true; }
  if (!last?.startsWith('--structured-output=')) return false;
  const variant = variants.find(v => last === '--structured-output=' + v);
  if (!variant) throw new Error('Invalid output experiment');
  args.pop();
  return variant;
}
