export interface CorrelationBounds { readonly lower: number; readonly upper: number; }
export function boundedGaussianSupport(sum: number, count: number, bounds: CorrelationBounds | undefined, threshold = 0.95): { status: "SUPPORTED" | "INDETERMINATE"; lower: number; upper: number } {
  const unknown = {status:"INDETERMINATE" as const,lower:0,upper:1};
  if (!bounds || !Number.isFinite(sum) || !Number.isSafeInteger(count) || count < 1 || !Number.isFinite(bounds.lower) || !Number.isFinite(bounds.upper) || bounds.lower < 0 || bounds.upper > 1 || bounds.lower > bounds.upper || !Number.isFinite(threshold) || threshold <= .5 || threshold >= 1) return unknown;
  const probability = (rho: number) => 1/(1+Math.exp(-2*sum/(1+(count-1)*rho)));
  const a=probability(bounds.lower), b=probability(bounds.upper);
  const lower=Math.min(a,b), upper=Math.max(a,b);
  return {status:lower>=threshold?"SUPPORTED":"INDETERMINATE",lower,upper};
}
