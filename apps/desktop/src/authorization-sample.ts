// Diagnostic only: never use UI data as a capability or authorization decision.
// Subtract the full measured IPC round trip conservatively; the native
// clock is authoritative. A slow/malformed sample is unavailable, not zero.
export function validateAuthorizationSample(value: unknown, elapsedMs: number): number | null {
  if (typeof value !== "number" || !Number.isSafeInteger(value) ||
      value < 0 || value > 5000 ||
      !Number.isFinite(elapsedMs) || elapsedMs < 0 || elapsedMs > 250) {
    return null;
  }
  return Math.max(0, value - Math.ceil(elapsedMs));
}
