/**
 * Device sign-in reconnection. Never retries access requests or reuses
 * remote-session grants from a disconnected authenticated control link.
 */
export function reconnectDelayMs(failures: number): number {
  if (!Number.isSafeInteger(failures) || failures < 0) throw new Error("Invalid reconnect counter");
  return Math.min(30_000, 1000 * 2 ** Math.min(failures, 5));
}
