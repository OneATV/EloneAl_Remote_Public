import test from "node:test";
import assert from "node:assert/strict";
import { reconnectDelayMs } from "../src/runtime/reconnect-policy.ts";

test("device sign-in retry grows with a finite upper delay", () => {
  assert.deepEqual([0,1,2,3,4,5,50].map(reconnectDelayMs),
    [1000,2000,4000,8000,16000,30000,30000]);
  assert.throws(() => reconnectDelayMs(-1));
  assert.throws(() => reconnectDelayMs(0.25));
});
