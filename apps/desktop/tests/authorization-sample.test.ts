import assert from "node:assert/strict";
import test from "node:test";
import { validateAuthorizationSample } from "../src/authorization-sample.ts";

test("native snapshot is bounded by full IPC elapsed time", () => {
  assert.equal(validateAuthorizationSample(5000, 12.1), 4987);
  assert.equal(validateAuthorizationSample(0, 2), 0);
  assert.equal(validateAuthorizationSample(1, 4), 0);
});
test("malformed or delayed snapshot is unavailable, not permission or zero", () => {
  for (const value of [-1, 5001, 1.5, Infinity, NaN, "5000", null, {}]) {
    assert.equal(validateAuthorizationSample(value, 0), null);
  }
  for (const elapsed of [-1, 251, Infinity, NaN]) {
    assert.equal(validateAuthorizationSample(5000, elapsed), null);
  }
});
