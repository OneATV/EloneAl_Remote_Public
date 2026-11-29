import assert from "node:assert/strict";
import { test } from "node:test";
import { formatDeviceId, normalizeDeviceId } from "../src/device-id.ts";

test("accepts exact and grouped IDs without changing their digits", () => {
  for (const input of ["241420740", "241 420 740", "241-420-740", " 241420740 "]) {
    assert.equal(normalizeDeviceId(input), "241420740");
    assert.equal(formatDeviceId(input), "241 420 740");
  }
});

test("rejects malformed IDs instead of extracting digits from arbitrary text", () => {
  for (const input of ["", "041420740", "24142074", "2414207400", "241-420 740",
    "241 42 0740", "ID: 241420740", "241420740\nquit", "２４１４２０７４０"]) {
    assert.equal(normalizeDeviceId(input), "", input);
    assert.equal(formatDeviceId(input), "", input);
  }
});
