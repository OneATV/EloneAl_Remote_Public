import assert from "node:assert/strict";
import { test } from "node:test";
import {
  createFrameGuard,
  MAX_FRAME_BYTES,
  MAX_FRAME_WIDTH,
  MAX_FRAME_HEIGHT,
} from "../src/media/frame-guard.ts";

const requestId = "b".repeat(64);
const senderId = "241420740";
const viewerId = "989291071";
const expected = { requestId, senderId, viewerId };
const makeFrame = (overrides: Record<string, unknown> = {}) => ({
  ...expected, sequence: 1, width: 2, height: 2,
  rgba: new Uint8Array(16), ...overrides,
});

test("accepts a bounded valid RGBA frame, copying bytes before canvas use", () => {
  const guard = createFrameGuard(expected);
  const source = new Uint8Array(16);
  source[0] = 42;
  const frame = guard.accept(makeFrame({ rgba: source }));
  assert.ok(frame);
  assert.equal(frame.width, 2);
  assert.equal(frame.height, 2);
  assert.equal(frame.sequence, 1);
  assert.deepEqual([...frame.rgba.slice(0, 2)], [42, 0]);
  source[0] = 99;
  assert.equal(frame.rgba[0], 42);
});

test("rejects a repeated or out-of-order sequence, accepts a later one", () => {
  const guard = createFrameGuard(expected);
  assert.ok(guard.accept(makeFrame({ sequence: 4 })));
  assert.equal(guard.accept(makeFrame({ sequence: 4 })), null);
  assert.equal(guard.accept(makeFrame({ sequence: 3 })), null);
  assert.ok(guard.accept(makeFrame({ sequence: 6 })));
});

test("rejects wrong request, sender and viewer IDs before taking pixels", () => {
  const guard = createFrameGuard(expected);
  assert.equal(guard.accept(makeFrame({ requestId: "a".repeat(64) })), null);
  assert.equal(guard.accept(makeFrame({ senderId: viewerId })), null);
  assert.equal(guard.accept(makeFrame({ viewerId: senderId })), null);
  assert.ok(guard.accept(makeFrame()));
});

test("rejects malformed dimensions and insufficient/oversized pixels", () => {
  const variants: Record<string, unknown>[] = [
    { width: 0 }, { height: 0 }, { width: -1 }, { height: -1 },
    { width: 1.5 }, { height: NaN },
    { width: MAX_FRAME_WIDTH + 1 }, { height: MAX_FRAME_HEIGHT + 1 },
    { width: Infinity }, { sequence: -1 }, { sequence: 1.5 },
    { sequence: Number.MAX_SAFE_INTEGER + 1 },
    { rgba: new Uint8Array(15) }, { rgba: new Uint8Array(17) },
    { rgba: [0, 0, 0, 0] }, { rgba: "not bytes" },
  ];
  for (const invalid of variants) {
    const guard = createFrameGuard(expected);
    assert.equal(guard.accept(makeFrame(invalid)), null, JSON.stringify(invalid));
  }
});

test("rejects strange payloads and invalid view contexts", () => {
  const guard = createFrameGuard(expected);
  for (const invalid of [null, undefined, 0, "frame", {}, [], { ...makeFrame(), rgba: null }]) {
    assert.equal(guard.accept(invalid), null);
  }
  assert.throws(() => createFrameGuard({ ...expected, senderId: viewerId }));
  assert.throws(() => createFrameGuard({ ...expected, requestId: "bad" }));
  assert.throws(() => createFrameGuard({ ...expected, viewerId: "000000000" }));
});

test("closes irreversibly: no frames or restored session from stale packets", () => {
  const guard = createFrameGuard(expected);
  assert.ok(guard.accept(makeFrame()));
  guard.close();
  assert.equal(guard.accept(makeFrame({ sequence: 2 })), null);
  guard.close();
  assert.equal(guard.accept(makeFrame({ sequence: 999 })), null);
});

test("1080p is the hard upper memory bound", () => {
  assert.equal(MAX_FRAME_BYTES, 1920 * 1080 * 4);
  const guard = createFrameGuard(expected);
  const frame = guard.accept({
    ...expected, sequence: 1, width: MAX_FRAME_WIDTH, height: MAX_FRAME_HEIGHT,
    rgba: new Uint8Array(MAX_FRAME_BYTES),
  });
  assert.ok(frame);
  assert.equal(frame.rgba.length, MAX_FRAME_BYTES);
});
