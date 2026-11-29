import assert from "node:assert/strict";
import { test } from "node:test";
import { canStartStage7, parseStage7Screen, parseStage7Result, parseStage7Status, stage7Controller, type Snapshot } from "../src/stage7-candidate-ui.ts";

test("strict native display status and historical result", () => {
  assert.equal(parseStage7Status({ state: "authenticated" }), "authenticated");
  for (const bad of [null, { state: "authorized" }, { state: "finished", grant: true }]) {
    assert.throws(() => parseStage7Status(bad));
  }
  const result = { state: "finished", historical_probe: true, correlation: "ab".repeat(32), operation_ok: false, failure: "signed_time:Io",
    monitor_cleanup_ok: true, control_cleanup_ok: false, data_cleanup_ok: null, authority_stop_ok: null };
  assert.deepEqual(parseStage7Result(result), result);
  assert.throws(() => parseStage7Result({ ...result, operation_ok: "true" }));
  assert.throws(() => parseStage7Result({ ...result, failure: "unexpected:secret" }));
  assert.equal(parseStage7Result({ ...result, failure: "outer_tls_process:Io" }).failure, "outer_tls_process:Io");
  assert.throws(() => parseStage7Result({ ...result, failure: null }));
  assert.equal(parseStage7Result({ ...result, operation_ok: true, failure: null }).failure, null);
  assert.throws(() => parseStage7Result({ ...result, grant: true }));
  for (const correlation of [null, "", "AB".repeat(32), "ab".repeat(31)]) {
    assert.throws(() => parseStage7Result({ ...result, correlation }));
  }
  assert.throws(() => parseStage7Result({ ...result, historical_probe: false }));
  assert.equal(parseStage7Result({ ...result, historical_probe: false, correlation: null }).correlation, null);
});

test("no auto-start, self request, repeat request or repeat collection", async () => {
  const calls: string[] = [];
  let native = "authenticated";
  let latest: Snapshot | undefined;
  const ui = stage7Controller(async (command, args) => {
    calls.push(command);
    if (command === "stage7_request") assert.deepEqual(args, { deviceId: "987654321" });
    if (command === "stage7_status") return { state: native };
    if (command === "stage7_collect") return { state: "finished", historical_probe: true, correlation: "ab".repeat(32),
      operation_ok: false, failure: "signed_time:Io", monitor_cleanup_ok: true, control_cleanup_ok: null,
      data_cleanup_ok: null, authority_stop_ok: false };
  }, "123456789", s => { latest = s; });
  await ui.request("987654321");
  assert.deepEqual(calls, []);
  await ui.start();
  await ui.start();
  await ui.request("123456789");
  await ui.request("not an ID");
  await ui.request("987 654 321");
  await ui.request("987654321");
  native = "finished";
  await ui.refresh();
  await ui.collect();
  await ui.collect();
  assert.equal(latest?.state, "collected");
  assert.equal(latest?.result?.operation_ok, false);
  assert.equal(calls.filter(x => x === "stage7_start").length, 1);
  assert.equal(calls.filter(x => x === "stage7_request").length, 1);
  assert.equal(calls.filter(x => x === "stage7_collect").length, 1);
});

test("stop during unresolved start cannot be undone by late completion", async () => {
  let resolveStart!: () => void;
  const start = new Promise<void>(resolve => { resolveStart = resolve; });
  const calls: string[] = [];
  let latest: Snapshot | undefined;
  const ui = stage7Controller(async command => {
    calls.push(command);
    if (command === "stage7_start") return start;
    if (command === "stage7_status") return { state: "authenticated" };
  }, "123456789", s => { latest = s; });
  const pending = ui.start();
  await ui.refresh();
  assert.equal(calls.includes("stage7_status"), false);
  await ui.stop();
  resolveStart();
  await pending;
  await ui.request("987654321");
  assert.equal(latest?.state, "stopping");
  assert.equal(calls.filter(x => x === "stage7_stop").length, 1);
  assert.equal(calls.includes("stage7_request"), false);
});

test("invalid status closes positive controls and requests native stop", async () => {
  const calls: string[] = [];
  let latest: Snapshot | undefined;
  const ui = stage7Controller(async command => {
    calls.push(command);
    if (command === "stage7_status") return { state: "live_grant" };
  }, "123456789", s => { latest = s; });
  await ui.start();
  assert.equal(latest?.state, "error");
  assert.ok(calls.includes("stage7_stop"));
  await ui.request("987654321");
  assert.equal(calls.includes("stage7_request"), false);
});

test("failed Stop can be retried without reopening the positive lane", async () => {
  const calls: string[] = [];
  let attempts = 0;
  let latest: Snapshot | undefined;
  const ui = stage7Controller(async command => {
    calls.push(command);
    if (command === "stage7_stop" && ++attempts === 1) throw new Error("IPC failure");
    if (command === "stage7_status") return { state: attempts > 1 ? "finished" : "authenticated" };
  }, "123456789", s => { latest = s; });
  await ui.start();
  await ui.stop();
  assert.equal(latest?.state, "error");
  assert.equal(latest?.stopUnconfirmed, true);
  await ui.request("987654321");
  await ui.start();
  await ui.stop();
  assert.equal(latest?.state, "finished");
  assert.equal(latest?.stopUnconfirmed, false);
  assert.equal(attempts, 2);
  assert.equal(calls.filter(x => x === "stage7_start").length, 1);
  assert.equal(calls.includes("stage7_request"), false);
});

test("outstanding Stop is not duplicated by repeated clicks", async () => {
  let resolveStop!: () => void;
  const stopping = new Promise<void>(resolve => { resolveStop = resolve; });
  let calls = 0;
  const ui = stage7Controller(async command => {
    if (command === "stage7_stop") { calls++; return stopping; }
    if (command === "stage7_status") return { state: "authenticated" };
  }, "123456789", () => {});
  await ui.start();
  const first = ui.stop();
  await ui.stop();
  assert.equal(calls, 1);
  resolveStop();
  await first;
  await ui.stop();
  assert.equal(calls, 1);
});

test("clean collection permits a fresh explicit run, not reuse of history", async () => {
  const calls: string[] = [];
  let native = "authenticated";
  let latest: Snapshot | undefined;
  const ui = stage7Controller(async command => {
    calls.push(command);
    if (command === "stage7_status") return { state: native };
    if (command === "stage7_collect") return { state: "finished", historical_probe: true,
      correlation: "ab".repeat(32), operation_ok: true, failure: null, monitor_cleanup_ok: true,
      control_cleanup_ok: true, data_cleanup_ok: true, authority_stop_ok: true };
  }, "123456789", s => { latest = s; });
  await ui.start();
  await ui.request("987654321");
  native = "finished";
  await ui.refresh();
  await ui.collect();
  assert.ok(latest && canStartStage7(latest));
  assert.equal(calls.filter(x => x === "stage7_start").length, 1);
  native = "authenticated";
  await ui.start();
  assert.equal(latest?.result, null);
  assert.equal(latest?.requested, false);
  await ui.request("987654321");
  assert.equal(calls.filter(x => x === "stage7_start").length, 2);
  assert.equal(calls.filter(x => x === "stage7_request").length, 2);
});

test("uncertain cleanup does not permit a new run", async () => {
  const calls: string[] = [];
  let native = "authenticated";
  let latest: Snapshot | undefined;
  const ui = stage7Controller(async command => {
    calls.push(command);
    if (command === "stage7_status") return { state: native };
    if (command === "stage7_collect") return { state: "finished", historical_probe: true,
      correlation: "ab".repeat(32), operation_ok: true, failure: null, monitor_cleanup_ok: true,
      control_cleanup_ok: true, data_cleanup_ok: false, authority_stop_ok: true };
  }, "123456789", s => { latest = s; });
  await ui.start();
  native = "finished";
  await ui.refresh();
  await ui.collect();
  assert.ok(latest && !canStartStage7(latest));
  await ui.start();
  assert.equal(calls.filter(x => x === "stage7_start").length, 1);
});

test("JPEG envelope checks length, padding and dimensions before decoding", () => {
  // Minimal structural baseline marker fixture, not a decodable photo.
  const jpeg = Uint8Array.from([255,216,255,192,0,11,8,2,208,5,0,1,1,17,0,255,218,0,2,255,217]);
  const bytes = new Uint8Array(115200);
  new DataView(bytes.buffer).setUint32(0,jpeg.length,true);
  bytes.set(jpeg,4);
  function encoded() {
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary);
  }
  const valid = encoded();
  const frame = parseStage7Screen(valid);
  assert.equal(frame.width,1280);
  assert.equal(frame.height,720);
  assert.deepEqual(frame.jpeg,jpeg);
  assert.throws(() => parseStage7Screen(valid.slice(1)));
  bytes[4+9]=6;
  assert.throws(() => parseStage7Screen(encoded()));
  bytes[4+9]=5;
  bytes[bytes.length-1]=1;
  assert.throws(() => parseStage7Screen(encoded()));
  const result = {state:"finished",historical_probe:true,correlation:"ab".repeat(32),
    operation_ok:true,failure:null,monitor_cleanup_ok:true,control_cleanup_ok:true,
    data_cleanup_ok:true,authority_stop_ok:true,screen_jpeg:valid};
  assert.equal(parseStage7Result(result).screen_jpeg,valid);
  assert.throws(() => parseStage7Result({...result,screen_jpeg:"AA=="}));
  assert.throws(() => parseStage7Result({...result,operation_ok:false,failure:"pair:Io"}));
});
