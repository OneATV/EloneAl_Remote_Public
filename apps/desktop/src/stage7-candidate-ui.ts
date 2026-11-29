// Disconnected Stage 7 UI composition. No Tauri import, live caller,
// timer, browser acceptance or legacy fallback. Native code is authoritative.
import { normalizeDeviceId } from "./device-id.ts";
import type { RenderedFrame } from "./media/frame-guard.ts";

const SCREEN_ENVELOPE_BYTES = 115200;
const SCREEN_ENCODED_BYTES = 153600;

// Check baseline JPEG dimensions before asking the browser decoder to
// allocate image storage. Only the bounded authenticated envelope is read.
export function parseStage7Screen(encoded: string): { jpeg: Uint8Array; width: number; height: number } {
  if (encoded.length !== SCREEN_ENCODED_BYTES || !/^[A-Za-z0-9+/]+$/.test(encoded)) throw new Error("Invalid screen envelope");
  const binary = atob(encoded);
  if (binary.length !== SCREEN_ENVELOPE_BYTES) throw new Error("Invalid screen length");
  const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
  const length = new DataView(bytes.buffer).getUint32(0, true);
  if (length < 12 || length > SCREEN_ENVELOPE_BYTES - 4) throw new Error("Invalid JPEG length");
  if (bytes.subarray(4 + length).some(b => b !== 0)) throw new Error("Invalid JPEG padding");
  const jpeg = bytes.slice(4, 4 + length);
  if (jpeg[0] !== 255 || jpeg[1] !== 216 || jpeg[length - 2] !== 255 || jpeg[length - 1] !== 217) throw new Error("Invalid JPEG markers");
  const view = new DataView(jpeg.buffer);
  let offset = 2;
  let width = 0, height = 0;
  while (offset + 4 <= length) {
    if (jpeg[offset++] !== 255) throw new Error("Invalid JPEG segment");
    while (offset < length && jpeg[offset] === 255) offset++;
    const marker = jpeg[offset++];
    if (offset + 2 > length || marker === 0 || marker === 216 || marker === 217) throw new Error("Invalid JPEG segment");
    const size = view.getUint16(offset);
    if (size < 2 || offset + size > length) throw new Error("Invalid JPEG segment length");
    if (marker === 192) {
      if (width || size < 8 || jpeg[offset + 2] !== 8) throw new Error("Invalid baseline JPEG");
      height = view.getUint16(offset + 3);
      width = view.getUint16(offset + 5);
      if (width < 1 || width > 1280 || height < 1 || height > 720) throw new Error("JPEG dimensions exceed bounds");
    } else if (marker >= 192 && marker <= 207 && ![196, 200, 204].includes(marker)) {
      throw new Error("Unsupported JPEG coding");
    }
    if (marker === 218) {
      if (!width || !height) throw new Error("Missing JPEG dimensions");
      return { jpeg, width, height };
    }
    offset += size;
  }
  throw new Error("Missing JPEG scan");
}

export async function decodeStage7Screen(encoded: string): Promise<RenderedFrame> {
  const { jpeg, width, height } = parseStage7Screen(encoded);
  const bitmap = await createImageBitmap(new Blob([new Uint8Array(jpeg)], { type: "image/jpeg" }));
  try {
    if (bitmap.width !== width || bitmap.height !== height) throw new Error("JPEG dimension mismatch");
    const canvas = document.createElement("canvas");
    canvas.width = width; canvas.height = height;
    const ctx = canvas.getContext("2d", { alpha: false });
    if (!ctx) throw new Error("Canvas unavailable");
    ctx.drawImage(bitmap, 0, 0);
    const rgba = ctx.getImageData(0, 0, width, height).data;
    return { width, height, sequence: 1, rgba };
  } finally { bitmap.close(); }
}

export type NativeState = "idle" | "connecting" | "authenticated" | "pending" |
  "diagnostic" | "stopping" | "finished" | "retired";
export type UiState = NativeState | "collecting" | "collected" | "error";
export type HistoricalResult = {
  state: "finished";
  historical_probe: boolean;
  correlation: string | null;
  operation_ok: boolean;
  failure: string | null;
  monitor_cleanup_ok: boolean;
  control_cleanup_ok: boolean | null;
  data_cleanup_ok: boolean | null;
  authority_stop_ok: boolean | null;
  screen_jpeg?: string;
};
type Invoke = (command: string, args?: Record<string, unknown>) => Promise<unknown>;

const nativeStates: readonly NativeState[] = [
  "idle", "connecting", "authenticated", "pending", "diagnostic",
  "stopping", "finished", "retired",
];

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("Invalid native response");
  }
  return value as Record<string, unknown>;
}

export function parseStage7Status(value: unknown): NativeState {
  const r = record(value);
  if (Object.keys(r).length !== 1 || !nativeStates.includes(r.state as NativeState)) {
    throw new Error("Invalid Stage 7 status");
  }
  return r.state as NativeState;
}

export function parseStage7Result(value: unknown): HistoricalResult {
  const r = record(value);
  const required = ["historical_probe", "operation_ok", "monitor_cleanup_ok"] as const;
  const nullable = ["control_cleanup_ok", "data_cleanup_ok", "authority_stop_ok"] as const;
  const hasScreen = Object.hasOwn(r, "screen_jpeg");
  if (Object.keys(r).length !== (hasScreen ? 10 : 9) || r.state !== "finished" ||
      (hasScreen && (r.operation_ok !== true || r.historical_probe !== true ||
        typeof r.screen_jpeg !== "string" || r.screen_jpeg.length !== SCREEN_ENCODED_BYTES ||
        !/^[A-Za-z0-9+/]+$/.test(r.screen_jpeg))) ||
      (r.operation_ok === true ? r.failure !== null : typeof r.failure !== "string" ||
        !/^(windows_session|identity|winsock|signed_time|trusted_clock|local_certificate|relay_identity|authority_discovery|clock_reservation|control_connect|control_consent|control_upgrade|control_challenge|control_proof|control_welcome|control_command|outer_check|outer_tcp_write|outer_tls_output|outer_tls_verify|outer_ws_write|outer_ws_parse|outer_tls_plain|outer_tcp_read|outer_tls_record|outer_tls_process|outer_tcp_wait|pair):(State|Clock|Cancelled|Io)$/.test(r.failure)) ||
      required.some(key => typeof r[key] !== "boolean") ||
      (r.historical_probe === true
        ? typeof r.correlation !== "string" || !/^[0-9a-f]{64}$/.test(r.correlation)
        : r.correlation !== null) ||
      nullable.some(key => r[key] !== null && typeof r[key] !== "boolean")) {
    throw new Error("Invalid Stage 7 result");
  }
  return {
    state: "finished",
    historical_probe: r.historical_probe as boolean,
    correlation: r.correlation as string | null,
    operation_ok: r.operation_ok as boolean,
    failure: r.failure as string | null,
    monitor_cleanup_ok: r.monitor_cleanup_ok as boolean,
    control_cleanup_ok: r.control_cleanup_ok as boolean | null,
    data_cleanup_ok: r.data_cleanup_ok as boolean | null,
    authority_stop_ok: r.authority_stop_ok as boolean | null,
    ...(hasScreen ? { screen_jpeg: r.screen_jpeg as string } : {}),
  };
}

export function canStartStage7(snapshot: Snapshot): boolean {
  if (snapshot.state === "idle" && !snapshot.started) return true;
  const result = snapshot.result;
  return snapshot.state === "collected" && !snapshot.stopUnconfirmed && result !== null &&
    result.monitor_cleanup_ok && result.control_cleanup_ok !== false &&
    result.data_cleanup_ok !== false && result.authority_stop_ok !== false;
}

export type Snapshot = {
  state: UiState;
  started: boolean;
  requested: boolean;
  stopUnconfirmed: boolean;
  result: HistoricalResult | null;
  message: string;
};

// The caller must supply an explicitly admitted native bridge. This
// source module never registers commands or starts anything on creation.
export function stage7Controller(invoke: Invoke, ownId: string, publish: (s: Snapshot) => void) {
  let snapshot: Snapshot = {
    state: "idle", started: false, requested: false, stopUnconfirmed: false, result: null, message: "",
  };
  let revision = 0;
  let disposed = false;
  let reading = false;
  let positiveInFlight = false;
  let stopIssued = false;
  let startAcknowledged = false;
  let stopAcknowledged = false;
  let stopInFlight: Promise<void> | null = null;
  function set(delta: Partial<Snapshot>) {
    snapshot = { ...snapshot, ...delta };
    if (!disposed) publish({ ...snapshot });
  }
  function current(n: number) { return !disposed && n === revision; }
  async function stopNative() {
    // The positive lane of this run is closed on the first attempt.
    // Only the idempotent negative command can be retried if IPC fails.
    stopIssued = true;
    if (stopAcknowledged) return;
    if (stopInFlight) return stopInFlight;
    const pending = (async () => {
      try {
        await invoke("stage7_stop");
        stopAcknowledged = true;
        set({ stopUnconfirmed: false });
      } catch {
        set({ state: "error", stopUnconfirmed: true,
          message: "Локальная остановка не подтверждена. Повторите остановку или закройте приложение." });
      }
    })();
    stopInFlight = pending;
    try {
      await pending;
    } finally {
      stopInFlight = null;
    }
  }
  async function fail(message: string) {
    revision++;
    set({ state: "error", message });
    await stopNative();
  }
  async function refresh() {
    if (disposed || reading || !snapshot.started || (!startAcknowledged && !stopAcknowledged) ||
        ["finished", "retired", "collecting", "collected", "error"].includes(snapshot.state)) return;
    reading = true;
    const n = revision;
    try {
      const state = parseStage7Status(await invoke("stage7_status"));
      if (!current(n)) return;
      if (state === "idle") throw new Error("Unexpected idle");
      // Once cancellation is requested, a stale positive snapshot
      // cannot re-enable actions. A finished result is still history.
      if ((stopIssued || snapshot.state === "stopping") && state !== "finished" && state !== "retired") return;
      set({ state });
    } catch {
      if (current(n)) await fail("Состояние диагностики не подтверждено. Запрошена остановка.");
    } finally {
      reading = false;
    }
  }
  async function start() {
    if (disposed || !canStartStage7(snapshot) || reading || positiveInFlight || stopInFlight ||
        !/^[1-9][0-9]{8}$/.test(ownId)) return;
    const n = ++revision;
    stopIssued = false;
    stopAcknowledged = false;
    startAcknowledged = false;
    positiveInFlight = true;
    set({ state: "connecting", started: true, requested: false, stopUnconfirmed: false, result: null, message: "" });
    try {
      await invoke("stage7_start");
      startAcknowledged = true;
      if (current(n)) await refresh();
    } catch {
      if (current(n)) await fail("Не удалось запустить диагностику.");
    } finally {
      positiveInFlight = false;
    }
  }
  async function request(input: string) {
    const id = normalizeDeviceId(input);
    if (disposed || stopIssued || positiveInFlight || snapshot.state !== "authenticated" ||
        snapshot.requested || !id || id === ownId) return;
    const n = ++revision;
    positiveInFlight = true;
    // One outgoing attempt in this finite diagnostic UI. Local IPC
    // acknowledgement is not remote consent or a live authorization.
    set({ requested: true, state: "pending", message: "Запрос передаётся локальному агенту." });
    try {
      await invoke("stage7_request", { deviceId: id });
      if (current(n)) {
        set({ message: "Команда принята локально; ожидаем состояние нативного агента." });
        await refresh();
      }
    } catch {
      if (current(n)) await fail("Запрос отклонён или недоступен. Запрошена остановка.");
    } finally {
      positiveInFlight = false;
    }
  }
  async function stop() {
    if (disposed || !snapshot.started || stopAcknowledged || stopInFlight ||
        ["finished", "retired", "collecting", "collected"].includes(snapshot.state) ||
        (snapshot.state === "error" && !snapshot.stopUnconfirmed)) return;
    revision++;
    set({ state: "stopping", stopUnconfirmed: false,
      message: "Запрошена локальная остановка; ожидаем завершения." });
    await stopNative();
    await refresh();
  }
  async function collect() {
    if (disposed || snapshot.state !== "finished") return;
    const n = ++revision;
    set({ state: "collecting" });
    try {
      const result = parseStage7Result(await invoke("stage7_collect"));
      if (current(n)) set({ state: "collected", result, message: "Подключение завершено." });
    } catch {
      if (current(n)) await fail("Исторический результат недоступен; повторное получение не предусмотрено.");
    }
  }
  function dispose() {
    if (disposed) return;
    disposed = true;
    revision++;
    if (snapshot.started && snapshot.state !== "collected" && !stopAcknowledged) {
      // If an earlier Stop is already outstanding, allow one final
      // idempotent retry on rejection after disposal.
      const outstanding = stopInFlight;
      if (outstanding) void outstanding.then(() => {
        if (!stopAcknowledged) void stopNative();
      });
      else void stopNative();
    }
  }
  return { start, request, stop, refresh, collect, dispose };
}
