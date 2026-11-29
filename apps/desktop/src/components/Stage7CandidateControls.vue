<script setup lang="ts">
// Feature-selected offline integration; native admission is authoritative.
import { computed, onBeforeUnmount, ref, watch } from "vue";
import type { RenderedFrame } from "../media/frame-guard";
import { normalizeDeviceId } from "../device-id";
import RemoteViewer from "./RemoteViewer.vue";
import { canStartStage7, decodeStage7Screen, stage7Controller, type Snapshot } from "../stage7-candidate-ui";

const props = defineProps<{
  ownId: string;
  enabled: boolean;
  invokeNative: (command: string, args?: Record<string, unknown>) => Promise<unknown>;
}>();
const view = ref<Snapshot>({ state: "idle", started: false, requested: false, stopUnconfirmed: false, result: null, message: "" });
const target = ref("");
const screen = ref<RenderedFrame | null>(null);
const screenError = ref(false);
let lastSequence = 0;
let frameReading = false;
let frameTimer: ReturnType<typeof setInterval> | undefined;
let frameGeneration = 0;
const live = computed(() => view.value.state === "diagnostic");
async function readLiveFrame() {
  if (frameReading || !live.value) return;
  frameReading = true;
  const generation = frameGeneration;
  try {
    const reply = await props.invokeNative("stage7_screen", { after: lastSequence });
    if (generation !== frameGeneration || !live.value || reply === null) return;
    if (typeof reply !== "object" || Array.isArray(reply)) throw new Error("Invalid frame");
    const value = reply as Record<string, unknown>;
    if (typeof value.sequence !== "number" || !Number.isSafeInteger(value.sequence) ||
        value.sequence <= lastSequence || typeof value.screen_jpeg !== "string") throw new Error("Invalid frame");
    const frame = await decodeStage7Screen(value.screen_jpeg);
    if (generation === frameGeneration && live.value) {
      lastSequence = value.sequence;
      screen.value = { ...frame, sequence: value.sequence };
      screenError.value = false;
    }
  } catch { if (generation === frameGeneration && live.value) screenError.value = true; }
  finally { frameReading = false; }
}
watch(live, active => {
  frameGeneration++;
  if (frameTimer !== undefined) { clearInterval(frameTimer); frameTimer = undefined; }
  if (active) {
    lastSequence = 0; screen.value = null;
    frameTimer = setInterval(() => { void readLiveFrame(); }, 100);
    void readLiveFrame();
  } else { screen.value = null; lastSequence = 0; }
});
watch(() => view.value.result?.screen_jpeg, async (encoded, _, onCleanup) => {
  let current = true;
  onCleanup(() => { current = false; });
  screen.value = null; screenError.value = false;
  if (!encoded) return;
  try {
    const frame = await decodeStage7Screen(encoded);
    if (current) screen.value = frame;
  } catch { if (current) screenError.value = true; }
});
const controller = stage7Controller(props.invokeNative, props.ownId, s => { view.value = s; });
const labels = {
  idle: "Не запущено", connecting: "Подключение", authenticated: "Устройство аутентифицировано",
  pending: "Ожидание решения или обработки запроса", diagnostic: "Подключение активно",
  stopping: "Остановка запрошена", finished: "Работа агента завершена", retired: "Запуск закрыт",
  collecting: "Получение результата", collected: "Исторический результат получен", error: "Ошибка диагностики",
};
const canStart = computed(() => props.enabled && canStartStage7(view.value) && /^[1-9][0-9]{8}$/.test(props.ownId));
const canRequest = computed(() => view.value.state === "authenticated" && !view.value.requested &&
  !!normalizeDeviceId(target.value) && normalizeDeviceId(target.value) !== props.ownId);
const canStop = computed(() => view.value.stopUnconfirmed || ["connecting", "authenticated", "pending", "diagnostic"].includes(view.value.state));
let timer: ReturnType<typeof setInterval> | undefined;
function start() {
  if (!canStart.value) return;
  if (timer !== undefined) { clearInterval(timer); timer = undefined; }
  void controller.start();
  // Display snapshots only, not server clock or authorization renewal.
  if (view.value.state === "connecting") timer = setInterval(() => {
    if (["finished", "retired", "collected"].includes(view.value.state)) {
      if (view.value.state === "finished") void controller.collect();
      clearInterval(timer); timer = undefined; return;
    }
    void controller.refresh();
  }, 500);
}
onBeforeUnmount(() => {
  if (timer !== undefined) clearInterval(timer);
  if (frameTimer !== undefined) clearInterval(frameTimer);
  frameGeneration++;
  controller.dispose();
});
const resultLabel = (value: boolean | null) => value === null ? "Нет результата" : value ? "Да" : "Нет";
</script>

<template>
  <section class="card connect-card" aria-label="Диагностическое подключение Stage 7">
    <div class="section-kicker">УДАЛЁННЫЙ ДОСТУП</div>
    <h2>Защищённое подключение к рабочему столу</h2>
    <p role="status">{{ enabled ? labels[view.state] : "Сетевой запуск недоступен" }}</p>
    <button type="button" class="primary" :disabled="!canStart" @click="start">
      {{ view.state === 'collected' ? 'Подключиться снова' : 'Войти в сеть' }}
    </button>
    <form @submit.prevent="controller.request(target)">
      <label for="stage7-target">ID другого компьютера</label>
      <input id="stage7-target" v-model="target" :disabled="view.state !== 'authenticated' || view.requested"
        autocomplete="off" spellcheck="false" />
      <button type="submit" class="primary" :disabled="!canRequest">Запросить подключение</button>
    </form>
    <button type="button" class="danger-outline" :disabled="!canStop" @click="controller.stop()">{{ view.stopUnconfirmed ? "Повторить остановку" : "Остановить" }}</button>
    <button type="button" class="secondary" :disabled="view.state !== 'finished'" @click="controller.collect()">
      Получить результат
    </button>
    <p class="muted">Входящий запрос подтверждается только в отдельном нативном окне Windows.
      Изображение обновляется во время разрешённого подключения. Управление отключено.</p>
    <p role="status">{{ view.message }}</p>
    <p v-if="screenError" role="alert">Не удалось декодировать полученный кадр.</p>
    <RemoteViewer v-if="live && screen" :frame="screen" :peer-id="normalizeDeviceId(target) || target" />
    <details v-if="view.result"><summary>Технические сведения</summary><dl>
      <dt>Историческая проверка канала</dt><dd>{{ resultLabel(view.result.historical_probe) }}</dd>
      <template v-if="view.result.correlation !== null">
        <dt>Отпечаток результата (сравнить на двух компьютерах)</dt>
        <dd style="overflow-wrap: anywhere; user-select: text"><code>{{ view.result.correlation }}</code></dd>
      </template>
      <dt>Операция завершена успешно</dt><dd>{{ resultLabel(view.result.operation_ok) }}</dd>
      <template v-if="view.result.failure">
        <dt>Причина ошибки подключения</dt><dd style="user-select: text"><code>{{ view.result.failure }}</code></dd>
      </template>
      <dt>Завершение монитора</dt><dd>{{ resultLabel(view.result.monitor_cleanup_ok) }}</dd>
      <dt>Завершение управляющего канала</dt><dd>{{ resultLabel(view.result.control_cleanup_ok) }}</dd>
      <dt>Завершение канала данных</dt><dd>{{ resultLabel(view.result.data_cleanup_ok) }}</dd>
      <dt>Остановка Authority</dt><dd>{{ resultLabel(view.result.authority_stop_ok) }}</dd>
    </dl></details>
  </section>
</template>
