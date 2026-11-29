<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from "vue";
import type { RenderedFrame } from "../media/frame-guard";

const props = defineProps<{
  frame: RenderedFrame | null;
  peerId: string;
}>();

const canvas = ref<HTMLCanvasElement | null>(null);
const scale = ref<"fit" | "native">("fit");
const drawFailed = ref(false);

function clear(): void {
  const target = canvas.value;
  if (!target) return;
  const ctx = target.getContext("2d", { alpha: false });
  ctx?.clearRect(0, 0, target.width, target.height);
  target.width = 0;
  target.height = 0;
}

watch(
  [() => props.frame, canvas],
  ([frame, target]) => {
    drawFailed.value = false;
    if (!target || !frame) {
      clear();
      return;
    }
    try {
      const ctx = target.getContext("2d", { alpha: false });
      if (!ctx) throw new Error("Canvas context unavailable");
      // The native authenticated media gate remains a prerequisite.
      // This component never obtains a frame or grants permission itself.
      const pixels = new Uint8ClampedArray(frame.rgba);
      target.width = frame.width;
      target.height = frame.height;
      ctx.putImageData(new ImageData(pixels, frame.width, frame.height), 0, 0);
    } catch {
      clear();
      drawFailed.value = true;
    }
  },
  { flush: "post", immediate: true },
);
onBeforeUnmount(clear);
</script>

<template>
  <section class="screen-viewer" aria-label="Удалённый экран — только просмотр">
    <div class="screen-viewer-title">
      <strong>Экран компьютера {{ peerId }}</strong>
      <span>Только просмотр · управление выключено</span>
    </div>
    <div v-if="frame && !drawFailed" class="screen-viewer-tools">
      <span>{{ frame.width }} × {{ frame.height }}</span>
      <div class="screen-scale" role="group" aria-label="Масштаб экрана">
        <button type="button" :aria-pressed="scale === 'fit'" @click="scale = 'fit'">Вписать</button>
        <button type="button" :aria-pressed="scale === 'native'" @click="scale = 'native'">100%</button>
      </div>
    </div>
    <p v-if="drawFailed" class="screen-empty" role="status">Не удалось отобразить кадр.</p>
    <p v-else-if="!frame" class="screen-empty" role="status">Нет кадра для отображения.</p>
    <div class="screen-viewport" :class="{ native: scale === 'native' }">
      <canvas v-show="frame && !drawFailed" ref="canvas" role="img"
        :aria-label="'Экран удалённого компьютера ' + peerId" />
    </div>
  </section>
</template>

<style scoped>
.screen-viewer { margin-top: 12px; border: 1px solid #3c4259; border-radius: 12px; overflow: hidden; background: #0b0d13; }
.screen-viewer-title { display: flex; justify-content: space-between; gap: 12px; padding: 10px 12px; background: #1b2030; color: #dbe0f4; font-size: 12px; }
.screen-viewer-title span { color: #a0abc5; }
.screen-viewer-tools { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; color: #a0abc5; font-size: 11px; }
.screen-scale { display: flex; gap: 4px; }
.screen-scale button { padding: 6px 10px; background: #30374c; color: #edf0ff; font-size: 11px; }
.screen-scale button[aria-pressed="true"] { background: #6954bc; }
.screen-viewport { overflow: auto; max-height: 60vh; }
.screen-empty { color: #a0abc5; padding: 14px; text-align: center; font-size: 12px; }
canvas { width: 100%; height: auto; display: block; }
.screen-viewport.native canvas { width: auto; max-width: none; height: auto; }
</style>
