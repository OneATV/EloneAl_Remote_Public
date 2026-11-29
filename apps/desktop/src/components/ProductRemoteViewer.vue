<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from "vue";
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { ScreenTileGuard } from "../media/screen-tiles";
import { mapCanvasPoint, scanCode, wheelDelta, type RemoteInput } from "../media/remote-input";

const props = defineProps<{
  requestId: string;
  senderId: string;
  viewerId: string;
  monitorCatalog: {
    selected:number;
    screens:Array<{id:number;name:string;width:number;height:number;
      left:number;top:number;primary:boolean}>;
  } | null;
}>();

const canvas = ref<HTMLCanvasElement | null>(null);
const viewport = ref<HTMLDivElement | null>(null);
const scale = ref<"fit" | "native">("fit");
const status = ref("Ожидаем защищённое изображение…");
const dimensions = ref("");
const updates = ref(0);
const active = ref(false);
const selectedMonitor = ref(0);
const displayedMonitor = ref(0);
const switchingMonitor = ref(false);

watch(()=>props.monitorCatalog,(catalog)=>{
  if(!catalog)return;
  if(selectedMonitor.value!==catalog.selected){
    selectedMonitor.value=catalog.selected;
    if(displayedMonitor.value!==catalog.selected){
      active.value=false;
      status.value="Переключаем удалённый монитор…";
    }
  }
},{immediate:true});

async function selectMonitor(id:number):Promise<void>{
  if(disposed || switchingMonitor.value)return;
  const previous=selectedMonitor.value;
  if(id!==0 && (id===previous ||
      !props.monitorCatalog?.screens.some(m=>m.id===id)))return;
  switchingMonitor.value=true;
  if(id!==0){
    outgoing.length=0;
    selectedMonitor.value=id;
    active.value=false;
    status.value="Переключаем удалённый монитор…";
  }
  try{
    await invoke("product_monitor_select",{requestId:props.requestId,monitorId:id});
  }catch(error){
    if(!disposed){
      selectedMonitor.value=previous;
      active.value=displayedMonitor.value===previous;
      status.value="Монитор недоступен: "+String(error);
    }
  }finally{switchingMonitor.value=false}
}
const fileDragOver = ref(false);
const fileDropNotice = ref("");

let disposed = false;
let draining = false;
let wakeAgain = false;
let unlisten: UnlistenFn | undefined;
let unlistenDragDrop: UnlistenFn | undefined;
let sampleCount = 0;
let sampleStart = 0;
const guard = new ScreenTileGuard();

// A bounded ordered UI sender: cursor moves may coalesce, but key and button
// transitions are never reordered across independent asynchronous invocations.
const outgoing:RemoteInput[] = [];
let sending = false;
let lastMove = 0;
function queueInput(command:RemoteInput):void {
  if (disposed || !active.value || selectedMonitor.value===0 ||
      displayedMonitor.value!==selectedMonitor.value) return;
  if (command.kind===1 && outgoing.length && outgoing[outgoing.length-1]?.kind===1) {
    outgoing[outgoing.length-1]=command;
    return;
  }
  if (outgoing.length>=64) {
    outgoing.length=0;
    outgoing.push({...command,x:0,y:0,kind:6,code:0,flags:0,value:0});
  } else {
    outgoing.push(command);
  }
  void sendQueued();
}
async function sendQueued():Promise<void>{
  if (sending) return;
  sending=true;
  try {
    while(outgoing.length && !disposed){
      const command=outgoing.shift()!;
      try {
        await invoke("product_input",{requestId:props.requestId,...command});
      } catch {
        // Consent expiry and queue saturation are normal end-of-session cases.
        // The native host also releases synthetic keys on E2E disconnect.
      }
    }
  }finally{
    sending=false;
    if(outgoing.length && !disposed) void sendQueued();
  }
}
function pointerPoint(e:PointerEvent,clamp=false){
  return canvas.value?mapCanvasPoint(canvas.value,e.clientX,e.clientY,clamp):null;
}
function onMove(e:PointerEvent):void {
  if(!active.value) return;
  const now=performance.now();
  if(now-lastMove<15)return;
  const p=pointerPoint(e,!!e.buttons);
  if(!p)return;
  lastMove=now;
  queueInput({...p,kind:1,code:0,flags:0,value:0,monitorId:selectedMonitor.value});
}
function onPointerDown(e:PointerEvent):void {
  if(!active.value || ![0,1,2].includes(e.button))return;
  const p=pointerPoint(e);
  if(!p)return;
  canvas.value?.focus();
  canvas.value?.setPointerCapture(e.pointerId);
  queueInput({...p,kind:2,code:e.button===0?1:e.button===2?2:3,flags:1,value:0,
    monitorId:selectedMonitor.value});
  e.preventDefault();
}
function onPointerUp(e:PointerEvent):void {
  if(!active.value || ![0,1,2].includes(e.button))return;
  const p=pointerPoint(e,true);
  if(!p)return;
  queueInput({...p,kind:2,code:e.button===0?1:e.button===2?2:3,flags:0,value:0,
    monitorId:selectedMonitor.value});
  if(canvas.value?.hasPointerCapture(e.pointerId))canvas.value.releasePointerCapture(e.pointerId);
  e.preventDefault();
}
function releaseAll():void{
  const el=canvas.value;
  if(!active.value || !el || el.width<2 || el.height<2)return;
  outgoing.length=0;
  queueInput({screenWidth:el.width,screenHeight:el.height,x:0,y:0,
    kind:6,code:0,flags:0,value:0,monitorId:selectedMonitor.value});
}
function onWheel(e:WheelEvent):void{
  const p=canvas.value?mapCanvasPoint(canvas.value,e.clientX,e.clientY):null;
  if(!p || !active.value)return;
  e.preventDefault();
  const vertical=wheelDelta(e.deltaY,e.deltaMode);
  const horizontal=wheelDelta(e.deltaX,e.deltaMode);
  if(vertical)queueInput({...p,kind:3,code:0,flags:0,value:vertical,monitorId:selectedMonitor.value});
  if(horizontal)queueInput({...p,kind:4,code:0,flags:0,value:horizontal,monitorId:selectedMonitor.value});
}
function onKey(e:KeyboardEvent,down:boolean):void{
  if(!active.value)return;
  const scan=scanCode(e.code);
  if(!scan)return;
  const el=canvas.value;
  if(!el)return;
  e.preventDefault();
  e.stopPropagation();
  queueInput({screenWidth:el.width,screenHeight:el.height,x:0,y:0,
    kind:5,code:scan.code,flags:(down?1:0)|(scan.extended?2:0),value:0,
    monitorId:selectedMonitor.value});
}


async function drain(): Promise<void> {
  if (disposed) return;
  if (draining) { wakeAgain = true; return; }
  draining = true;
  try {
    do {
      wakeAgain = false;
      while (!disposed) {
        // The native queue is lossless and ordered. Events merely wake this
        // reader; it drains all pending tiles even if several events coalesce.
        const raw = await invoke<ArrayBuffer>("product_screen_next", {
          requestId: props.requestId,
        });
        if (disposed || !(raw instanceof ArrayBuffer) || raw.byteLength === 0) break;
        const tile = guard.accept(new Uint8Array(raw));
        if (!tile) {
          status.value = "Ожидаем восстановления изображения…";
          continue;
        }
        // Consume packets from every monitor to retain a continuous E2E
        // sequence, but draw ONLY the requested monitor after its reset.
        if(selectedMonitor.value===0)selectedMonitor.value=tile.monitorId;
        if(tile.monitorId!==selectedMonitor.value)continue;
        if(displayedMonitor.value!==selectedMonitor.value && !tile.reset)continue;
        const element = canvas.value;
        if (!element) break;
        try {
          const bitmap = await createImageBitmap(
            new Blob([Uint8Array.from(tile.webp)], {type: "image/webp"}),
          );
          try {
            if (bitmap.width !== tile.width || bitmap.height !== tile.height) {
              guard.invalidate();
              status.value = "Ошибка размеров обновления экрана.";
              continue;
            }
            if (tile.reset) {
              displayedMonitor.value=tile.monitorId;
              element.width = tile.screenWidth;
              element.height = tile.screenHeight;
              dimensions.value = `${tile.screenWidth} × ${tile.screenHeight}`;
            }
            const ctx = element.getContext("2d", {alpha: false});
            if (!ctx) {
              guard.invalidate();
              status.value = "Не удалось открыть поверхность рабочего стола.";
              break;
            }
            // No browser-side lossy codec, no further source downscaling:
            // place exact decoded pixels into their native screen coordinates.
            ctx.drawImage(bitmap, tile.x, tile.y);
            active.value = true;
            status.value = "Защищённый рабочий стол · WebP Near-Lossless";
            sampleCount++;
            const now = performance.now();
            if (sampleStart === 0) sampleStart = now;
            if (now - sampleStart >= 1000) {
              updates.value = Math.round(sampleCount * 1000 / (now - sampleStart));
              sampleCount = 0;
              sampleStart = now;
            }
          } finally {
            bitmap.close();
          }
        } catch {
          guard.invalidate();
          status.value = "Ошибка декодирования WebP. Ожидаем восстановления…";
        }
      }
    } while (wakeAgain && !disposed);
  } catch {
    if (!disposed) status.value = "Не удалось получить обновление рабочего стола.";
  } finally {
    draining = false;
    if (wakeAgain && !disposed) void drain();
  }
}

function fullscreen(): void {
  const target = viewport.value;
  if (target && !document.fullscreenElement) {
    void target.requestFullscreen().catch(() => {
      status.value = "Полноэкранный режим недоступен.";
    });
  } else if (document.fullscreenElement) {
    void document.exitFullscreen();
  }
}

// Tauri's native file-drop payload carries Windows paths. Coordinates are
// physical webview pixels; translate to CSS pixels before hit-testing the
// actual remote desktop viewport (not the rest of our control interface).
function dropOnViewer(position:{x:number;y:number}):boolean{
  const element=viewport.value;
  if(!element || !active.value || disposed)return false;
  const rect=element.getBoundingClientRect();
  const scaleFactor=window.devicePixelRatio || 1;
  const x=position.x/scaleFactor, y=position.y/scaleFactor;
  return x>=rect.left && x<rect.right && y>=rect.top && y<rect.bottom;
}
async function handleDroppedFiles(paths:string[]):Promise<void>{
  if(disposed || !paths.length)return;
  try{
    const count=await invoke<number>("product_file_drop",{requestId:props.requestId,paths});
    if(!disposed)fileDropNotice.value=`Файлов поставлено в очередь: ${count}. Получатель подтвердит каждый отдельно.`;
  }catch(error){
    if(!disposed)fileDropNotice.value="Не удалось отправить: "+String(error);
  }
}

onMounted(async () => {
  try {
    const off = await listen("er-screen", () => { void drain(); });
    if (disposed) off();
    else {
      unlisten = off;
      // The first tiles may have arrived before the viewer was mounted.
      void drain();
    }
  } catch {
    status.value = "Не удалось подключить обновления экрана.";
  }
  try{
    const off=await getCurrentWebview().onDragDropEvent(event=>{
      const drop=event.payload;
      if(drop.type==="leave"){
        fileDragOver.value=false;
      }else if(drop.type==="enter" || drop.type==="over"){
        fileDragOver.value=dropOnViewer(drop.position);
      }else if(drop.type==="drop"){
        const inside=dropOnViewer(drop.position);
        fileDragOver.value=false;
        if(inside)void handleDroppedFiles(drop.paths);
      }
    });
    if(disposed)off();
    else unlistenDragDrop=off;
  }catch{
    fileDropNotice.value="Перетаскивание недоступно; используйте кнопку «Отправить файл».";
  }
});

onBeforeUnmount(() => {
  releaseAll();
  disposed = true;
  unlisten?.();
  unlistenDragDrop?.();
  fileDragOver.value=false;
  guard.close();
  active.value = false;
  if (canvas.value) {
    canvas.value.width = 0;
    canvas.value.height = 0;
  }
});
</script>

<template>
  <section class="product-viewer" aria-label="Удалённый рабочий стол">
    <header class="viewer-top">
      <div class="viewer-head">
        <strong>Экран компьютера {{ senderId }}</strong>
        <span role="status">{{ status }}</span>
      </div>
      <div class="viewer-controls">
        <span v-if="active" class="viewer-metrics">{{ dimensions }} · {{ updates }} обновлений/с</span>
        <label v-if="monitorCatalog?.screens.length" class="viewer-monitor-label">
          Экран
          <select :value="selectedMonitor" :disabled="switchingMonitor"
            @change="selectMonitor(Number(($event.target as HTMLSelectElement).value))">
            <option v-for="monitor in monitorCatalog.screens" :key="monitor.id" :value="monitor.id">
              {{ monitor.id }} · {{ monitor.name }} ({{ monitor.width }}×{{ monitor.height }}){{ monitor.primary ? ' · основной' : '' }}
            </option>
          </select>
        </label>
        <button v-if="monitorCatalog" type="button"
          :disabled="switchingMonitor" @click="selectMonitor(0)">Обновить экраны</button>
        <button type="button" :aria-pressed="scale === 'fit'" @click="scale = 'fit'">Вписать</button>
        <button type="button" :aria-pressed="scale === 'native'" @click="scale = 'native'">100%</button>
        <button type="button" @click="fullscreen">На весь экран</button>
      </div>
    </header>
    <div ref="viewport" class="viewer-viewport" :class="{native: scale === 'native'}">
      <p v-if="!active" class="viewer-placeholder">Ожидаем первые обновления удалённого рабочего стола.</p>
      <div v-if="fileDragOver" class="file-drop-overlay" aria-live="polite">
        Отпустите файлы для защищённой отправки
      </div>
      <canvas v-show="active" ref="canvas" role="img" tabindex="0"
        :aria-label="'Удалённый рабочий стол компьютера ' + senderId"
        @pointermove="onMove" @pointerdown="onPointerDown"
        @pointerup="onPointerUp" @pointercancel="releaseAll"
        @wheel="onWheel" @contextmenu.prevent
        @keydown="onKey($event,true)" @keyup="onKey($event,false)"
        @blur="releaseAll" />
    </div>
    <p v-if="fileDropNotice" class="viewer-foot" role="status">{{ fileDropNotice }}</p>
    <p class="viewer-foot">E2E-шифрование · Перетащите файлы сюда для отправки · Щёлкните по экрану для ввода с клавиатуры</p>
  </section>
</template>

<style scoped>
.product-viewer { margin-top: 14px; border-radius: 12px; overflow: hidden; border: 1px solid #454a5b; background: #0c0e15; }
.viewer-top { display: flex; flex-wrap: wrap; gap: 12px; justify-content: space-between; align-items: center; padding: 12px; background: #1b2030; color: #f1f3fa; }
.viewer-head { display: flex; flex-direction: column; gap: 4px; font-size: 13px; }
.viewer-head span, .viewer-metrics { color: #a8b1c6; font-size: 12px; }
.viewer-controls { display: flex; gap: 7px; flex-wrap: wrap; align-items: center; }
.viewer-monitor-label { display:flex; align-items:center; gap:6px; font-size:12px; }
.viewer-monitor-label select { max-width:280px; border:1px solid #596076;
  border-radius:6px; padding:6px; background:#30384e; color:#fff; }
.viewer-monitor-label select:disabled { opacity:.65; }
button { border: 1px solid #596076; border-radius: 6px; padding: 6px 9px; color: white; background: #30384e; cursor: pointer; }
button[aria-pressed="true"] { background: #6451a8; }
.viewer-viewport { position: relative; overflow: auto; max-height: 70vh; min-height: 200px; background: #090c13; }
.viewer-viewport:fullscreen { max-height: none; width: 100vw; height: 100vh; display: flex; align-items: center; justify-content: center; }
.viewer-placeholder { padding: 80px 16px; color: #9aa5bb; text-align: center; font-size: 13px; }
.file-drop-overlay { position: absolute; inset: 0; display:flex; align-items:center; justify-content:center;
  z-index:2; pointer-events:none; background:rgba(31,24,69,.86); color:#faf8ff;
  font-size:15px; font-weight:600; border:3px dashed #ad9cff; }
canvas { display: block; width: 100%; height: auto; }
canvas:focus { outline: 2px solid #6451a8; outline-offset: -2px; }
.native canvas { width: auto; max-width: none; }
.viewer-foot { padding: 10px 12px; color: #9ca7bd; font-size: 11px; }
</style>
