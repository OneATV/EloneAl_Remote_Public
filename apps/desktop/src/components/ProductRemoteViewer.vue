<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { ScreenTileGuard } from "../media/screen-tiles";
import { mapCanvasPoint, scanCode, wheelDelta, type RemoteInput } from "../media/remote-input";

const props = defineProps<{
  requestId: string;
  // A standalone session window occupies its own viewport; the main window
  // no longer embeds this component.
  standalone?: boolean;
  senderId: string;
  viewerId: string;
  monitorCatalog: {
    selected:number;
    session_locked?:boolean|null;
    secure_desktop?:boolean|null;
    secure_desktop_status?:string|null;
    secure_capture_status?:string|null;
    input_status?:string|null;
    screens:Array<{id:number;name:string;width:number;height:number;
      left:number;top:number;primary:boolean}>;
  } | null;
}>();

const canvas = ref<HTMLCanvasElement | null>(null);
const viewport = ref<HTMLDivElement | null>(null);
const scale = ref<"fit" | "native">("fit");
// Windowed "Вписать"/"100%" remains the operator's preference. Fullscreen
// always fits the remote image into the whole screen, scaling in BOTH
// directions without changing the remote resolution or input coordinates.
const fullscreenActive = ref(false);
const viewerSize = ref({width:0,height:0});
const frameSize = ref({width:0,height:0});
const viewerCanvasStyle = computed(() => {
  // Fullscreen always fits. In the standalone window, "Вписать" also uses
  // the exact visible canvas rectangle (including upscaling small hosts).
  if(!(fullscreenActive.value || (props.standalone && scale.value==="fit")) ||
     !frameSize.value.width || !frameSize.value.height ||
     !viewerSize.value.width || !viewerSize.value.height)return {};
  // Leave room for the Android navigation bar below the phone image.
  const availableHeight=Math.max(2,viewerSize.value.height-(isAndroidHost.value?48:0));
  const factor=Math.min(viewerSize.value.width/frameSize.value.width,
    availableHeight/frameSize.value.height);
  return {
    width:`${frameSize.value.width*factor}px`,
    height:`${frameSize.value.height*factor}px`,
  };
});
// Operator-local input lock. It never changes the Host's permissions or E2E session.
const viewOnly = ref(false);
const status = ref("Ожидаем защищённое изображение…");
const dimensions = ref("");
const updates = ref(0);
const active = ref(false);
const selectedMonitor = ref(0);
const displayedMonitor = ref(0);
const isAndroidHost = computed(() => props.monitorCatalog?.screens.some(
  screen => screen.id === selectedMonitor.value && screen.name === "Android display"
) === true);
// Match the navigation strip to the actual scaled phone, not the viewport.
const androidScreenStyle = computed(() => {
  const sized=viewerCanvasStyle.value;
  return {width: "width" in sized && sized.width
    ? sized.width
    : `${Math.max(2,frameSize.value.width)}px`};
});
const switchingMonitor = ref(false);
const remoteSecureDesktop = computed(() => props.monitorCatalog?.secure_desktop === true);
const remoteLocked = computed(() =>
  props.monitorCatalog?.session_locked === true || remoteSecureDesktop.value);
const observedSessionState = computed(() =>
  props.monitorCatalog?.session_locked === true ? "WTS: заблокирована" :
  props.monitorCatalog?.session_locked === false ? "WTS: разблокирована" :
  "WTS: состояние неизвестно");
const secureFrameAvailable = ref(false);
const awaitingSourceReset = ref(false);
// MeshAgent keeps the input path independent of frame capture. Do not lose
// remote keyboard/mouse solely because DXGI paused or a WebP tile was lost.
// Keep the last actually displayed canvas as the coordinate reference;
// the Host independently validates screen geometry and E2E authorization.
// During Winlogon a freshly verified secure frame is still mandatory.
const inputCanvasReady = computed(() =>
  selectedMonitor.value!==0 &&
  selectedMonitor.value===displayedMonitor.value &&
  !switchingMonitor.value &&
  frameSize.value.width>=2 && frameSize.value.height>=2 &&
  (!remoteSecureDesktop.value || secureFrameAvailable.value)
);
// The Winlogon status arrives on an independent E2E input connection and
// can lag behind the first protected video tiles. Never invalidate the
// ordered media guard solely because a delayed STATUS update arrived:
// doing so discarded a perfectly good Winlogon reset and kept the viewer
// black until the next periodic (120-second) full-frame refresh.
watch(remoteSecureDesktop,(secure)=>{
  if(disposed)return;
  secureFrameAvailable.value=false;
  awaitingSourceReset.value=true;
  active.value=false;
  status.value=secure
    ? "Ожидаем первый защищённый кадр Windows (UAC/экран входа)…"
    : "Ожидаем обновления обычного рабочего стола…";
  // Request a full source reset for BOTH Default and Winlogon. Delta
  // tiles received until then advance the guard but are never displayed.
  requestFrameReset();
});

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
    awaitingSourceReset.value=true;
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
let recoveryTimer: ReturnType<typeof setInterval> | undefined;
let sampleCount = 0;
let sampleStart = 0;
const guard = new ScreenTileGuard();
// A full-frame reselect is sent over the existing authenticated E2E input
// channel. It never reconnects or grants new permissions. Bound retries to
// avoid repeated high-resolution keyframes during transient failures.
let lastFrameReset=Number.NEGATIVE_INFINITY;
let frameResetPending=false;
function requestFrameReset():void{
  if(disposed || selectedMonitor.value===0 ||
      switchingMonitor.value || frameResetPending)return;
  const now=performance.now();
  if(now-lastFrameReset<3000)return;
  lastFrameReset=now;
  frameResetPending=true;
  const monitorId=selectedMonitor.value;
  void invoke("product_monitor_select",{
    requestId:props.requestId,monitorId,
  }).catch(()=>{
    // Authorization may have expired; do not make a new session or poll it.
  }).finally(()=>{frameResetPending=false});
}

// A bounded ordered UI sender: cursor moves may coalesce, but key and button
// transitions are never reordered across independent asynchronous invocations.
const outgoing:RemoteInput[] = [];
const inputTransportError=ref("");

watch(remoteLocked,(locked)=>{
  if(locked){
    // Display lock state without suppressing normal remote input.
    // Windows itself decides which input reaches the sign-in desktop.
    status.value=remoteSecureDesktop.value
      ? (secureFrameAvailable.value
          ? "Защищённый рабочий стол Windows · E2E"
          : "Ожидаем первый защищённый кадр Windows (UAC/вход)…")
      : "Windows заблокирована · Вход может требовать локального подтверждения";
  }else if(props.monitorCatalog && status.value.startsWith("Windows заблокирована")){
    status.value="Windows разблокирована · Ожидаем обновления экрана…";
  }
},{immediate:true});

let sending = false;
let lastMove = 0;
function queueInput(command:RemoteInput):void {
  const hasPointerCoordinates=command.kind>=1 && command.kind<=4;
  if (disposed || selectedMonitor.value===0 ||
      (viewOnly.value && command.kind!==6) ||
      (hasPointerCoordinates && !inputCanvasReady.value)) return;
  if (command.kind===1 && outgoing.length && outgoing[outgoing.length-1]?.kind===1) {
    outgoing[outgoing.length-1]=command;
    return;
  }
  if (outgoing.length>=64) {
    // Overflow drops queued transitions; the Host receives a release-all
    // instead of retaining arbitrary pressed keys. Show why input stopped.
    inputTransportError.value="Очередь ввода переполнена: отпустили удерживаемые клавиши и кнопки";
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
      // A pending mouse/key event must not escape after the operator switches
      // to observing. Keep only RELEASE_ALL to unstick already held inputs.
      if(viewOnly.value && command.kind!==6)continue;
      try {
        await invoke("product_input",{requestId:props.requestId,...command});
        // Keep a diagnostic failure visible until the operator dismisses it.
        // A later queued key-up may succeed and previously erased the only
        // evidence of an intermittent authorization rejection immediately.
      } catch(error) {
        // Previously all native admission, pairing and queue failures were
        // swallowed, so a failed session looked like an unresponsive VM.
        // Ignore repeated pointer MOVE noise; surface meaningful transitions.
        if(command.kind!==1) {
          inputTransportError.value="Команда не отправлена: "+String(error);
        }
      }
    }
  }finally{
    sending=false;
    if(outgoing.length && !disposed) void sendQueued();
  }
}
function androidNavigate(code:1|2|3):void {
  // A dedicated ERI1 system-navigation event, not an injected keyboard key.
  // Android independently requires this session's Accessibility consent.
  if(!isAndroidHost.value || viewOnly.value || !inputCanvasReady.value ||
     switchingMonitor.value || disposed)return;
  queueInput({screenWidth:2,screenHeight:2,x:0,y:0,
    kind:12,code,flags:0,value:0,monitorId:selectedMonitor.value});
}
function pointerPoint(e:PointerEvent,clamp=false){
  return canvas.value?mapCanvasPoint(canvas.value,e.clientX,e.clientY,clamp):null;
}
function onMove(e:PointerEvent):void {
  if(viewOnly.value || !inputCanvasReady.value) return;
  const now=performance.now();
  // Winlogon pointer events travel through the single local SYSTEM broker
  // alongside protected screenshots. Coalesce movement at the source so
  // hovering cannot starve the protected video or button-click RPCs.
  if(now-lastMove<(remoteSecureDesktop.value?45:15))return;
  const p=pointerPoint(e,!!e.buttons);
  if(!p)return;
  lastMove=now;
  queueInput({...p,kind:1,code:0,flags:0,value:0,monitorId:selectedMonitor.value});
}
function onPointerDown(e:PointerEvent):void {
  if(viewOnly.value || !inputCanvasReady.value || ![0,1,2].includes(e.button))return;
  const p=pointerPoint(e);
  if(!p)return;
  canvas.value?.focus();
  canvas.value?.setPointerCapture(e.pointerId);
  queueInput({...p,kind:2,code:e.button===0?1:e.button===2?2:3,flags:1,value:0,
    monitorId:selectedMonitor.value});
  e.preventDefault();
}
function onPointerUp(e:PointerEvent):void {
  if(viewOnly.value || !inputCanvasReady.value || ![0,1,2].includes(e.button))return;
  const p=pointerPoint(e,true);
  if(!p)return;
  queueInput({...p,kind:2,code:e.button===0?1:e.button===2?2:3,flags:0,value:0,
    monitorId:selectedMonitor.value});
  if(canvas.value?.hasPointerCapture(e.pointerId))canvas.value.releasePointerCapture(e.pointerId);
  e.preventDefault();
}
function releaseAll():void{
  if(viewOnly.value)return;
  const el=canvas.value;
  if(selectedMonitor.value===0)return;
  outgoing.length=0;
  queueInput({screenWidth:el && el.width>=2 ? el.width : 2,
    screenHeight:el && el.height>=2 ? el.height : 2,x:0,y:0,
    kind:6,code:0,flags:0,value:0,monitorId:selectedMonitor.value});
}
function setViewOnly(enabled:boolean):void{
  if(viewOnly.value===enabled)return;
  if(enabled){
    // Drop unsent commands and enqueue a final RELEASE_ALL while input
    // remains enabled, preserving safe key/button state on the Host.
    releaseAll();
  }
  viewOnly.value=enabled;
}
function onWheel(e:WheelEvent):void{
  if(viewOnly.value)return;
  const p=canvas.value?mapCanvasPoint(canvas.value,e.clientX,e.clientY):null;
  if(!p || !inputCanvasReady.value)return;
  e.preventDefault();
  const vertical=wheelDelta(e.deltaY,e.deltaMode);
  const horizontal=wheelDelta(e.deltaX,e.deltaMode);
  if(vertical)queueInput({...p,kind:3,code:0,flags:0,value:vertical,monitorId:selectedMonitor.value});
  if(horizontal)queueInput({...p,kind:4,code:0,flags:0,value:horizontal,monitorId:selectedMonitor.value});
}
function switchKeyboardLayout():void{
  if(viewOnly.value)return;
  // A real Win+Space chord is generated on the SYSTEM helper only while
  // Winlogon is active. The operator's Windows may intercept this shortcut,
  // so expose the same action as an explicit button.
  if(!remoteLocked.value || selectedMonitor.value===0)return;
  const base={screenWidth:2,screenHeight:2,x:0,y:0,
    kind:5,value:0,monitorId:selectedMonitor.value};
  queueInput({...base,code:0x5b,flags:3});
  queueInput({...base,code:0x39,flags:1});
  queueInput({...base,code:0x39,flags:0});
  queueInput({...base,code:0x5b,flags:2});
}
function onKey(e:KeyboardEvent,down:boolean):void{
  if(viewOnly.value)return;
  // Keyboard uses the independently authorized input channel even if
  // DXGI pauses. Pointer coordinates still require a matching canvas.
  const locked=remoteLocked.value;
  if(!inputCanvasReady.value && !locked)return;
  const scan=scanCode(e.code);
  if(!scan)return;
  const el=canvas.value;
  if(!el && !locked)return;
  e.preventDefault();
  e.stopPropagation();
  queueInput({screenWidth:locked?2:(el?.width??2),
    screenHeight:locked?2:(el?.height??2),x:0,y:0,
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
          // A delta after a lost reset must never be shown against an
          // outdated canvas. Ask for a new frame rather than waiting
          // for the periodic two-minute full-refresh timer.
          active.value=false;
          awaitingSourceReset.value=true;
          status.value = "Восстанавливаем синхронизацию изображения…";
          requestFrameReset();
          continue;
        }
        // Consume packets from every monitor to retain a continuous E2E
        // sequence, but draw ONLY the requested monitor after its reset.
        if(selectedMonitor.value===0)selectedMonitor.value=tile.monitorId;
        if(tile.monitorId!==selectedMonitor.value)continue;
        // Status updates are independent from media. Only a *media reset*
        // is allowed to make a previously hidden desktop visible.
        if(awaitingSourceReset.value && !tile.reset)continue;
        if(displayedMonitor.value!==selectedMonitor.value && !tile.reset)continue;
        const element = canvas.value;
        if (!element) break;
        try {
          const bitmap = await createImageBitmap(
            new Blob([Uint8Array.from(tile.webp)], {type: tile.mimeType}),
          );
          try {
            if (bitmap.width !== tile.width || bitmap.height !== tile.height) {
              guard.invalidate();
              status.value = "Ошибка размеров обновления экрана.";
              requestFrameReset();
              continue;
            }
            if (tile.reset) {
              secureFrameAvailable.value=remoteSecureDesktop.value;
              awaitingSourceReset.value=false;
              displayedMonitor.value=tile.monitorId;
              element.width = tile.screenWidth;
              element.height = tile.screenHeight;
              frameSize.value={width:tile.screenWidth,height:tile.screenHeight};
              dimensions.value = `${tile.screenWidth} × ${tile.screenHeight}`;
            }
            const ctx = element.getContext("2d", {alpha: false});
            if (!ctx) {
              guard.invalidate();
              status.value = "Не удалось открыть поверхность рабочего стола.";
              requestFrameReset();
              break;
            }
            // The browser decodes the host-selected image codec. Do not
            // perform any further resizing beyond normal canvas presentation.
            ctx.drawImage(bitmap, tile.x, tile.y);
            active.value = true;
            status.value = remoteSecureDesktop.value
              ? "Защищённый рабочий стол Windows · E2E " + (tile.mimeType==="image/jpeg"?"JPEG":"WebP")
              : remoteLocked.value
                ? "Windows заблокирована · Вход может требовать локального подтверждения"
                : "Защищённый рабочий стол · " + (tile.mimeType==="image/jpeg"?"JPEG":"WebP Near-Lossless");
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
          status.value = "Ошибка декодирования кадра. Восстанавливаем изображение…";
          requestFrameReset();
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

function updateViewerSize():void {
  const element=viewport.value;
  if(!element)return;
  const {width,height}=element.getBoundingClientRect();
  if(viewerSize.value.width!==width || viewerSize.value.height!==height){
    viewerSize.value={width,height};
  }
}
function syncFullscreen():void {
  fullscreenActive.value=document.fullscreenElement===viewport.value;
  updateViewerSize();
}
let viewerObserver:ResizeObserver|undefined;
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
  // The actual fullscreen rectangle may change with monitor/DPI/resizing.
  // Compute one uniform scale for the canvas; getBoundingClientRect then
  // maps mouse coordinates to the exact visible image, including letterboxing.
  viewerObserver=new ResizeObserver(updateViewerSize);
  if(viewport.value)viewerObserver.observe(viewport.value);
  document.addEventListener("fullscreenchange",syncFullscreen);
  syncFullscreen();
  // If DXGI has not produced any tiles after a desktop transition, there
  // is no er-screen event to trigger recovery. Retry only while the normal
  // desktop video is unavailable; never poll a healthy 4K session.
  recoveryTimer=setInterval(()=>{
    if(!disposed && !active.value){
      // A protected-screen transition can have no further media events
      // while snapshot acquisition is restarting. Recover it as well.
      requestFrameReset();
    }
  },5000);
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
  document.removeEventListener("fullscreenchange",syncFullscreen);
  viewerObserver?.disconnect();
  viewerObserver=undefined;
  releaseAll();
  disposed = true;
  unlisten?.();
  unlistenDragDrop?.();
  if(recoveryTimer!==undefined)clearInterval(recoveryTimer);
  recoveryTimer=undefined;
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
  <section class="product-viewer" :class="{standalone}" aria-label="Удалённый рабочий стол">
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
        <label class="viewer-view-only" :class="{ 'is-on': viewOnly }"
          title="Не передавать удалённому компьютеру мышь, клавиатуру и прокрутку">
          <input type="checkbox" :checked="viewOnly"
            @change="setViewOnly(($event.target as HTMLInputElement).checked)" />
          Блокировать мой ввод
        </label>
        <button type="button" :aria-pressed="scale === 'fit'" @click="scale = 'fit'">Вписать</button>
        <button type="button" :aria-pressed="scale === 'native'" @click="scale = 'native'">100%</button>
        <button type="button" @click="fullscreen">На весь экран</button>
      </div>
    </header>
    <!-- WTS/Winlogon status occupies its own row ABOVE the video viewport. -->
      <div class="viewer-system-notices" aria-label="Состояние удалённого рабочего стола">
        <p v-if="monitorCatalog?.secure_desktop_status"
          class="viewer-bridge-status" role="status">
          {{ observedSessionState }} · Системный канал: {{ monitorCatalog.secure_desktop_status }}.
          {{ monitorCatalog.secure_capture_status }}
        </p>
        <div v-if="inputTransportError" class="viewer-input-warning viewer-input-warning-dismissible" role="alert">
          <span>{{ inputTransportError }}</span>
          <button type="button" aria-label="Закрыть сообщение об ошибке ввода"
            @click="inputTransportError=''">Закрыть</button>
        </div>
        <p v-if="monitorCatalog?.input_status" class="viewer-input-warning" role="alert">
          Ввод на удалённом компьютере: {{ monitorCatalog.input_status }}
        </p>
        <p v-if="remoteLocked" class="viewer-lock-notice" role="status">
          {{ remoteSecureDesktop
            ? "Windows перешла на защищённый рабочий стол (экран входа или UAC). Установленный Host запрашивает защищённый кадр; до первого полученного кадра старый экран скрыт."
            : "Удалённая Windows заблокирована. Для системного ввода PIN необходимы установленный Host и его служба." }}
        </p>
        <div v-if="remoteLocked" class="viewer-lock-keyboard" role="group" tabindex="0"
          aria-label="Клавиатура удалённого экрана блокировки"
          @keydown="onKey($event,true)" @keyup="onKey($event,false)">
          <strong>Клавиатура защищённого рабочего стола</strong>
          <span>Щёлкните здесь для ввода букв, цифр, Shift и Backspace. Раскладка определяется удалённой Windows. Доступность ввода зависит от установленного Host и Windows.</span>
          <button type="button" class="viewer-layout-button" @click.stop="switchKeyboardLayout">
            Сменить раскладку (Win+Пробел)
          </button>
        </div>
      </div>
    <div ref="viewport" class="viewer-viewport" :class="{native: scale === 'native'}">
      <!-- Fullscreen requests target this viewport, so its controls must live
           INSIDE it. The fixed overlay does not shrink the video canvas. -->
      <div class="viewer-fs-toolbar" role="toolbar" aria-label="Управление полноэкранным сеансом">
        <span class="viewer-fs-id" :title="'Компьютер ' + senderId">{{ senderId }}</span>
        <span v-if="active" class="viewer-fs-metrics" :title="status">
          {{ dimensions }} · {{ updates }}/с
        </span>
        <select v-if="monitorCatalog?.screens.length"
          class="viewer-fs-monitor" aria-label="Удалённый монитор" title="Выбрать удалённый монитор"
          :value="selectedMonitor" :disabled="switchingMonitor"
          @change="selectMonitor(Number(($event.target as HTMLSelectElement).value))">
          <option v-for="monitor in monitorCatalog.screens" :key="monitor.id" :value="monitor.id">
            {{ monitor.id }} · {{ monitor.name }} ({{ monitor.width }}×{{ monitor.height }}){{ monitor.primary ? ' · основной' : '' }}
          </option>
        </select>
        <button v-if="monitorCatalog" type="button" :disabled="switchingMonitor"
          title="Обновить список экранов" aria-label="Обновить экраны"
          @click="selectMonitor(0)">↻</button>
        <label class="viewer-fs-observe" :class="{ 'is-on': viewOnly }"
          title="Блокировать мой ввод: не передавать удалённой машине мышь и клавиатуру">
          <input type="checkbox" :checked="viewOnly"
            @change="setViewOnly(($event.target as HTMLInputElement).checked)" />
          Без ввода
        </label>
        <button type="button" class="viewer-fs-exit"
          title="Выйти из полноэкранного режима" @click="fullscreen">Выйти</button>
      </div>
      <p v-if="!inputCanvasReady" class="viewer-placeholder">Ожидаем первые обновления удалённого рабочего стола.</p>
      <p v-if="inputCanvasReady && !active" class="viewer-frame-stale" role="status">
        Изображение временно не обновляется. Ввод не отключён из-за паузы видео, но экран может устареть.
      </p>
      <div v-if="fileDragOver" class="file-drop-overlay" aria-live="polite">
        Отпустите файлы для защищённой отправки
      </div>
      <div v-if="isAndroidHost" class="viewer-android-screen"
        :style="androidScreenStyle">
        <canvas v-show="inputCanvasReady" ref="canvas" role="img" tabindex="0"
          :aria-label="'Удалённый экран Android ' + senderId"
          @pointermove="onMove" @pointerdown="onPointerDown"
          @pointerup="onPointerUp" @pointercancel="releaseAll"
          @wheel="onWheel" @contextmenu.prevent
          @keydown="onKey($event,true)" @keyup="onKey($event,false)"
          @blur="releaseAll" />
        <nav class="viewer-android-navigation" aria-label="Навигация Android">
          <button type="button" aria-label="Назад" title="Назад"
            :disabled="viewOnly || !inputCanvasReady || switchingMonitor"
            @click="androidNavigate(1)">◁</button>
          <button type="button" aria-label="Домой" title="Домой"
            :disabled="viewOnly || !inputCanvasReady || switchingMonitor"
            @click="androidNavigate(2)">○</button>
          <button type="button" aria-label="Недавние приложения" title="Недавние приложения"
            :disabled="viewOnly || !inputCanvasReady || switchingMonitor"
            @click="androidNavigate(3)">□</button>
        </nav>
      </div>
      <canvas v-else v-show="inputCanvasReady" ref="canvas" role="img" tabindex="0"
        :style="viewerCanvasStyle"
        :aria-label="'Удалённый рабочий стол компьютера ' + senderId"
        @pointermove="onMove" @pointerdown="onPointerDown"
        @pointerup="onPointerUp" @pointercancel="releaseAll"
        @wheel="onWheel" @contextmenu.prevent
        @keydown="onKey($event,true)" @keyup="onKey($event,false)"
        @blur="releaseAll" />
    </div>
    <p v-if="fileDropNotice" class="viewer-foot" role="status">{{ fileDropNotice }}</p>
    <p class="viewer-foot">
      {{ viewOnly
        ? "E2E-шифрование · Ввод оператора заблокирован: мышь, клавиатура и прокрутка не передаются"
        : "E2E-шифрование · Перетащите файлы сюда для отправки · Щёлкните по экрану для ввода с клавиатуры" }}
    </p>
  </section>
</template>

<style scoped>
.product-viewer { margin-top: 14px; border-radius: 12px; overflow: hidden; border: 1px solid #454a5b; background: #0c0e15; }
/* The separate session window is a native, resizable desktop surface. */
.product-viewer.standalone {
  height: 100vh;
  min-height: 0;
  display: flex;
  flex-direction: column;
  margin: 0;
  border: 0;
  border-radius: 0;
}
.product-viewer.standalone .viewer-top { flex: 0 0 auto; }
.product-viewer.standalone .viewer-viewport:not(:fullscreen) {
  flex: 1 1 auto;
  min-height: 0;
  max-height: none;
  display: flex;
  align-items: center;
  justify-content: center;
  overflow: hidden;
}
/* Real 1:1 pixels remain scrollable without changing the saved scale. */
.product-viewer.standalone .viewer-viewport.native:not(:fullscreen) {
  display: block;
  overflow: auto;
}
.product-viewer.standalone .viewer-viewport:not(:fullscreen) canvas {
  flex: 0 0 auto;
}
/* Diagnostics occupy a separate top status row, never a video overlay.
   Flex layout lets the viewport shrink without changing canvas mouse mapping. */
.product-viewer.standalone .viewer-system-notices {
  flex: 0 0 auto;
  min-width: 0;
  background: #1e2839;
}
.product-viewer.standalone .viewer-bridge-status {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  padding: 6px 12px;
  font-size: 11px;
}
.product-viewer.standalone .viewer-lock-notice {
  padding: 7px 12px;
  font-size: 11px;
}
.product-viewer.standalone .viewer-foot { flex: 0 0 auto; }
.viewer-top { display: flex; flex-wrap: wrap; gap: 12px; justify-content: space-between; align-items: center; padding: 12px; background: #1b2030; color: #f1f3fa; }
.viewer-head { display: flex; flex-direction: column; gap: 4px; font-size: 13px; }
.viewer-head span, .viewer-metrics { color: #a8b1c6; font-size: 12px; }
.viewer-controls { display: flex; gap: 7px; flex-wrap: wrap; align-items: center; }
.viewer-monitor-label { display:flex; align-items:center; gap:6px; font-size:12px; }
.viewer-monitor-label select { max-width:280px; border:1px solid #596076;
  border-radius:6px; padding:6px; background:#30384e; color:#fff; }
.viewer-monitor-label select:disabled { opacity:.65; }
.viewer-view-only { display: inline-flex; align-items: center; gap: 7px; padding: 6px 9px;
  border: 1px solid #596076; border-radius: 6px; background: #30384e;
  color: #f1f3fa; font-size: 12px; cursor: pointer; user-select: none; }
.viewer-view-only.is-on { background: #304b45; border-color: #69b49c; }
.viewer-view-only input { margin: 0; accent-color: #69b49c; cursor: pointer; }
button { border: 1px solid #596076; border-radius: 6px; padding: 6px 9px; color: white; background: #30384e; cursor: pointer; }
button[aria-pressed="true"] { background: #6451a8; }
.viewer-viewport { position: relative; overflow: auto; max-height: 70vh; min-height: 200px; background: #090c13; }
.viewer-viewport:fullscreen {
  max-height: none;
  width: 100vw;
  height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  overflow: hidden;
}
/* Compact, always-accessible fullscreen controls: overlay, never a flex item. */
.viewer-fs-toolbar { display: none; }
.viewer-viewport:fullscreen .viewer-fs-toolbar {
  position: fixed;
  z-index: 5;
  top: 8px;
  left: 50%;
  transform: translateX(-50%);
  display: flex;
  align-items: center;
  gap: 4px;
  max-width: calc(100vw - 16px);
  padding: 4px 5px;
  border: 1px solid rgba(147, 161, 197, .4);
  border-radius: 9px;
  background: rgba(18, 22, 35, .88);
  box-shadow: 0 4px 20px rgba(0, 0, 0, .35);
  color: #f1f3fa;
  font-size: 11px;
  line-height: 1;
  white-space: nowrap;
  overflow-x: auto;
  box-sizing: border-box;
}
.viewer-fs-toolbar button,
.viewer-fs-toolbar select,
.viewer-fs-observe {
  height: 26px;
  flex: 0 0 auto;
  box-sizing: border-box;
  border: 1px solid #596076;
  border-radius: 5px;
  padding: 3px 7px;
  background: #30384e;
  color: #fff;
  font: inherit;
  white-space: nowrap;
}
.viewer-fs-toolbar button[aria-pressed="true"] { background: #6451a8; }
.viewer-fs-toolbar button:disabled,
.viewer-fs-toolbar select:disabled { opacity: .6; }
.viewer-fs-monitor { width: 185px; min-width: 0; cursor: pointer; }
.viewer-fs-id { font-weight: 600; }
.viewer-fs-metrics { color: #b7c2d7; }
.viewer-fs-observe {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  cursor: pointer;
  user-select: none;
}
.viewer-fs-observe.is-on { background: #304b45; border-color: #69b49c; }
.viewer-fs-observe input { margin: 0; accent-color: #69b49c; cursor: pointer; }
.viewer-frame-stale { position:absolute; z-index:2; left:12px; bottom:12px; max-width:80%; padding:8px 12px; background:#24222cdd; color:#ffe1ad; border:1px solid #977b5d; border-radius:5px; font-size:12px; pointer-events:none; }
.viewer-fs-exit { border-color: #7a5e72 !important; }
@media (max-width: 760px) {
  .viewer-viewport:fullscreen .viewer-fs-toolbar {
    left: 8px;
    transform: none;
  }
  .viewer-fs-id, .viewer-fs-metrics { display: none; }
  .viewer-fs-monitor { width: 120px; }
}
/* Diagnostics sit between the toolbar and the canvas viewport.
   The fullscreen element is the viewport alone, so this row stays outside it. */
.viewer-system-notices { display: flex; flex-direction: column; }
/* Fullscreen ignores the WINDOWED scale setting. The inline pixel size is
   calculated from the viewport + decoded frame size, so 800x600 grows to
   1440x1080 on a 1920x1080 display and the mouse grid stays exact. */
.viewer-viewport:fullscreen canvas,
.viewer-viewport:fullscreen.native canvas {
  flex: 0 0 auto;
  max-width: 100%;
  max-height: 100%;
}
.viewer-placeholder { padding: 80px 16px; color: #9aa5bb; text-align: center; font-size: 13px; }
.viewer-lock-notice { margin: 0; padding: 12px; background:#303347; color:#f2dfb6; font-size:13px; }
.viewer-bridge-status { margin:0; padding:9px 12px; color:#cfd8ec; background:#1e2839; font-size:12px; }
.viewer-input-warning { margin:0; padding:7px 12px; color:#f3d09a; background:#302b29; font-size:12px; }
.viewer-input-warning-dismissible { display:flex; align-items:center; gap:12px; }
.viewer-input-warning-dismissible span { flex:1; min-width:0; overflow-wrap:anywhere; }
.viewer-input-warning-dismissible button { flex-shrink:0; border:1px solid #977b5d; border-radius:4px; background:#3d342d; color:#f3d09a; font-size:11px; padding:4px 8px; cursor:pointer; }
.viewer-lock-keyboard { display:flex; flex-direction:column; gap:5px; padding:14px; margin:9px; border:1px solid #6c728d; border-radius:7px; color:#e7eaf6; background:#222b3c; cursor:text; font-size:13px; }
.viewer-lock-keyboard:focus { outline:2px solid #ad9cff; outline-offset:2px; }
.viewer-lock-keyboard span { color:#b9c3d6; font-size:12px; }
.viewer-layout-button {align-self:flex-start; margin-top:5px;}
.file-drop-overlay { position: absolute; inset: 0; display:flex; align-items:center; justify-content:center;
  z-index:2; pointer-events:none; background:rgba(31,24,69,.86); color:#faf8ff;
  font-size:15px; font-weight:600; border:3px dashed #ad9cff; }
/* Compact Android navigation belongs UNDER the rendered phone, not in
   the remote pixels or the surrounding Windows Operator toolbar. */
.viewer-android-screen {
  display:flex;
  flex:0 0 auto;
  flex-direction:column;
  align-items:stretch;
  max-width:none;
}
.viewer-android-screen canvas {
  display:block;
  width:100%;
  height:auto;
  flex:0 0 auto;
}
.viewer-android-navigation {
  display:flex;
  justify-content:space-evenly;
  align-items:center;
  height:44px;
  min-height:44px;
  width:100%;
  background:#10141d;
  border-top:1px solid #293144;
  border-radius:0 0 7px 7px;
  box-sizing:border-box;
}
.viewer-android-navigation button {
  flex:1 1 0;
  height:100%;
  border:0;
  border-radius:0;
  padding:0;
  background:transparent;
  color:#e4e9f4;
  font-size:26px;
  line-height:1;
  font-family:Arial,sans-serif;
}
.viewer-android-navigation button:hover:not(:disabled),
.viewer-android-navigation button:focus-visible {
  background:#253044;
}
.viewer-android-navigation button:disabled {
  opacity:.35;
  cursor:not-allowed;
}
/* Two independently visible pointers: the operator's native cursor stays
   responsive while the Host cursor is embedded in authenticated screen tiles.
   Do not bind the local pointer to remote frame delivery or hide it on canvas. */
canvas { display: block; width: 100%; height: auto; cursor: default; }
canvas:focus { outline: 2px solid #6451a8; outline-offset: -2px; }
.native canvas { width: auto; max-width: none; }
.viewer-foot { padding: 10px 12px; color: #9ca7bd; font-size: 11px; }
</style>
