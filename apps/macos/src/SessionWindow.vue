<script setup lang="ts">
import {ref,onMounted,onBeforeUnmount} from "vue";
import {invoke} from "@tauri-apps/api/core";
import {mapCanvasPoint,scanCode,wheelDelta} from "./remote-input";
const active=ref(new URLSearchParams(location.search).get("request") || "");
const controlMessage=ref("Подключаем экран…");
const area=ref<HTMLElement|null>(null);
const original=ref(false);
const fullscreen=ref(false);
const displayWidth=ref(0),displayHeight=ref(0);
function resize(){
  const c=canvas.value, box=area.value;
  if(!c||!box)return;
  const scale=original.value?1:Math.min(box.clientWidth/c.width,box.clientHeight/c.height);
  displayWidth.value=Math.max(1,Math.floor(c.width*scale));
  displayHeight.value=Math.max(1,Math.floor(c.height*scale));
}
async function toggleFullscreen(){
  try {fullscreen.value=await invoke<boolean>("session_fullscreen");}
  catch(e){controlMessage.value=String(e);}
}
async function action(kind:string,id:string){
  if(kind!=="end")return;
  try{await invoke("session_end",{requestId:id});}catch(e){controlMessage.value=String(e);}
}
const canvas = ref<HTMLCanvasElement | null>(null);
const ended = ref(false);
const frameSeen = ref(false);
const monitorId = ref(0);
const inputEnabled = ref(true);
let lastMove = 0;
let inputChain = Promise.resolve();
let queued = 0;
function sendInput(kind:number,code=0,flags=0,value=0,x=0,y=0) {
  const c=canvas.value;
  if (!c || !active.value || ended.value || !frameSeen.value || (!inputEnabled.value && kind!==6)) return;
  if (kind===1 && queued>1) return;
  const args={requestId:active.value,monitorId:monitorId.value,screenWidth:c.width,screenHeight:c.height,x,y,kind,code,flags,value};
  if (queued>=64) { if(kind!==1){inputEnabled.value=false;void action("end",active.value);} return; }
  queued++;
  inputChain=inputChain.then(async()=>{
    if(args.requestId!==active.value || ended.value || (!inputEnabled.value && kind!==6)) return;
    await invoke("operator_input",args);
  }).catch(e=>{controlMessage.value=String(e);inputEnabled.value=false;void action("end",args.requestId);}).finally(()=>{queued--;});
}
function pointer(e:MouseEvent,kind:number,down=false) {
  const c=canvas.value;if(!c || !inputEnabled.value)return;
  const p=mapCanvasPoint(c,e.clientX,e.clientY,true);if(!p)return;
  if(kind===1){const now=performance.now();if(now-lastMove<16)return;lastMove=now;}
  if(kind===2){const b=[1,3,2][e.button];if(!b)return;if(down)c.focus();sendInput(2,b,down?1:0,0,p.x,p.y);}
  else sendInput(1,0,0,0,p.x,p.y);
}
function wheel(e:WheelEvent) {
  const c=canvas.value;if(!c || !inputEnabled.value)return;
  const p=mapCanvasPoint(c,e.clientX,e.clientY);if(!p)return;
  const v=wheelDelta(e.deltaY,e.deltaMode);if(v)sendInput(3,0,0,v,p.x,p.y);
  const h=-wheelDelta(e.deltaX,e.deltaMode);if(h)sendInput(4,0,0,h,p.x,p.y);
}
function key(e:KeyboardEvent,down:boolean) {
  if(!inputEnabled.value || !frameSeen.value)return;
  const scan=scanCode(e.code);if(!scan)return;
  e.preventDefault();sendInput(5,scan.code,(down?1:0)|(scan.extended?2:0));
}
function releaseInput(){sendInput(6);}
function toggleInput(){if(inputEnabled.value)releaseInput();inputEnabled.value=!inputEnabled.value;}
window.addEventListener("blur",releaseInput);

let frameTimer: ReturnType<typeof setInterval> | undefined;
let drawing = false;
let lastSequence = 0;
async function drawFrames() {
  if (drawing || !active.value || ended.value) return;
  drawing = true;
  try {
    const tiles = await invoke<Array<Record<string, any>>>("operator_frames");
    let changed = false;
    for (const tile of tiles) {
      if (tile.request_id !== active.value || ended.value) continue;
      if (tile.sequence !== lastSequence + 1 || (!lastSequence && !tile.reset)) throw new Error("Потеря последовательности изображения");
      const c = canvas.value;
      if (!c) throw new Error("Экран недоступен");
      const img = new Image();
      await new Promise<void>((resolve,reject) => {
        img.onload = () => resolve(); img.onerror = () => reject(new Error("Ошибка декодирования экрана"));
        if (tile.mime !== "image/webp" && tile.mime !== "image/jpeg") {
          reject(new Error("Неизвестный формат изображения"));return;
        }
        img.src = "data:" + tile.mime + ";base64," + tile.data;
      });
      if (tile.request_id !== active.value || ended.value) break;
      if (img.naturalWidth!==tile.width || img.naturalHeight!==tile.height) throw new Error("Неверный размер плитки экрана");
      if (tile.reset) { c.width = tile.screen_width; c.height = tile.screen_height; c.getContext("2d")?.clearRect(0,0,c.width,c.height); }
      c.getContext("2d")?.drawImage(img,tile.x,tile.y,tile.width,tile.height);
      monitorId.value = tile.monitor_id;
      lastSequence = tile.sequence; frameSeen.value = true; controlMessage.value = "Подключено"; changed = true;
    }
    if(changed)resize();
  } catch (e) { controlMessage.value = String(e); ended.value = true; frameSeen.value = false; if (active.value) await action("end",active.value); }
  finally { drawing = false; }
}

onMounted(()=>{
  window.addEventListener("resize",resize);
  frameTimer=setInterval(drawFrames,80);
  resize();
});
onBeforeUnmount(()=>{
  window.removeEventListener("resize",resize);
  window.removeEventListener("blur",releaseInput);
  if(frameTimer!==undefined)clearInterval(frameTimer);
});
</script>
<template>
  <main class="session">
    <header class="toolbar">
      <button @click="original=!original;resize()">{{original?"Вписать в окно":"Оригинальный размер"}}</button>
      <button @click="toggleFullscreen">{{fullscreen?"Выйти из полного экрана":"На весь экран"}}</button>
      <button @click="toggleInput" :disabled="!frameSeen">{{inputEnabled?"Заблокировать мой ввод":"Разрешить мой ввод"}}</button>
      <button :disabled="!frameSeen" @click="invoke('file_choose_send',{requestId:active}).catch(e=>controlMessage=String(e))">Отправить файл</button>
      <button class="end" @click="action('end',active)">Завершить</button>
      <span class="status" v-if="!fullscreen">{{controlMessage}}</span>
    </header>
    <div ref="area" class="viewport" :class="{original}">
      <canvas tabindex="0" @mousemove="pointer($event,1)" @mousedown.prevent="pointer($event,2,true)" @mouseup.prevent="pointer($event,2,false)" @mouseleave="releaseInput" @blur="releaseInput" @contextmenu.prevent @wheel.prevent="wheel" @keydown="key($event,true)" @keyup="key($event,false)" v-show="!ended" ref="canvas"  :style="{width: displayWidth + 'px', height: displayHeight + 'px'}"></canvas>
    </div>
  </main>
</template>
<style scoped>
.session{height:100vh;display:flex;flex-direction:column;background:#080b10;overflow:hidden}
.toolbar{flex:none;display:flex;align-items:center;gap:6px;padding:8px;flex-wrap:wrap;background:#151c2d}
.toolbar button{padding:7px 10px;font-size:12px;border:0;border-radius:6px;background:#35476d;color:white;cursor:pointer}
.toolbar button.end{background:#9e394d}
.status{font-size:12px;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.viewport{flex:1;min-height:0;min-width:0;display:flex;align-items:center;justify-content:center;overflow:hidden}
.viewport.original{display:block;overflow:auto}
canvas{display:block;flex:none;background:black;outline:none}
</style>
