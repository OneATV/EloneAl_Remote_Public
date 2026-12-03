<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from "vue";
import { invoke } from "@tauri-apps/api/core";
import { emitTo, listen, type UnlistenFn } from "@tauri-apps/api/event";
import ProductRemoteViewer from "./components/ProductRemoteViewer.vue";

type SessionContext = {
  request_id: string;
  viewer_id: string;
  host_id: string;
};
type MonitorCatalog = {
  selected: number;
  session_locked?: boolean | null;
  secure_desktop?: boolean | null;
  secure_desktop_status?: string | null;
  secure_capture_status?: string | null;
  input_status?: string | null;
  screens: Array<{
    id: number; name: string; width: number; height: number;
    left: number; top: number; primary: boolean;
  }>;
};
type BridgeEvent = {
  type: string;
  request_id?: string;
  catalog?: MonitorCatalog;
  ok?: boolean;
  message?: string;
  state?: string;
  error?: string | null;
};

const session=ref<SessionContext|null>(null);
const monitorCatalog=ref<MonitorCatalog|null>(null);
const errorMessage=ref("");
const ending=ref(false);
const fileSending=ref(false);
const fileMessage=ref("");
let disposed=false;
const subscriptions:UnlistenFn[]=[];

// Main owns the authenticated connection and decides whether a session is
// active. This window owns only its screen, input focus and local UI state.
onMounted(async()=>{
  try{
    const consentOff=await listen<BridgeEvent>("er-consent",({payload})=>{
      if(payload.type==="stopped"){
        ending.value=true;
        errorMessage.value="Связь с сервером завершилась.";
        return;
      }
      if(!session.value || payload.request_id!==session.value.request_id)return;
      if(payload.type==="product_monitors" && payload.catalog){
        monitorCatalog.value=payload.catalog;
      }else if(payload.type==="terminal" && payload.state==="ended"){
        ending.value=true;
      }else if(payload.type==="product_session" && !payload.ok &&
               payload.message==="session ended"){
        ending.value=true;
        errorMessage.value="Защищённый сеанс завершился.";
      }
    });
    if(disposed){consentOff();return;}
    subscriptions.push(consentOff);
    const catalogOff=await listen<{request_id:string;catalog:MonitorCatalog}>(
      "er-session-monitor-catalog",({payload})=>{
        if(payload.request_id===session.value?.request_id){
          monitorCatalog.value=payload.catalog;
        }
      });
    if(disposed){catalogOff();return;}
    subscriptions.push(catalogOff);

    const context=await invoke<SessionContext>("product_session_window_context");
    if(disposed)return;
    session.value=context;
    // The main UI may have received the initial monitor catalog before this
    // window was ready. Ask it to send its current snapshot after listeners
    // are installed; subsequent updates arrive via the same E2E event bus.
    await emitTo("main","er-session-window-ready",{request_id:context.request_id});
  }catch(error){
    if(!disposed)errorMessage.value="Не удалось открыть сеанс: "+String(error);
  }
});

onBeforeUnmount(()=>{
  disposed=true;
  for(const off of subscriptions)off();
});

async function requestClose():Promise<void>{
  if(!session.value || ending.value)return;
  ending.value=true;
  errorMessage.value="";
  try{
    await emitTo("main","er-session-window-close-requested",{
      request_id:session.value.request_id,
    });
  }catch(error){
    ending.value=false;
    errorMessage.value="Не удалось завершить сеанс: "+String(error);
  }
}
async function openFileManager():Promise<void>{
  if(!session.value || ending.value)return;
  try{
    await invoke("product_file_manager_window_open",{requestId:session.value.request_id});
  }catch(error){
    fileMessage.value="Не удалось открыть файловый менеджер: "+String(error);
  }
}
async function sendFile():Promise<void>{
  if(!session.value || ending.value || fileSending.value)return;
  fileSending.value=true;
  try{
    await invoke("product_file_pick",{requestId:session.value.request_id});
    fileMessage.value="";
  }catch(error){
    fileMessage.value="Не удалось отправить файл: "+String(error);
  }finally{fileSending.value=false;}
}
</script>

<template>
  <div class="session-window">
    <template v-if="session">
      <ProductRemoteViewer
        :key="session.request_id"
        standalone
        :request-id="session.request_id"
        :sender-id="session.host_id"
        :viewer-id="session.viewer_id"
        :monitor-catalog="monitorCatalog"
      />
      <div class="session-window-actions">
        <span class="session-window-id">Компьютер {{ session.host_id }}</span>
        <span v-if="errorMessage || fileMessage" class="session-window-message" role="status">
          {{ errorMessage || fileMessage }}
        </span>
        <button type="button" class="session-window-send"
          :disabled="ending" @click="openFileManager">Файловый менеджер</button>
        <button type="button" class="session-window-send"
          :disabled="fileSending || ending" @click="sendFile">
          {{ fileSending ? "Выбираем…" : "Отправить файл" }}
        </button>
        <button type="button" class="session-window-end"
          :disabled="ending" @click="requestClose">
          {{ ending ? "Завершаем…" : "Завершить сеанс" }}
        </button>
      </div>
    </template>
    <div v-else class="session-window-loading" role="status">
      {{ errorMessage || "Открываем защищённый удалённый рабочий стол…" }}
    </div>
  </div>
</template>

<style scoped>
.session-window { position: relative; width: 100%; height: 100vh; min-height: 0; overflow: hidden; background: #090c13; }
.session-window :deep(.product-viewer.standalone) { height: calc(100vh - 42px); }
.session-window-actions {
  display: flex; align-items: center; gap: 9px; height: 42px;
  padding: 5px 12px; border-top: 1px solid #353d55;
  background: #1b2030; color: #b7c2d7; font-size: 11px;
}
.session-window-id { flex: 0 1 auto; min-width: 0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.session-window-message { flex: 1 1 auto; min-width: 0; color: #efb4b8; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.session-window-actions button {
  flex: 0 0 auto; border: 1px solid #596076; border-radius: 6px;
  padding: 6px 9px; background: #30384e; color: #fff; font-size: 11px;
}
.session-window-send { margin-left: auto; }
.session-window-actions .session-window-end { border-color: #9c5e70; color: #ffd2d4; }
.session-window-actions button:disabled { opacity: .6; }
.session-window-loading { padding: 25px; color: #aab5cd; font-size: 13px; }
</style>
