<script setup lang="ts">
import {computed,ref,onMounted,onBeforeUnmount} from "vue";
import {invoke} from "@tauri-apps/api/core";

type Bootstrap={server:string;deviceId:string};
type Invitation={request_id:string;requester_id:string;target_id:string};
type Offer={request_id:string;id:number;name:string;size:number;direction:string};
type Transfer={request_id:string;id:number;name:string;size:number;done:number;direction:string};

const server=ref("");
const relayDraft=ref("");
const relaySaving=ref(false);
let relayGeneration=0;
const deviceId=ref("");
// Display groups of three for dictation; copy keeps the original nine digits.
const formattedDeviceId=computed(()=>deviceId.value.replace(/^(\d{3})(\d{3})(\d{3})$/,"$1 $2 $3"));
const phase=ref<"starting"|"connecting"|"connected"|"stopped">("starting");
const busy=ref(false);
const paused=ref(false);
const error=ref("");
const info=ref("");
const pending=ref<Invitation|null>(null);
const active=ref("");
const paired=ref(false);
const screenAllowed=ref(false);
const accessAllowed=ref(false);
const settingsOpen=ref(false);
const permanentEnabled=ref(false);
const password=ref("");
const passwordBusy=ref(false);
const passwordMessage=ref("");
const copyStatus=ref("");
const fileOffer=ref<Offer|null>(null);
const transfer=ref<Transfer|null>(null);
const fileStatus=ref("");
let disposed=false;
let pollTimer:ReturnType<typeof setInterval>|undefined;
let retryTimer:ReturnType<typeof setTimeout>|undefined;
let retryDelay=10000;
let reading=false;

async function permissions(){
  try{
    screenAllowed.value=await invoke<boolean>("host_permission",{request:false});
    accessAllowed.value=await invoke<boolean>("host_accessibility",{request:false});
  }catch(e){info.value=String(e);}
}
async function requestPermission(kind:"screen"|"access"){
  try{
    const ok=await invoke<boolean>(kind==="screen"?"host_permission":"host_accessibility",{request:true});
    if(kind==="screen")screenAllowed.value=ok;else accessAllowed.value=ok;
    info.value=ok?"Разрешение получено":"Подтверди разрешение в системных настройках macOS и перезапусти приложение при необходимости";
  }catch(e){info.value=String(e);}
}
async function refreshPassword(){
  try{permanentEnabled.value=await invoke<boolean>("password_status");}
  catch(e){passwordMessage.value=String(e);}
}
async function setPassword(){
  if(passwordBusy.value)return;
  passwordBusy.value=true;
  const value=password.value;password.value="";
  try{
    await invoke("password_set",{password:value});
    passwordMessage.value="Постоянный пароль установлен";
    await refreshPassword();
  }catch(e){passwordMessage.value=String(e);}
  finally{passwordBusy.value=false;}
}
async function disablePassword(){
  if(passwordBusy.value)return;
  passwordBusy.value=true;
  try{
    await invoke("password_disable");
    passwordMessage.value="Постоянный пароль отключён";
    await refreshPassword();
  }catch(e){passwordMessage.value=String(e);}
  finally{passwordBusy.value=false;}
}
function scheduleRetry(){
  if(disposed||paused.value||retryTimer!==undefined)return;
  const delay=retryDelay;
  retryDelay=Math.min(retryDelay*2,30000);
  retryTimer=setTimeout(()=>{retryTimer=undefined;void bootstrap();},delay);
}
async function bootstrap(){
  if(disposed||busy.value||paused.value||relaySaving.value)return;
  if(!server.value){
    phase.value="stopped";
    settingsOpen.value=true;
    info.value="Укажи HTTPS-адрес сервера в настройках.";
    return;
  }
  const generation=relayGeneration;
  if(retryTimer!==undefined){clearTimeout(retryTimer);retryTimer=undefined;}
  busy.value=true;
  error.value="";
  phase.value="starting";
  try{
    // One native call: trusted Relay, Keychain identity, registration, Authority.
    // Screen Recording and Accessibility are NEVER requested by this flow.
    const host=await invoke<Bootstrap>("host_bootstrap");
    if(disposed||generation!==relayGeneration)return;
    server.value=host.server;
    deviceId.value=host.deviceId;
    await permissions();
    if(disposed||generation!==relayGeneration)return;
    await invoke("operator_start",{server:host.server,deviceId:host.deviceId});
    if(disposed||generation!==relayGeneration){
      await invoke("operator_stop");
      return;
    }
    phase.value="connecting";
    retryDelay=10000;
    if(pollTimer===undefined)pollTimer=setInterval(()=>{void readEvents();},500);
    void readEvents();
  }catch(e){
    if(!disposed&&generation===relayGeneration){
      error.value=String(e);
      phase.value="stopped";
      scheduleRetry();
    }
  }finally{busy.value=false;}
}
async function loadSavedRelay(){
  try{
    const selected=await invoke<string|null>("host_relay_get");
    if(disposed)return;
    server.value=selected||"";
    relayDraft.value=selected||"";
    if(selected)void bootstrap();
    else{
      phase.value="stopped";
      settingsOpen.value=true;
      info.value="Для начала работы укажи адрес своего сервера Relay в настройках.";
    }
  }catch(e){
    if(disposed)return;
    settingsOpen.value=true;
    phase.value="stopped";
    error.value="Не удалось прочитать адрес Relay: "+String(e);
  }
}
async function saveRelay(){
  if(disposed||relaySaving.value||busy.value)return;
  relaySaving.value=true;
  error.value="";
  try{
    // Native storage validates a strict HTTPS origin. It also withdraws
    // the old request/session before switching the selected server.
    const selected=await invoke<string>("host_relay_set",{server:relayDraft.value});
    if(disposed)return;
    relayDraft.value=selected;
    if(server.value===selected){
      info.value="Адрес сервера сохранён.";
      return;
    }
    relayGeneration++;
    server.value=selected;
    deviceId.value="";
    pending.value=null;
    active.value="";
    paired.value=false;
    fileOffer.value=null;
    transfer.value=null;
    fileStatus.value="";
    copyStatus.value="";
    phase.value="stopped";
    paused.value=false;
    retryDelay=10000;
    if(retryTimer!==undefined){clearTimeout(retryTimer);retryTimer=undefined;}
    if(pollTimer!==undefined){clearInterval(pollTimer);pollTimer=undefined;}
    info.value="Сервер изменён. Регистрируем ID и проверяем сертификат нового сервера.";
  }catch(e){
    error.value="Не удалось сохранить сервер: "+String(e);
    return;
  }finally{
    relaySaving.value=false;
  }
  void bootstrap();
}
async function readEvents(){
  if(reading||disposed)return;
  reading=true;
  const generation=relayGeneration;
  try{
    const events=await invoke<Array<Record<string,any>>>("operator_events");
    if(disposed||generation!==relayGeneration)return;
    for(const e of events){
      switch(e.type){
        case "connected":phase.value="connected";error.value="";retryDelay=10000;break;
        case "disconnected":
          phase.value="stopped";
          pending.value=null;active.value="";paired.value=false;
          error.value=e.error?String(e.error):"Канал закрыт";
          scheduleRetry();
          break;
        case "pending":
          if(e.target_id===deviceId.value)pending.value={request_id:e.request_id,requester_id:e.requester_id,target_id:e.target_id};
          break;
        case "idle":pending.value=null;break;
        case "terminal":
          if(e.target_id!==deviceId.value)break;
          if(e.state==="accepted"){
            pending.value=null;active.value=e.request_id;paired.value=false;
          }else{
            if(pending.value?.request_id===e.request_id)pending.value=null;
            if(active.value===e.request_id){
              active.value="";paired.value=false;transfer.value=null;fileOffer.value=null;
            }
          }
          break;
        case "product_session":
          if(active.value===e.request_id){paired.value=e.ok===true;info.value=String(e.message||"");}
          break;
        case "authorization_probe":
          if(active.value===e.request_id && !e.ok)info.value=String(e.error||"Authority denied");
          break;
        case "file_offer":
          if(active.value===e.request_id)fileOffer.value=e as Offer;
          break;
        case "file_progress":
          if(active.value===e.request_id)transfer.value=e as Transfer;
          break;
        case "file_complete":
          if(active.value===e.request_id){transfer.value=null;fileOffer.value=null;fileStatus.value=e.name+": "+e.detail;}
          break;
        case "file_error":
          if(active.value===e.request_id){transfer.value=null;fileOffer.value=null;fileStatus.value=String(e.detail);}
          break;
        case "action_rejected":info.value="Действие отклонено";break;
        case "operation":if(e.result!=="ok")info.value="Результат: "+e.result;break;
      }
    }
  }catch(e){error.value=String(e);}
  finally{reading=false;}
}
async function decide(accept:boolean){
  if(!pending.value)return;
  const id=pending.value.request_id;
  if(accept){
    await permissions();
    if(!screenAllowed.value||!accessAllowed.value){info.value="Для доступа нужны разрешения записи экрана и управления";return;}
  }
  try{await invoke("operator_action",{action:accept?"accept":"decline",id});}
  catch(e){info.value=String(e);}
}
async function endSession(){
  if(!active.value)return;
  try{await invoke("operator_action",{action:"end",id:active.value});}
  catch(e){info.value=String(e);}
}
async function chooseFile(){
  try{await invoke("file_choose_send",{requestId:active.value});}
  catch(e){fileStatus.value=String(e);}
}
async function fileDecision(accept:boolean){
  const offer=fileOffer.value;if(!offer)return;
  try{await invoke("file_decision",{requestId:offer.request_id,id:offer.id,accept});fileOffer.value=null;}
  catch(e){fileStatus.value=String(e);}
}
async function cancelFile(){
  const item=transfer.value;if(!item)return;
  try{await invoke("file_cancel",{requestId:item.request_id,id:item.id,direction:item.direction});}
  catch(e){fileStatus.value=String(e);}
}
async function copyId(){
  if(!deviceId.value)return;
  try{
    if(navigator.clipboard?.writeText){await navigator.clipboard.writeText(deviceId.value);}
    else{
      const input=document.createElement("textarea");input.value=deviceId.value;document.body.appendChild(input);
      input.select();const success=document.execCommand("copy");input.remove();
      if(!success)throw Error("Clipboard unavailable");
    }
    copyStatus.value="ID скопирован";
  }catch(e){copyStatus.value="Не удалось скопировать: "+String(e);}
}
async function pause(){
  paused.value=true;
  if(retryTimer!==undefined){clearTimeout(retryTimer);retryTimer=undefined;}
  try{await invoke("operator_stop");phase.value="stopped";info.value="Приём подключений приостановлен";}
  catch(e){error.value=String(e);}
}
function resume(){paused.value=false;void bootstrap();}
onMounted(()=>{void refreshPassword();void loadSavedRelay();});
onBeforeUnmount(()=>{
  disposed=true;
  if(retryTimer!==undefined)clearTimeout(retryTimer);
  if(pollTimer!==undefined)clearInterval(pollTimer);
  void invoke("operator_stop");
});
</script>

<template>
  <main class="host-shell">
    <header class="host-header">
      <div class="host-brand">
        <div class="host-logo">ER</div>
        <div>
          <strong>EloneAl Remote</strong>
          <small>Host · только приём подключений</small>
        </div>
      </div>
      <div class="host-header-right">
        <span class="host-status"><span class="host-dot" :class="{online:phase==='connected',pending:busy||phase==='connecting'}"></span>
          {{phase==='connected'?"На связи":busy||phase==='connecting'?"Подключение":"Не в сети"}}</span>
        <button class="host-quiet" :aria-expanded="settingsOpen" @click="settingsOpen=!settingsOpen">Настройки</button>
      </div>
    </header>

    <section v-if="settingsOpen" class="host-panel host-settings">
      <div class="host-kicker">НАСТРОЙКИ</div>
      <h2>Адрес сервера Relay</h2>
      <p class="host-muted">Адрес настраивается один раз и сохраняется на этом Mac. При следующих запусках Host подключится автоматически, без пересборки приложения.</p>
      <form class="host-settings-row" @submit.prevent="saveRelay">
        <input v-model.trim="relayDraft" type="url" autocomplete="off" spellcheck="false"
          placeholder="https://remote.example.com:43871" maxlength="256" required
          aria-label="HTTPS-адрес Relay"/>
        <button class="host-primary" type="submit"
          :disabled="relaySaving||busy||!relayDraft.trim()">
          {{relaySaving?"Сохраняем…":"Сохранить сервер"}}
        </button>
      </form>
      <p class="host-muted">При смене сервера текущий сеанс завершится. Новый сервер выдаст собственный ID после регистрации. Старый ID не переносится.</p>
      <h2>Постоянный пароль</h2>
      <p class="host-muted">Необязательно. Без пароля каждое подключение требует ручного подтверждения. С паролем решение принимает локальный Host по защищённому E2E-каналу.</p>
      <p class="host-muted">Состояние: <strong>{{permanentEnabled?"Включён":"Выключен"}}</strong></p>
      <form class="host-settings-row" @submit.prevent="setPassword">
        <input v-model="password" type="password" autocomplete="new-password" minlength="12" maxlength="256" placeholder="Новый пароль, от 12 символов" required/>
        <button class="host-primary" type="submit" :disabled="passwordBusy||password.length<12">{{permanentEnabled?"Изменить":"Включить"}}</button>
      </form>
      <button v-if="permanentEnabled" class="host-danger" :disabled="passwordBusy" @click="disablePassword">Отключить постоянный пароль</button>
      <p v-if="passwordMessage" class="host-muted" role="status">{{passwordMessage}}</p>
    </section>

    <section class="host-server" aria-label="Подключение к серверу">
      <div>
        <div class="host-kicker">СЕРВЕР</div>
        <strong class="host-server-name">{{server||"Адрес Relay ещё не указан"}}</strong>
        <p class="host-muted">{{phase==="connected"?"Защищённое соединение активно":busy?"Регистрация, сертификат и подключение…":paused?"Приём приостановлен":error||"Ожидание соединения"}}</p>
      </div>
      <button v-if="!server" class="host-primary" @click="settingsOpen=true">Указать сервер</button>
      <button v-else-if="paused" class="host-secondary" @click="resume">Возобновить</button>
      <button v-else-if="phase==='connected'" class="host-quiet" @click="pause">Приостановить</button>
      <button v-else class="host-secondary" :disabled="busy||relaySaving" @click="bootstrap">Повторить</button>
    </section>

    <div class="host-cards">
      <section class="host-panel host-identity">
        <div class="host-kicker">ЭТОТ КОМПЬЮТЕР</div>
        <div class="host-card-top"><h2>Ваш ID</h2><span v-if="phase==='connected'" class="host-ready">Подтверждён</span></div>
        <div class="host-id-row">
          <div class="host-id">{{formattedDeviceId||"— — —"}}</div>
          <button class="host-secondary" :disabled="!deviceId" @click="copyId">Копировать</button>
        </div>
        <p class="host-muted">Сообщите этот постоянный ID специалисту. Приложение принимает подключения, пока открыто.</p>
        <p v-if="copyStatus" class="host-muted" role="status">{{copyStatus}}</p>
      </section>

      <section class="host-panel host-access">
        <div class="host-kicker">УДАЛЁННАЯ ПОДДЕРЖКА</div>
        <h2>Доступ к Mac</h2>
        <p class="host-muted">Разрешения на доступ к экрану и управление подтверждаются в macOS вручную. Остальная подготовка выполняется автоматически.</p>
        <div class="host-permission">
          <span class="host-permission-label"><span class="host-permission-mark" :class="screenAllowed?'granted':'denied'" aria-hidden="true">{{screenAllowed?"✓":"✕"}}</span> Доступ к экрану</span>
          <button class="host-secondary" @click="requestPermission('screen')">{{screenAllowed?"Проверить":"Разрешить"}}</button>
        </div>
        <div class="host-permission">
          <span class="host-permission-label"><span class="host-permission-mark" :class="accessAllowed?'granted':'denied'" aria-hidden="true">{{accessAllowed?"✓":"✕"}}</span> Управление</span>
          <button class="host-secondary" @click="requestPermission('access')">{{accessAllowed?"Проверить":"Разрешить"}}</button>
        </div>
        <p class="host-muted">Для применения разрешений иногда нужно перезапустить приложение.</p>
      </section>
    </div>

    <section v-if="pending" class="host-panel host-request" aria-live="polite">
      <div class="host-kicker">ВХОДЯЩЕЕ ПОДКЛЮЧЕНИЕ</div>
      <h2>Запрос от {{pending.requester_id}}</h2>
      <p class="host-muted">Разрешение откроет просмотр экрана, управление и передачу файлов до завершения сеанса.</p>
      <div class="host-actions">
        <button class="host-secondary" @click="decide(false)">Отклонить</button>
        <button class="host-primary" @click="decide(true)">Разрешить управление</button>
      </div>
    </section>

    <section v-if="active" class="host-panel host-request" aria-live="polite">
      <div class="host-kicker">АКТИВНЫЙ СЕАНС</div>
      <h2>{{paired?"Удалённая поддержка подключена":"Устанавливаем защищённый сеанс…"}}</h2>
      <div class="host-actions">
        <button class="host-danger" @click="endSession">Завершить сеанс</button>
        <button class="host-secondary" :disabled="!paired" @click="chooseFile">Отправить файл</button>
      </div>
      <div v-if="fileOffer" class="host-file">
        <p>Получить файл {{fileOffer.name}} ({{fileOffer.size}} байт)?</p>
        <button class="host-primary" @click="fileDecision(true)">Принять файл</button>
        <button class="host-secondary" @click="fileDecision(false)">Отклонить</button>
      </div>
      <div v-if="transfer" class="host-file">
        <p>{{transfer.name}} — {{transfer.done}} / {{transfer.size}} байт</p>
        <progress :value="transfer.done" :max="Math.max(1,transfer.size)"></progress>
        <button class="host-secondary" @click="cancelFile">Отменить передачу</button>
      </div>
      <p v-if="fileStatus" class="host-muted">{{fileStatus}}</p>
    </section>
    <p v-if="error" class="host-feedback" role="alert">{{error}}</p>
    <p v-if="info" class="host-muted" role="status">{{info}}</p>
    <footer>EloneAl Remote Host · macOS · 0.2.0-alpha.1</footer>
  </main>
</template>
<style scoped>
.host-shell{max-width:980px;margin:0 auto;padding:24px 24px 30px;color:#e7edf8;background:#0b0f18;min-height:100vh}
.host-shell *{box-sizing:border-box}
.host-header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:20px}
.host-brand{display:flex;align-items:center;gap:14px}
.host-logo{width:53px;height:53px;border-radius:12px;background:linear-gradient(145deg,#425a98,#222c54);border:1px solid #718ad5;display:grid;place-items:center;font-size:23px;font-weight:800}
.host-brand strong{display:block;font-size:19px}
.host-brand small{display:block;margin-top:3px;color:#aab8cf;font-size:12px}
.host-header-right,.host-actions{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.host-status{font-size:12px;background:#1b263b;border-radius:99px;padding:9px 13px;border:1px solid #3c4c6a}
.host-dot{display:inline-block;width:8px;height:8px;background:#77859d;border-radius:50%;margin-right:5px}
.host-dot.online{background:#5ad99d}.host-dot.pending{background:#e2bb70}
.host-panel,.host-server{background:#151c2d;border:1px solid #333e57;border-radius:13px;padding:22px;margin-bottom:15px}
.host-server{display:flex;align-items:center;justify-content:space-between;gap:12px}
.host-server-name{font-size:15px;overflow-wrap:anywhere}
.host-kicker{font-size:11px;font-weight:700;letter-spacing:1.6px;color:#8da7e4;margin-bottom:9px}
.host-cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:15px}
.host-card-top{display:flex;justify-content:space-between;align-items:center;gap:12px}
h2{font-size:18px;margin:0 0 15px}
.host-ready{font-size:11px;color:#8ce5b5;font-weight:650}
.host-id-row{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.host-id{font-size:clamp(22px,3vw,34px);font-weight:750;letter-spacing:1px;white-space:nowrap;font-variant-numeric:tabular-nums}
.host-muted{color:#b6c0d0;font-size:13px;line-height:1.55;margin:9px 0}
.host-quiet,.host-secondary,.host-primary,.host-danger{font:inherit;font-weight:650;border-radius:8px;padding:10px 14px;cursor:pointer;color:#edf2fc;border:1px solid #485674;background:#2c3b59}
.host-quiet{background:transparent}
.host-primary{background:#4d68b1;border-color:#5875c2}
.host-danger{background:#743a50;border-color:#87475e}
button:disabled{opacity:.5;cursor:default}
.host-permission{display:flex;align-items:center;justify-content:space-between;gap:8px;margin:12px 0;padding:9px 0;border-bottom:1px solid #303d55;font-size:13px}
.host-permission-label{display:inline-flex;align-items:center;gap:9px}
.host-permission-mark{display:inline-flex;align-items:center;justify-content:center;min-width:19px;font-size:19px;line-height:1;font-weight:800}
.host-permission-mark.granted{color:#5ad99d}
.host-permission-mark.denied{color:#ff6678}
.host-settings-row{display:flex;gap:10px;flex-wrap:wrap;margin:15px 0}
input{flex:1;min-width:210px;color:#fff;background:#0d1423;border:1px solid #485674;border-radius:8px;padding:11px;font:inherit}
.host-file{margin-top:16px;border-top:1px solid #3b4662;padding-top:12px}
progress{max-width:100%}
.host-feedback{margin-top:15px;background:#38232a;color:#ffd2d8;padding:12px 15px;border-radius:8px;overflow-wrap:anywhere}
footer{color:#74849c;font-size:11px;margin-top:26px}
@media(max-width:620px){.host-cards{grid-template-columns:1fr}.host-shell{padding:16px}.host-id{letter-spacing:0.5px}}
</style>
