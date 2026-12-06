<script setup lang="ts">
import { computed, ref, onBeforeUnmount, onMounted } from "vue";
import { invoke } from "@tauri-apps/api/core";
import SessionWindow from "./SessionWindow.vue";
import HostOnly from "./HostOnly.vue";
const hostOnly=import.meta.env.VITE_ELONEAL_HOST_ONLY==="1";
const isSession = new URLSearchParams(location.search).has("request");

type ProbeResult = {
  identity: string;
  version: string;
  registrationEnabled: boolean;
};

const relayStorageKey = "eloneal.remote.relay.v1";
function savedRelay(): string {
  try {
    const value = localStorage.getItem(relayStorageKey) || "";
    const url = new URL(value);
    return url.protocol === "https:" && value.length <= 256 ? value : "";
  } catch { return ""; }
}
const address = ref(savedRelay());
const running = ref(false);
const result = ref<ProbeResult | null>(null);
const error = ref("");
const device = ref<{ deviceId: string; created: boolean } | null>(null);
const verifiedAddress = ref("");
const certificateReady = ref(false);
const channel = ref("stopped");
const target = ref("");

// Local address book follows the Windows schema; it never stores passwords.
type RemoteComputer={device_id:string;label:string;favorite:boolean;last_connected_ms:number|null};
const addressBook=ref<RemoteComputer[]>([]);
const bookTab=ref<"recent"|"favorites"|"all">("recent");
const bookSearch=ref("");
const bookBusy=ref(false);
const bookError=ref("");
const bookMessage=ref("");
const editingDeviceId=ref("");
const editingName=ref("");
const bookCounts=computed(()=>({
  recent:addressBook.value.filter(c=>c.last_connected_ms!==null).length,
  favorites:addressBook.value.filter(c=>c.favorite).length,
  all:addressBook.value.length,
}));
const visibleComputers=computed(()=>{
  const query=bookSearch.value.toLocaleLowerCase("ru-RU").replace(/\s+/g,"").trim();
  return addressBook.value.filter(c=>bookTab.value!=="recent"||c.last_connected_ms!==null)
    .filter(c=>bookTab.value!=="favorites"||c.favorite)
    .filter(c=>!query||[c.label,c.device_id].some(value=>
      value.toLocaleLowerCase("ru-RU").replace(/\s+/g,"").includes(query)))
    .slice(0,bookTab.value==="recent"?30:250);
});
function validComputerId(id:string){return /^[1-9][0-9]{8}$/.test(id);}
function lastVisit(c:RemoteComputer):string{
  return c.last_connected_ms===null?"Добавлен вручную":
    "Были на связи: "+new Date(c.last_connected_ms).toLocaleString("ru-RU");
}
async function loadBook():Promise<void>{
  try{addressBook.value=await invoke<RemoteComputer[]>("book_list");bookError.value="";}
  catch(e){bookError.value="Не удалось открыть адресную книгу: "+String(e);}
}
async function addCurrentId():Promise<void>{
  if(bookBusy.value||!validComputerId(target.value))return;
  bookBusy.value=true;
  try{await invoke("book_add",{deviceId:target.value});bookTab.value="all";
    bookMessage.value="Компьютер добавлен.";await loadBook();}
  catch(e){bookMessage.value="Не удалось добавить компьютер: "+String(e);}
  finally{bookBusy.value=false;}
}
async function editComputer(c:RemoteComputer,operation:"rename"|"favorite"|"remove",value:string):Promise<void>{
  if(bookBusy.value)return;
  bookBusy.value=true;
  try{await invoke("book_edit",{deviceId:c.device_id,action:operation,value});
    editingDeviceId.value="";
    bookMessage.value=operation==="remove"?"Карточка удалена.":operation==="rename"?"Название изменено.":"Избранное обновлено.";
    await loadBook();}
  catch(e){bookMessage.value="Не удалось изменить карточку: "+String(e);}
  finally{bookBusy.value=false;}
}
function renameComputer(c:RemoteComputer):void{editingDeviceId.value=c.device_id;editingName.value=c.label;}
function removeComputer(c:RemoteComputer):void{
  if(window.confirm("Удалить компьютер "+(c.label||c.device_id)+" из адресной книги?"))
    void editComputer(c,"remove","");
}
async function connectComputer(c:RemoteComputer):Promise<void>{
  target.value=c.device_id;
  if(channel.value!=="connected"||!device.value||!certificateReady.value){
    bookMessage.value="ID подставлен. Сначала подключись к Relay.";return;
  }
  if(pending.value||active.value){
    bookMessage.value="Заверши текущий запрос или сеанс перед новым подключением.";return;
  }
  bookMessage.value="";
  await action("request",c.device_id);
}

const pending = ref<{request_id: string; requester_id: string; target_id: string} | null>(null);
const active = ref("");
const controlMessage = ref("");
const paired = ref(false);
const ended=ref(false);
const hostActive=ref(false);
const passwordEnabled=ref(false);
const ownPassword=ref("");
const incomingPassword=ref("");
const passwordBusy=ref(false);
const passwordMessage=ref("");
async function passwordRefresh(){try{passwordEnabled.value=await invoke<boolean>("password_status");}catch(e){passwordMessage.value=String(e);}}
onMounted(()=>{if(!isSession && !hostOnly){void passwordRefresh();void loadBook();}});
async function savePassword(){
  if(passwordBusy.value)return;
  passwordBusy.value=true;const value=ownPassword.value;ownPassword.value="";
  try{await invoke("password_set",{password:value});passwordMessage.value="Постоянный пароль установлен";await passwordRefresh();}
  catch(e){passwordMessage.value=String(e);}finally{passwordBusy.value=false;}
}
async function removePassword(){
  if(passwordBusy.value)return;
  passwordBusy.value=true;
  try{await invoke("password_disable");passwordMessage.value="Постоянный пароль отключён";await passwordRefresh();}
  catch(e){passwordMessage.value=String(e);}finally{passwordBusy.value=false;}
}
async function submitRemotePassword(){
  if(!pending.value)return;
  const id=pending.value.request_id;
  const password=incomingPassword.value;incomingPassword.value="";
  try{await invoke("operator_password",{requestId:id,password});passwordMessage.value="Проверяем пароль через E2E";}
  catch(e){passwordMessage.value=String(e);}
}

const fileOffer=ref<any>(null);
const transfer=ref<any>(null);
const fileStatus=ref("");
async function chooseFile(){try{await invoke("file_choose_send",{requestId:active.value});}catch(e){fileStatus.value=String(e);}}
async function fileDecision(accept:boolean){const p=fileOffer.value;if(!p)return;try{await invoke("file_decision",{requestId:p.request_id,id:p.id,accept});fileOffer.value=null;}catch(e){fileStatus.value=String(e);}}
async function cancelFile(){const p=transfer.value;if(!p)return;try{await invoke("file_cancel",{requestId:p.request_id,id:p.id,direction:p.direction});}catch(e){fileStatus.value=String(e);}}

async function grantScreen(){try{const ok=await invoke<boolean>("host_permission",{request:true});controlMessage.value=ok?"Запись экрана разрешена":"Разреши запись экрана в системных настройках macOS и перезапусти приложение при необходимости";}catch(e){controlMessage.value=String(e);}}
async function grantAccessibility(){try{const ok=await invoke<boolean>("host_accessibility",{request:true});controlMessage.value=ok?"Управление разрешено":"Разреши EloneAl Remote в системных настройках Универсального доступа";}catch(e){controlMessage.value=String(e);}}
let reading = false;
let timer: ReturnType<typeof setInterval> | undefined;
async function readEvents() {
  if (reading) return;
  reading = true;
  try {
    const events = await invoke<Array<Record<string, any>>>("operator_events");
    for (const e of events) {
      switch (e.type) {
        case "file_offer": if(e.request_id===active.value)fileOffer.value=e; break;
        case "file_progress": if(e.request_id===active.value)transfer.value=e; break;
        case "file_complete": if(e.request_id===active.value){transfer.value=null;fileOffer.value=null;fileStatus.value=e.name+": "+e.detail;} break;
        case "file_error": if(e.request_id===active.value){transfer.value=null;fileOffer.value=null;fileStatus.value=String(e.detail);} break;
        case "password_result":
          if(e.request_id===pending.value?.request_id){passwordMessage.value=e.ok?"Пароль подтверждён; ожидаем принятия соединения":String(e.message||"Не удалось подтвердить пароль");}
          break;
        case "book_updated": await loadBook();break;
        case "book_error": bookError.value="Историю не удалось сохранить: "+String(e.message);break;
        case "connected": channel.value = "connected"; break;
        case "disconnected": hostActive.value=false; if(active.value) await invoke("session_close",{requestId:active.value}); channel.value = "stopped"; pending.value = null; active.value = ""; paired.value = false; controlMessage.value = e.error || "Канал закрыт"; break;
        case "pending": if(pending.value?.request_id!==e.request_id){incomingPassword.value="";} pending.value = {request_id:e.request_id, requester_id:e.requester_id,target_id:e.target_id}; break;
        case "idle": pending.value = null; break;
        case "operation": controlMessage.value = "Результат: " + e.result; break;
        case "action_rejected": controlMessage.value = "Действие отклонено"; break;
        case "terminal":
          controlMessage.value = "Запрос: " + e.state;
          if (e.state === "accepted" && e.requester_id === device.value?.deviceId) { active.value = e.request_id; ended.value = false; try { await invoke("session_open",{requestId:e.request_id,targetId:e.target_id}); } catch(err){controlMessage.value=String(err); await action("end",e.request_id);} }
          else if(e.state==="accepted" && e.target_id===device.value?.deviceId){active.value=e.request_id;hostActive.value=true;ended.value=false;}
          else if (active.value === e.request_id) { await invoke("session_close",{requestId:e.request_id}); active.value = ""; paired.value = false; hostActive.value=false; }
          break;
        case "product_session":
          if (active.value === e.request_id) { paired.value = e.ok === true; ended.value = !e.ok; if (!e.ok) {await invoke("session_close",{requestId:e.request_id});hostActive.value=false;} controlMessage.value = String(e.message); }
          break;
        case "authorization_probe":
          if (active.value === e.request_id) { paired.value = e.ok === true; controlMessage.value = e.ok ? "Authority: разрешение подтверждено" : String(e.error || "Разрешение завершено"); }
          break;
      }
    }
  } catch (e) { controlMessage.value = String(e); }
  finally { reading = false; }
}
async function startControl() {
  if (!device.value || !certificateReady.value || channel.value !== "stopped") return;
  channel.value = "starting";
  controlMessage.value = "";
  try {
    await invoke("operator_start", {server:verifiedAddress.value, deviceId:device.value.deviceId});
    if (timer === undefined) timer = setInterval(readEvents, 500);

  } catch (e) { channel.value = "stopped"; controlMessage.value = String(e); }
}
async function action(kind: string, id: string) {
  try { await invoke("operator_action", {action:kind,id}); }
  catch (e) { controlMessage.value = String(e); }
}
async function stopControl() {

  try { await invoke("operator_stop"); channel.value = "stopping"; }
  catch (e) { controlMessage.value = String(e); }
}
onBeforeUnmount(() => { if (!isSession && !hostOnly) { if (timer !== undefined) clearInterval(timer); void invoke("operator_stop"); } });


async function prepareCertificate(): Promise<void> {
  if (running.value || channel.value !== "stopped" || !device.value || address.value.trim() !== verifiedAddress.value) return;
  running.value = true;
  certificateReady.value = false;
  error.value = "";
  try {
    const id = await invoke<string>("prepare_certificate", { server: verifiedAddress.value });
    if (id !== device.value?.deviceId) throw new Error("ID изменился");
    certificateReady.value = true;
  } catch (reason) { error.value = String(reason); }
  finally { running.value = false; }
}

async function register(): Promise<void> {
  if (running.value || channel.value !== "stopped" || !result.value?.registrationEnabled || address.value.trim() !== verifiedAddress.value) return;
  running.value = true;
  error.value = "";
  try {
    certificateReady.value = false;
    device.value = await invoke<{ deviceId: string; created: boolean }>("register_device", { server: verifiedAddress.value });
  } catch (reason) {
    error.value = String(reason);
  } finally {
    running.value = false;
  }
}

async function probe(): Promise<void> {
  if (running.value || channel.value !== "stopped") return;
  error.value = "";
  result.value = null;
  device.value = null;
  certificateReady.value = false;
  verifiedAddress.value = "";
  const server = address.value.trim();
  if (!server) {
    error.value = "Укажи HTTPS-адрес собственного Relay.";
    return;
  }
  running.value = true;
  try {
    result.value = await invoke<ProbeResult>("server_probe", { server });
    verifiedAddress.value = server;
    // Remember only a successfully verified Relay, never an authorization grant.
    try { localStorage.setItem(relayStorageKey, server); } catch { /* storage unavailable */ }
  } catch (reason) {
    error.value = "Сервер не подтверждён: " + String(reason);
  } finally {
    running.value = false;
  }
}
</script>

<template>
  <HostOnly v-if="hostOnly"/>
  <SessionWindow v-else-if="isSession"/>
  <main v-else class="shell">
    <header class="masthead">
      <div class="brand-mark">EA</div>
      <div>
        <div class="eyebrow">СВОЙ СЕРВЕР · БЕЗ СТОРОННЕГО ОБЛАКА</div>
        <h1>EloneAl Remote</h1>
        <p>macOS · регистрация устройства</p>
      </div>
    </header>

    <section class="panel">
      <h2>Проверка соединения</h2>
      <p class="explanation">
        Этот первый этап проверяет TLS 1.3, сертификат и идентичность
        существующего Relay тем же Rust-кодом, что используется в проекте.
      </p>
      <form @submit.prevent="probe">
        <label for="relay">HTTPS-адрес Relay</label>
        <div class="controls">
          <input id="relay" v-model="address" type="url" required :disabled="running || channel !== 'stopped'" @input="result = null; device = null; certificateReady = false; verifiedAddress = ''"
            spellcheck="false" autocomplete="off"
            placeholder="https://remote.example.com:43871" />
          <button type="submit" :disabled="running">
            {{ running ? "Проверяем…" : "Проверить" }}
          </button>
        </div>
      </form>
      <div v-if="result" class="result" role="status">
        <strong>Сервер подтверждён</strong>
        <p>Идентичность: <code>{{ result.identity }}</code></p>
        <p>Версия: <code>{{ result.version }}</code></p>
        <p>Регистрация устройств: {{ result.registrationEnabled ? "доступна" : "отключена" }}</p>
      </div>
      <div v-if="result && result.registrationEnabled" class="registration">
        <h2>Идентификатор устройства</h2>
        <p class="explanation">Закрытый ключ хранится в системной связке ключей macOS.</p>
        <button :disabled="running" @click="register">{{ running ? "Выполняется…" : "Получить ID" }}</button>
        <div v-if="device" class="result" role="status">
          <strong>Ваш ID: {{ device.deviceId }}</strong>
          <p>{{ device.created ? "Устройство зарегистрировано" : "Существующий ID подтверждён" }}</p>
        </div>
        <div v-if="device" class="registration">
          <button :disabled="running" @click="prepareCertificate">Подготовить сертификат Authority</button>
          <p v-if="certificateReady" class="result" role="status">Клиентский сертификат подтверждён Authority</p>
        </div>
      </div>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
    </section>

    <section v-if="certificateReady" class="panel registration">
      <h2>Постоянный пароль Host</h2>
      <p class="explanation">Опционально: без ручного подтверждения, только после проверки пароля и разрешений macOS. Проверочный хеш хранится в Keychain.</p>
      <p>Состояние: {{passwordEnabled?"Включён":"Выключен"}}</p>
      <form @submit.prevent="savePassword">
        <label for="own-password">Новый постоянный пароль (12–256 символов)</label>
        <div class="controls"><input id="own-password" v-model="ownPassword" type="password" minlength="12" maxlength="256" autocomplete="new-password" required/>
          <button type="submit" :disabled="passwordBusy || ownPassword.length<12">{{passwordEnabled?"Изменить пароль":"Установить пароль"}}</button></div>
      </form>
      <button v-if="passwordEnabled" @click="removePassword" :disabled="passwordBusy">Отключить постоянный пароль</button>
      <p v-if="passwordMessage" role="status">{{passwordMessage}}</p>
    </section>
    <section v-if="certificateReady" class="panel registration">
      <h2>Подключение по ID</h2>
      <button @click="grantScreen">Разрешить запись экрана (Host)</button> <button @click="grantAccessibility">Разрешить управление (Host)</button>
      <p class="explanation">Operator · защищённое изображение, мышь и клавиатура.</p>
      <button v-if="channel === 'stopped'" @click="startControl">Подключиться к Relay</button>
      <button v-else @click="stopControl" :disabled="channel === 'stopping'">Отключиться</button>
      <p>Канал: {{ channel === 'connected' ? 'Подключён' : channel }}</p>
      <form v-if="channel === 'connected' && !pending && !active" @submit.prevent="action('request', target)">
        <label for="target">ID удалённого компьютера</label>
        <div class="controls"><input id="target" v-model="target" pattern="[1-9][0-9]{8}" maxlength="9" required /><button>Запросить подключение</button></div>
        <button type="button" class="book-save-id" :disabled="bookBusy || !validComputerId(target)" @click="addCurrentId">Сохранить в адресную книгу</button>
      </form>
      <div v-if="pending" class="result">
        <p>{{ pending.requester_id === device?.deviceId ? 'Ожидаем подтверждения от ' + pending.target_id : 'Входящий запрос от ' + pending.requester_id }}</p>
        <template v-if="pending.requester_id === device?.deviceId">
          <button @click="action('cancel', pending.request_id)">Отменить</button>
          <form @submit.prevent="submitRemotePassword">
            <label for="remote-password">Постоянный пароль удалённого Host (если установлен)</label>
            <div class="controls"><input id="remote-password" type="password" v-model="incomingPassword" minlength="12" maxlength="256" autocomplete="off" required/>
            <button type="submit" :disabled="incomingPassword.length<12">Подключиться по паролю</button></div>
          </form>
        </template>
        <template v-else><button @click="action('accept',pending.request_id)">Принять (экран и управление)</button> <button @click="action('decline',pending.request_id)">Отклонить</button></template>
      </div>
      <div v-if="active" class="result">
        <p>{{ ended ? 'Сеанс завершён' : paired ? (hostActive ? 'Host: передача экрана' : 'Сеанс открыт в отдельном окне') : 'Запрос принят; подключаем экран' }}</p>
        <button @click="action('end',active)">Завершить</button> <button :disabled="!paired || ended" @click="chooseFile">Отправить файл</button>
        <div v-if="fileOffer && fileOffer.request_id===active"><p>Получить файл {{fileOffer.name}} ({{fileOffer.size}} байт)?</p><button @click="fileDecision(true)">Принять</button> <button @click="fileDecision(false)">Отклонить</button></div>
        <div v-if="transfer && transfer.request_id===active"><p>{{transfer.name}} — {{transfer.done}} / {{transfer.size}} байт</p><progress :value="transfer.done" :max="Math.max(1,transfer.size)"></progress> <button @click="cancelFile">Отменить передачу</button></div>
        <p>{{fileStatus}}</p>
      </div>
      <p v-if="controlMessage" role="status">{{ controlMessage }}</p>
    </section>

    <section class="panel registration computer-book" aria-label="Сохранённые компьютеры">
      <div class="book-heading">
        <h2>Мои компьютеры</h2>
        <input v-model="bookSearch" type="search" autocomplete="off" aria-label="Поиск по названию или ID" placeholder="Поиск по имени или ID" />
      </div>
      <div class="book-tabs" role="tablist" aria-label="Разделы адресной книги">
        <button type="button" role="tab" :aria-selected="bookTab==='recent'" :class="{selected:bookTab==='recent'}" @click="bookTab='recent'">Последние · {{bookCounts.recent}}</button>
        <button type="button" role="tab" :aria-selected="bookTab==='favorites'" :class="{selected:bookTab==='favorites'}" @click="bookTab='favorites'">Избранное · {{bookCounts.favorites}}</button>
        <button type="button" role="tab" :aria-selected="bookTab==='all'" :class="{selected:bookTab==='all'}" @click="bookTab='all'">Адресная книга · {{bookCounts.all}}</button>
      </div>
      <p v-if="bookError" class="book-feedback error" role="alert">{{bookError}}</p>
      <p v-if="bookMessage" class="book-feedback" role="status">{{bookMessage}}</p>
      <p v-if="!visibleComputers.length" class="book-empty">{{bookSearch.trim()?"Ничего не найдено.":
        bookTab==="favorites"?"Избранных компьютеров пока нет.":
        bookTab==="recent"?"После первого сеанса компьютер появится здесь.":
        "Адресная книга пуста. Подключись к компьютеру или сохрани его ID."}}</p>
      <div v-else class="book-grid">
        <article v-for="c in visibleComputers" :key="c.device_id" class="book-card">
          <button type="button" class="book-connect" :disabled="!!pending || !!active || channel==='starting' || channel==='stopping'"
            :title="'Подключиться к '+(c.label||c.device_id)" @click="connectComputer(c)">
            <strong>{{c.label||"Удалённый компьютер"}}</strong>
            <span class="book-id">{{c.device_id}}</span>
          </button>
          <p class="book-visit">{{lastVisit(c)}}</p>
          <div class="book-actions">
            <button type="button" :disabled="bookBusy" :aria-label="c.favorite?'Убрать из избранного':'В избранное'"
              :title="c.favorite?'Убрать из избранного':'В избранное'"
              @click="editComputer(c,'favorite',String(!c.favorite))">{{c.favorite?"★":"☆"}}</button>
            <button type="button" :disabled="bookBusy" @click="renameComputer(c)">Название</button>
            <button type="button" :disabled="bookBusy" class="book-delete" @click="removeComputer(c)">Удалить</button>
          </div>
          <form v-if="editingDeviceId===c.device_id" class="book-rename" @submit.prevent="editComputer(c,'rename',editingName.trim())">
            <input v-model="editingName" type="text" maxlength="80" aria-label="Название компьютера" placeholder="Название компьютера" />
            <button type="submit" :disabled="bookBusy">Сохранить</button>
            <button type="button" @click="editingDeviceId=''">Отмена</button>
          </form>
        </article>
      </div>
    </section>
    <section class="notice">
      <h2>Следующий этап — управление компьютерами</h2>
      <p>
        Host требует разрешения записи экрана и универсального доступа. Без постоянного пароля каждый входящий запрос подтверждается вручную.
      </p>
      
    </section>

    <footer>EloneAl Remote · macOS · 0.1.0-alpha.9</footer>
  </main>
</template>

<style>
:root { font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif; color:#e7edf8; background:#0b0f18; font-synthesis:none; }
* { box-sizing:border-box; }
body { margin:0; }
.shell { max-width:860px; padding:38px 28px 30px; margin:auto; }
.masthead { display:flex; gap:18px; align-items:center; margin-bottom:30px; }
.brand-mark { display:grid; place-items:center; width:70px; height:70px; background:linear-gradient(145deg,#425a98,#222c54); border:1px solid #718ad5; border-radius:17px; font-size:26px; font-weight:750; }
.eyebrow { font-size:10px; font-weight:700; letter-spacing:1.6px; color:#91a9dd; }
h1 { margin:4px 0 2px; font-size:28px; letter-spacing:-.6px; }
.masthead p { margin:4px 0; color:#9facbf; }
.panel { background:#151c2d; border:1px solid #333e57; border-radius:13px; padding:25px; }
h2 { margin:0 0 13px; font-size:17px; }
.explanation, .notice p { color:#b6c0d0; line-height:1.55; font-size:14px; }
label { display:block; font-size:12px; color:#c7d2e7; margin:21px 0 9px; }
.controls { display:flex; gap:10px; }
input { flex:1; min-width:0; background:#0d1423; border:1px solid #485674; border-radius:8px; padding:12px; color:#fff; font:inherit; }
button { padding:12px 19px; color:#fff; background:#4d68b1; border:0; border-radius:8px; font:inherit; font-weight:650; cursor:pointer; }
button:disabled { opacity:.55; cursor:default; }
.result, .error { margin-top:17px; padding:14px 16px; border-radius:9px; background:#182d29; color:#c6ebdb; font-size:13px; overflow-wrap:anywhere; }
.error { background:#38232a; color:#ffd2d8; }
.result p { margin:7px 0 0; }
code { color:inherit; }
.registration { margin-top:22px; }
.notice { padding:26px 2px 6px; }
footer { margin-top:25px; font-size:11px; color:#74849c; }
@media (max-width:580px) { .shell{padding:24px 16px} .controls{flex-direction:column} }

.book-heading{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap}
.book-heading h2{margin-bottom:0}
.book-heading input{flex:1;max-width:320px}
.book-tabs{display:flex;flex-wrap:wrap;gap:8px;margin:18px 0}
.book-tabs button{font-size:12px;padding:9px 13px;background:#28344f}
.book-tabs button.selected{background:#516cb4;box-shadow:inset 0 0 0 1px #8da7e4}
.book-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}
.book-card{border:1px solid #3b4966;border-radius:10px;padding:13px;background:#111a2b;min-width:0}
.book-connect{display:flex;flex-direction:column;align-items:flex-start;gap:7px;width:100%;text-align:left;background:#253958;padding:14px}
.book-connect strong{overflow-wrap:anywhere}
.book-id{font-size:13px;font-weight:600;letter-spacing:1px;color:#c4d2ec}
.book-visit{font-size:11px;color:#b9c5d9;line-height:1.45;min-height:17px}
.book-actions{display:flex;gap:6px;flex-wrap:wrap}
.book-actions button{font-size:12px;padding:8px 10px;background:#354565}
.book-actions button:first-child{font-size:19px;line-height:1}
.book-actions button.book-delete{background:#763b51}
.book-rename{display:flex;gap:6px;flex-wrap:wrap;margin-top:12px}
.book-rename input{flex-basis:100%}
.book-rename button{font-size:12px;padding:8px 10px}
.book-feedback{margin:12px 0;font-size:13px;overflow-wrap:anywhere}
.book-empty{padding:10px 0;color:#aab8cf;font-size:13px}
.book-save-id{margin-top:10px;padding:9px 12px;font-size:12px;background:#354565}
@media (max-width:580px){.book-heading input{max-width:none;flex-basis:100%}.book-tabs button{flex:1}}
</style>
