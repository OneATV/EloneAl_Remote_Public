<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { formatDeviceId, normalizeDeviceId } from "./device-id";
import { validateAuthorizationSample } from "./authorization-sample";
import Stage7CandidateControls from "./components/Stage7CandidateControls.vue";
import ProductRemoteViewer from "./components/ProductRemoteViewer.vue";
import { reconnectDelayMs } from "./runtime/reconnect-policy";

type BridgeEvent =
  | { type: "connected"; device_id: string }
  | { type: "registered"; device_id: string; created: boolean }
  | { type: "pending"; request_id: string; requester_id: string; target_id: string; remaining_ms: number }
  | { type: "idle" }
  | { type: "terminal"; request_id: string; requester_id: string; target_id: string; state: string }
  | { type: "operation"; request_id: string; result: string }
  | { type: "peer_pins"; request_id: string; ok: boolean; error: string | null }
  | { type: "authorization_probe"; request_id: string; ok: boolean; error: string | null }
  | { type: "product_session"; request_id: string; ok: boolean; message: string }
  | { type: "input_status"; request_id: string; ok: boolean; message: string }
  | { type:"password_result";request_id:string;ok:boolean;message?:string }
  | { type: "product_monitors"; request_id: string; catalog: MonitorCatalog }
  | { type: "file_offer"; request_id: string; id: number; name: string; size: number; direction: string }
  | { type: "file_progress"; request_id: string; id: number; name: string; size: number; done: number; direction: string }
  | { type: "file_complete"; request_id: string; id: number; name: string; size: number; done: number; direction: string; detail: string }
  | { type: "file_error"; request_id: string; detail: string }
  | { type: "action_rejected" }
  | { type: "server_saved" }
  | { type: "server_save_failed"; error: string }
  | { type: "stopped"; error: string | null };

type Pending = Extract<BridgeEvent, { type: "pending" }>;
type LocalIdentity = { fingerprint: string; created: boolean };
type PackageStatus =
  | { mode: "legacy" }
  | { mode: "product" }
  | { mode: "stage7_candidate"; network_admitted: boolean; state: "profile_unavailable" }
  | { mode: "stage7_candidate"; network_admitted: boolean; state: "identity_unavailable" | "identity_unapproved"; server: string; registration_error?: string }
  | { mode: "stage7_candidate"; network_admitted: boolean; state: "identity_matched"; server: string; device_id: string };
const packageMode = ref<"unknown" | "legacy" | "product" | "stage7_candidate">("unknown");
const pilot = ref<Extract<PackageStatus, {mode:"stage7_candidate"}> | null>(null);
const registering = ref(false);
async function retryRegistration() {
  if (registering.value) return;
  registering.value = true;
  try {
    const info = await invoke<PackageStatus>("package_status");
    if (info.mode === "stage7_candidate") pilot.value = info;
  } finally { registering.value = false; }
}
const pilotLabel = computed(() => {
  switch (pilot.value?.state) {
    case "identity_matched": return "Устройство зарегистрировано";
    case "identity_unapproved": return "Регистрация устройства не завершена";
    case "identity_unavailable": return "Не удалось зарегистрировать устройство или получить сертификат";
    default: return "Доверенный профиль пакета отсутствует или недействителен";
  }
});
type Session = { requestId: string; peerId: string; viewerId: string; hostId: string };
type MonitorCatalog = {
  selected:number;
  screens:Array<{id:number;name:string;width:number;height:number;
    left:number;top:number;primary:boolean}>;
};
const server = ref("");
const serverDraft = ref("");
const settingsOpen = ref(false);
const settingsMessage = ref("");
const permanentPassword=ref("");
const permanentEnabled=ref(false);
const permanentBusy=ref(false);
const permanentMessage=ref("");
const remotePassword=ref("");
const remotePasswordBusy=ref(false);
const remotePasswordMessage=ref("");
async function setPermanentPassword():Promise<void>{
  if(permanentBusy.value)return;
  permanentBusy.value=true;
  try{
    await invoke("product_password_set",{password:permanentPassword.value});
    permanentPassword.value="";
    permanentEnabled.value=true;
    permanentMessage.value="Постоянный пароль включён для этого пользователя Windows.";
  }catch(error){permanentMessage.value=String(error);}
  finally{permanentBusy.value=false;}
}
async function disablePermanentPassword():Promise<void>{
  if(permanentBusy.value)return;
  permanentBusy.value=true;
  try{
    await invoke("product_password_disable");
    permanentPassword.value="";
    permanentEnabled.value=false;
    permanentMessage.value="Постоянный пароль отключён.";
  }catch(error){permanentMessage.value=String(error);}
  finally{permanentBusy.value=false;}
}
async function submitRemotePassword():Promise<void>{
  if(!pending.value || remotePasswordBusy.value)return;
  const password=remotePassword.value;
  remotePassword.value="";
  remotePasswordBusy.value=true;
  remotePasswordMessage.value="Проверяем пароль на удалённом компьютере…";
  try{
    await invoke("product_password_submit",{requestId:pending.value.request_id,password});
  }catch(error){
    remotePasswordMessage.value=String(error);
    remotePasswordBusy.value=false;
  }
}
const serverSaved = ref(false);
const session = ref<Session | null>(null);
const monitorCatalog = ref<MonitorCatalog | null>(null);
type IncomingFile = Extract<BridgeEvent, {type:"file_offer"}>;
const incomingFile = ref<IncomingFile | null>(null);
const fileProgress = ref<{id:number;name:string;done:number;size:number;direction:string}|null>(null);
const fileMessage = ref("");
const sendingFileDialog = ref(false);
const cancellingFile = ref(false);
async function cancelFile():Promise<void>{
  const current=fileProgress.value;
  const request=session.value?.requestId;
  if(!current || !request || cancellingFile.value)return;
  cancellingFile.value=true;
  try{
    await invoke("product_file_cancel",{
      requestId:request,id:current.id,direction:current.direction,
    });
    fileMessage.value="Отменяем передачу «"+current.name+"»…";
  }catch(error){
    cancellingFile.value=false;
    fileMessage.value="Не удалось отменить передачу: "+String(error);
  }
}
function formatSize(bytes:number):string {
  if(bytes<1024)return bytes+" Б";
  if(bytes<1048576)return (bytes/1024).toFixed(1)+" КБ";
  if(bytes<1073741824)return (bytes/1048576).toFixed(1)+" МБ";
  return (bytes/1073741824).toFixed(2)+" ГБ";
}
async function pickFile():Promise<void>{
  if(!session.value || sendingFileDialog.value)return;
  sendingFileDialog.value=true;
  try{
    await invoke("product_file_pick",{requestId:session.value.requestId});
  }catch(err){fileMessage.value="Отправка недоступна: "+String(err);}
  finally{sendingFileDialog.value=false;}
}
async function decideFile(accept:boolean):Promise<void>{
  const offer=incomingFile.value;
  if(!offer)return;
  incomingFile.value=null;
  try{
    await invoke("product_file_decide",{requestId:offer.request_id,id:offer.id,accept});
    fileMessage.value=accept?"Получаем файл «"+offer.name+"»…":"Передача отклонена";
  }catch(err){fileMessage.value="Не удалось ответить на запрос: "+String(err);}
}
const endingSession = ref(false);
const withdrawnRequest = ref("");
const reportedEvents = new Set<string>();
const reportedOrder: string[] = [];
const MAX_REPORTED = 128;

function rememberEvent(key: string): boolean {
  if (reportedEvents.has(key)) return false;
  reportedEvents.add(key);
  reportedOrder.push(key);
  if (reportedOrder.length > MAX_REPORTED) {
    const removed = reportedOrder.shift();
    if (removed !== undefined) reportedEvents.delete(removed);
  }
  return true;
}
const identityPhase = ref<"preparing" | "ready" | "error">("preparing");
const fingerprint = ref("");
const identityCreated = ref(false);
const deviceId = ref("");
const targetId = ref("");
const requestSending = ref(false);
const copyMessage = ref("");
const phase = ref<"offline" | "connecting" | "connected">("offline");
let reconnectTimer: ReturnType<typeof setTimeout> | undefined;
let reconnectFailures = 0;
let userDisconnected = false;
let destroyed = false;
function clearReconnect() {
  if (reconnectTimer !== undefined) clearTimeout(reconnectTimer);
  reconnectTimer = undefined;
}
function scheduleReconnect() {
  if (destroyed || userDisconnected || packageMode.value !== "product" ||
      identityPhase.value !== "ready" || !server.value || phase.value !== "offline" ||
      reconnectTimer !== undefined) return;
  const delay = reconnectDelayMs(reconnectFailures++);
  notice.value = `Соединение недоступно. Автоматическое переподключение через ${Math.ceil(delay/1000)} с.`;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = undefined;
    if (!destroyed && !userDisconnected && phase.value === "offline") void start();
  }, delay);
}
function autoConnect() {
  if (destroyed || userDisconnected || packageMode.value !== "product" ||
      identityPhase.value !== "ready" || !server.value || phase.value !== "offline") return;
  clearReconnect();
  void start();
}
const pending = ref<Pending | null>(null);
const notice = ref("Укажите адрес своего сервера, затем подключитесь.");
const entries = ref<string[]>([]);
let unlisten: UnlistenFn | undefined;
// Read-only native diagnostic. Keep the last request after End so the
// operator can observe an actual zero, not an inferred UI cancellation.
const diagnosticRequest = ref("");
const authorizationSample = ref<{ remaining: number; at: string } | null>(null);
let diagnosticGeneration = 0;
let diagnosticTimer: ReturnType<typeof setInterval> | undefined;
let diagnosticPending = false;
let diagnosticDisposed = false;

function resetAuthorizationSample(request = diagnosticRequest.value) {
  diagnosticGeneration++;
  diagnosticRequest.value = request;
  authorizationSample.value = null;
}

async function sampleAuthorization() {
  const requestId = diagnosticRequest.value;
  if (diagnosticDisposed || diagnosticPending || !requestId) return;
  const generation = diagnosticGeneration;
  diagnosticPending = true;
  const started = performance.now();
  try {
    const result = await invoke<unknown>("authorization_status", { requestId });
    if (diagnosticDisposed || diagnosticGeneration !== generation || diagnosticRequest.value !== requestId) return;
    const remaining = validateAuthorizationSample(result, performance.now() - started);
    authorizationSample.value = remaining === null ? null : { remaining, at: new Date().toLocaleTimeString() };
  } catch {
    if (!diagnosticDisposed && diagnosticGeneration === generation) authorizationSample.value = null;
  } finally {
    diagnosticPending = false;
  }
}

const busy = computed(() => phase.value !== "offline");
const canConnect = computed(() => ["legacy","product"].includes(packageMode.value) && identityPhase.value === "ready" && !busy.value && server.value.trim().length > 0);
const identityLabel = computed(() => {
  switch (identityPhase.value) {
    case "preparing": return "Создаём или проверяем защищённую идентичность…";
    case "ready": return identityCreated.value
      ? "Новая идентичность создана и защищена Windows DPAPI."
      : "Сохранённая идентичность загружена и проверена.";
    default: return "Ошибка локальной идентичности. Соединение недоступно.";
  }
});
const online = computed(() => phase.value === "connected");
const sessionActive = computed(() => online.value && session.value !== null);
const remotePeer = computed(() => session.value?.peerId ?? "");
const normalizedTarget = computed(() => normalizeDeviceId(targetId.value));
const displayedDeviceId = computed(() => formatDeviceId(deviceId.value));
const targetProblem = computed(() => {
  if (!targetId.value.trim()) return "";
  if (!normalizedTarget.value) return "Введите девять цифр: 123 456 789.";
  if (normalizedTarget.value === deviceId.value) return "Нельзя подключиться к собственному ID.";
  return "";
});
const canRequest = computed(
  () => online.value && !pending.value && !session.value && !requestSending.value
    && normalizedTarget.value !== "" && normalizedTarget.value !== deviceId.value
);
const incoming = computed(() => pending.value !== null && pending.value.target_id === deviceId.value);
const outgoing = computed(() => pending.value !== null && pending.value.requester_id === deviceId.value);
const status = computed(() => {
  switch (phase.value) {
    case "connecting": return "Соединяемся с сервером…";
    case "connected": return packageMode.value === "product" ? "Компьютер в сети" : "Диагностическая связь установлена";
    default: return "Не подключено";
  }
});

function log(message: string) {
  entries.value = [message, ...entries.value].slice(0, 8);
}

function apply(event: BridgeEvent) {
  switch (event.type) {
    case "registered":
      notice.value = event.created
        ? "Устройство зарегистрировано. Проверяем соединение по защищённому каналу…"
        : "Сервер узнал устройство. Проверяем соединение…";
      log(event.created ? "Получен постоянный ID от сервера" : "Регистрация устройства подтверждена");
      break;
    case "server_saved":
      serverSaved.value = true;
      settingsMessage.value = "Адрес сервера сохранён после проверки соединения.";
      break;
    case "server_save_failed":
      serverSaved.value = false;
      settingsMessage.value = "Не получилось сохранить адрес: " + event.error;
      break;
    case "connected":
      clearReconnect();
      reconnectFailures = 0;
      settingsOpen.value = false;
      deviceId.value = event.device_id;
      phase.value = "connected";
      notice.value = "Сервер проверил идентичность устройства. Можно отправить запрос.";
      log("Устройство " + event.device_id + " прошло аутентификацию");
      break;
    case "pending":
      if(pending.value?.request_id!==event.request_id){
        remotePassword.value="";
        remotePasswordMessage.value="";
        remotePasswordBusy.value=false;
      }
      pending.value = event;
      notice.value = event.target_id === deviceId.value
        ? "Поступил запрос. Только вы решаете, принять его или отклонить."
        : "Запрос ожидает решения другого пользователя.";
      break;
    case "idle":
      pending.value = null;
      remotePassword.value="";
      remotePasswordBusy.value=false;
      break;
    case "terminal": {
      const key = event.request_id + ":" + event.state;
      if (!rememberEvent(key)) break;
      if (pending.value?.request_id === event.request_id) pending.value = null;
      if (event.state === "accepted") {
        session.value = {
          requestId: event.request_id,
          peerId: event.requester_id === deviceId.value
            ? event.target_id : event.requester_id,
          viewerId: event.requester_id,
          hostId: event.target_id,
        };
        endingSession.value = false;
        incomingFile.value=null;
        monitorCatalog.value=null;
        fileProgress.value=null;
        cancellingFile.value=false;
        fileMessage.value="";
        resetAuthorizationSample(event.request_id);
        void sampleAuthorization();
        notice.value = packageMode.value === "product"
          ? "Согласие принято. Устанавливаем E2E-соединения для экрана и управления с " + session.value.peerId + "."
          : "Согласие подтверждено. Диагностический сеанс с "
            + session.value.peerId + " активен — без доступа к экрану.";
      } else if (event.state === "ended") {
        if (session.value?.requestId === event.request_id) {
          session.value = null;
          monitorCatalog.value=null;
          incomingFile.value=null;
          fileProgress.value=null;
          cancellingFile.value=false;
          resetAuthorizationSample();
        }
        endingSession.value = false;
        notice.value = packageMode.value === "product"
          ? "Удалённый сеанс завершён. Компьютер остаётся на связи."
          : "Диагностический сеанс завершён. Связь с сервером сохранена.";
      } else {
        notice.value = "Запрос завершён: " + event.state + ". Удалённый доступ не открывался.";
      }
      log("Запрос " + event.request_id.slice(0, 8) + ": " + event.state);
      break;
    }
    case "peer_pins":
      if (session.value?.requestId !== event.request_id) break;
      if (event.ok) {
        log("Authority: сертификаты обоих участников подтверждены");
        notice.value = "Сертификаты обоих участников подтверждены. Удалённый экран пока отключён.";
      } else {
        log("Authority: " + (event.error ?? "проверка сертификатов не пройдена"));
        notice.value = "Не удалось подтвердить сертификаты участников. Удалённый экран отключён.";
      }
      break;
    case "product_session":
      if (packageMode.value !== "product" ||
          session.value?.requestId !== event.request_id) break;
      if (event.ok) {
        notice.value = "Установлено разрешение Authority. Подключаем защищённую трансляцию.";
      } else {
        notice.value = "Состояние удалённого сеанса: " + event.message;
      }
      break;
    case "file_offer":
      if(session.value?.requestId===event.request_id && packageMode.value==="product"){
        incomingFile.value=event;
        fileMessage.value="Входящий файл «"+event.name+"» ("+formatSize(event.size)+")";
      }
      break;
    case "file_progress":
      if(session.value?.requestId===event.request_id){
        if(fileProgress.value?.id!==event.id ||
           fileProgress.value.direction!==event.direction)cancellingFile.value=false;
        fileProgress.value={id:event.id,name:event.name,
          done:event.done,size:event.size,direction:event.direction};
      }
      break;
    case "file_complete":
      if(session.value?.requestId===event.request_id){
        fileProgress.value=null;
        cancellingFile.value=false;
        if(incomingFile.value?.id===event.id && event.direction==="receive")incomingFile.value=null;
        fileMessage.value=event.detail==="cancelled"?"Передача файла «"+event.name+"» отменена":
          event.detail==="rejected"?"Передача файла «"+event.name+"» отклонена":
          event.direction==="receive"?"Файл «"+event.name+"» сохранён: "+event.detail:
          event.detail==="saved"?"Файл «"+event.name+"» отправлен":
          "Передача файла «"+event.name+"»: "+event.detail;
      }
      break;
    case "file_error":
      if(session.value?.requestId===event.request_id){
        fileMessage.value="Ошибка передачи файла: "+event.detail;
        fileProgress.value=null;
        cancellingFile.value=false;
      }
      break;
    case "product_monitors":
      if(packageMode.value==="product" && session.value?.requestId===event.request_id){
        monitorCatalog.value=event.catalog;
      }
      break;
    case "password_result":
      if(pending.value?.request_id===event.request_id){
        remotePasswordBusy.value=false;
        remotePasswordMessage.value=event.ok
          ?"Пароль подтверждён удалённым компьютером. Ожидаем разрешения сеанса…"
          :(event.message??"Не удалось проверить пароль");
      }
      break;
    case "input_status":
      if (packageMode.value !== "product" ||
          session.value?.requestId !== event.request_id) break;
      if (!event.ok) {
        notice.value = "Управление мышью и клавиатурой недоступно: " + event.message;
        log("E2E input: " + event.message);
      }
      break;
    case "authorization_probe":
      if (session.value?.requestId !== event.request_id || endingSession.value || withdrawnRequest.value === event.request_id) break;
      if (event.ok) {
        log("Authority: получено двустороннее подтверждение (история, не текущий допуск)");
        notice.value = "Получен результат проверки Authority. Это не индикатор действующего разрешения. Удалённый экран отключён.";
      } else {
        log("Authority: " + (event.error === "independent authority verification failed"
          ? "независимое доверие не подтверждено"
          : "авторизация сеанса недоступна или отозвана"));
        notice.value = "Защищённый сеанс не авторизован. Удалённый экран отключён.";
      }
      break;
    case "operation":
      log("Ответ сервера: " + event.result);
      if (event.result !== "ok") {
        endingSession.value = false;
        notice.value = "Сервер отклонил действие: " + event.result;
      }
      break;
    case "action_rejected":
      endingSession.value = false;
      notice.value = "Действие отклонено: запрос уже недействителен или срок истёк.";
      break;
    case "stopped":
      phase.value = "offline";
      deviceId.value = "";
      copyMessage.value = "";
      pending.value = null;
      remotePassword.value="";
      remotePasswordBusy.value=false;
      session.value = null;
      monitorCatalog.value=null;
      incomingFile.value=null;
      fileProgress.value=null;
      resetAuthorizationSample();
      endingSession.value = false;
      reportedEvents.clear();
      reportedOrder.length = 0;
      notice.value = event.error
        ? "Не удалось подключиться: " + event.error + ". Проверьте адрес и доступность сервера."
        : "Соединение остановлено.";
      log(notice.value);
      scheduleReconnect();
      break;
  }
}

async function copyDeviceId() {
  if (!online.value || !displayedDeviceId.value) return;
  const id = deviceId.value;
  try {
    await navigator.clipboard.writeText(id);
    if (online.value && deviceId.value === id) copyMessage.value = "ID скопирован.";
  } catch {
    if (online.value && deviceId.value === id) {
      copyMessage.value = "Буфер обмена недоступен. Выделите ID и нажмите Ctrl+C.";
    }
  }
}

async function requestConnection() {
  if (!canRequest.value) return;
  requestSending.value = true;
  try {
    await act("request", normalizedTarget.value);
  } finally {
    requestSending.value = false;
  }
}

async function start() {
  if (!canConnect.value) return;
  notice.value = "Проверяем сертификат и регистрируем соединение…";
  phase.value = "connecting";
  try {
    await invoke("start_consent", { server: server.value.trim() });
  } catch (error) {
    phase.value = "offline";
    notice.value = String(error);
    scheduleReconnect();
  }
}

async function endSession() {
  if (!session.value || !online.value || endingSession.value) return;
  const requestId = session.value.requestId;
  endingSession.value = true;
  withdrawnRequest.value = requestId;
  resetAuthorizationSample();
  notice.value = "Локальная авторизация закрыта. Завершаем диагностический сеанс…";
  try {
    await invoke("consent_action", { kind: "end", requestId });
    resetAuthorizationSample();
    void sampleAuthorization();
    notice.value = "Отправлен запрос на завершение диагностического сеанса…";
  } catch (error) {
    endingSession.value = false;
    notice.value = "Не удалось завершить сеанс: " + String(error);
  }
}

function applyServer() {
  if (busy.value) return;
  server.value = serverDraft.value.trim();
  userDisconnected = false;
  reconnectFailures = 0;
  clearReconnect();
  serverSaved.value = false;
  settingsMessage.value = "Новый адрес будет сохранён только после успешного подключения.";
  settingsOpen.value = false;
  autoConnect();
}

function toggleSettings() {
  settingsOpen.value = !settingsOpen.value;
  if (settingsOpen.value) serverDraft.value = server.value;
}

async function act(kind: "request" | "accept" | "decline" | "cancel" | "quit", requestId: string) {
  if (kind === "quit") {
    userDisconnected = true;
    clearReconnect();
  }
  try {
    await invoke("consent_action", { kind, requestId });
    notice.value = kind === "quit"
      ? "Запрос на завершение отправлен."
      : "Действие передано локальному агенту. Ожидаем подтверждение сервера.";
  } catch (error) {
    notice.value = String(error);
  }
}

onMounted(async () => {
  // Candidate mode is returned by native code, not by browser settings.
  // Unknown/malformed status never enters legacy startup.
  try {
    const info = await invoke<PackageStatus>("package_status");
    if (info.mode === "stage7_candidate") {
      if (typeof info.network_admitted !== "boolean") throw new Error("Неизвестный допуск пилота");
      if (!["profile_unavailable", "identity_unavailable", "identity_unapproved", "identity_matched"].includes(info.state)) {
        throw new Error("Неизвестное состояние пилота");
      }
      if (info.state !== "profile_unavailable" && (typeof info.server !== "string" || !info.server.startsWith("https://"))) {
        throw new Error("Некорректный профиль пилота");
      }
      if (info.state === "identity_matched" && !/^[1-9][0-9]{8}$/.test(info.device_id)) {
        throw new Error("Некорректный ID пилота");
      }
      pilot.value = info;
      packageMode.value = "stage7_candidate";
      return;
    }
    if (info.mode !== "legacy" && info.mode !== "product") throw new Error("Неизвестный режим приложения");
    packageMode.value = info.mode;
    if(info.mode==="product"){
      try{permanentEnabled.value=await invoke<boolean>("product_password_status");}
      catch(error){permanentMessage.value="Не удалось прочитать настройки пароля: "+String(error);}
    }
  } catch {
    identityPhase.value = "error";
    notice.value = "Не удалось определить режим приложения. Подключение отключено.";
    return;
  }
  try {
    unlisten = await listen<BridgeEvent>("er-consent", ({ payload }) => apply(payload));
    diagnosticTimer = setInterval(() => { void sampleAuthorization(); }, 250);
  } catch (error) {
    identityPhase.value = "error";
    notice.value = "Запустите приложение через Tauri: " + String(error);
    return;
  }
  try {
    const saved = await invoke<string | null>("load_saved_server");
    if (saved) {
      server.value = saved;
      serverDraft.value = saved;
      serverSaved.value = true;
      settingsMessage.value = "Сервер восстановлен из сохранённых настроек.";
    } else {
      settingsOpen.value = true;
    }
  } catch (error) {
    settingsOpen.value = true;
    settingsMessage.value = "Не удалось загрузить сохранённый адрес: " + String(error);
  }
  try {
    const local = await invoke<LocalIdentity>("prepare_identity");
    if (!/^[a-f0-9]{64}$/.test(local.fingerprint) || typeof local.created !== "boolean") {
      throw new Error("Некорректный ответ локального хранилища");
    }
    fingerprint.value = local.fingerprint;
    identityCreated.value = local.created;
    identityPhase.value = "ready";
    notice.value = local.created
      ? (packageMode.value === "product" ? "Компьютер готов. Подключаемся к сохранённому серверу." : "Компьютер готов к первому подключению. Укажите свой сервер и нажмите «Подключить».")
      : "Компьютер готов к подключению.";
    log(local.created ? "Создан новый защищённый ключ устройства" : "Существующий ключ устройства проверен");
    autoConnect();
  } catch (error) {
    identityPhase.value = "error";
    notice.value = "Не удалось подготовить локальную идентичность: " + String(error)
      + ". Существующие файлы не изменялись и не заменялись новым ключом.";
  }
});
onBeforeUnmount(() => {
  destroyed = true;
  userDisconnected = true;
  clearReconnect();
  diagnosticDisposed = true;
  diagnosticGeneration++;
  if (diagnosticTimer !== undefined) clearInterval(diagnosticTimer);
  if (busy.value) void invoke("consent_action", {kind:"quit",requestId:""}).catch(() => {});
  unlisten?.();
});
</script>

<template>
  <div class="shell">
    <header class="header">
      <div class="brand">
        <div class="logo" aria-hidden="true">ER</div>
        <div class="brand-text">
          <strong>EloneAl Remote</strong>
          <small>Свободный удалённый доступ</small>
        </div>
      </div>
      <div class="header-tools">
        <span class="connection-pill" :class="{ online, connecting: phase === 'connecting' }">
          <span class="dot" :class="{ active: online, waiting: phase === 'connecting' }"></span>
          {{ online ? "На связи" : phase === "connecting" ? "Подключение" : "Не в сети" }}
        </span>
        <button v-if="packageMode === 'legacy' || packageMode === 'product'" type="button" class="settings-toggle" :aria-expanded="settingsOpen"
          aria-controls="server-settings" @click="toggleSettings">Настройки</button>
      </div>
    </header>

    <main v-if="packageMode === 'stage7_candidate'" class="content">
      <section class="server-strip" aria-label="Доверенный сервер пилота">
        <div class="server-ident">
          <span class="section-kicker">СЕРВЕР</span>
          <strong class="server-origin">{{ pilot && pilot.state !== 'profile_unavailable' ? pilot.server : 'Профиль недоступен' }}</strong>
          <span class="server-status">Не подключено</span>
        </div>
      </section>
      <section class="card identity-card" aria-label="Локальная проверка пакета">
        <div class="section-kicker">ЭТОТ КОМПЬЮТЕР</div>
        <h2>Ваш ID</h2>
        <div v-if="pilot?.state === 'identity_matched'" class="device-id">{{ formatDeviceId(pilot.device_id) }}</div>
        <p role="status">{{ pilotLabel }}</p>
        <p v-if="pilot?.state === 'identity_unavailable' && pilot.registration_error" class="muted" role="alert">{{ pilot.registration_error }}</p>
        <button v-if="pilot?.state !== 'identity_matched'" :disabled="registering" @click="retryRegistration">{{ registering ? 'Регистрация…' : 'Повторить регистрацию' }}</button>
        <p class="muted">ID назначается автоматически. Для подключения требуется согласие пользователя.</p>
      </section>
      <Stage7CandidateControls
        :own-id="pilot?.state === 'identity_matched' ? pilot.device_id : ''"
        :enabled="pilot?.state === 'identity_matched' && pilot.network_admitted === true"
        :invoke-native="invoke" />
      <section v-if="pilot?.network_admitted !== true" class="notice" role="status">Интеграционная сборка: сетевой запуск Stage 7 отключён. Регистрация, доступ к экрану и управление не выполняются.</section>
    </main>
    <main v-else-if="packageMode === 'legacy' || packageMode === 'product'" class="content">
      <section v-if="settingsOpen" id="server-settings" class="settings-panel" aria-label="Настройки сервера">
        <div class="section-kicker">НАСТРОЙКИ</div>
        <h2>Ваш сервер</h2>
        <label for="server-setting">Адрес HTTPS</label>
        <div class="settings-row">
          <input id="server-setting" v-model="serverDraft" :disabled="busy"
            placeholder="https://remote.example.org:43871" autocomplete="off" spellcheck="false" />
          <button class="secondary" :disabled="busy || !serverDraft.trim()" @click="applyServer">Применить</button>
        </div>
        <p class="muted">Адрес сохраняется автоматически после успешной аутентификации. Сменить сервер можно, когда вы не подключены.</p>
        <p v-if="settingsMessage" class="settings-note" role="status">{{ settingsMessage }}</p>
        <div v-if="packageMode === 'product'" class="settings-actions">
          <h3>Постоянный пароль</h3>
          <p class="muted">По умолчанию выключен. После включения разрешает доступ без
            ручного подтверждения только при правильном пароле, когда приложение запущено
            в текущей учётной записи Windows. Relay пароль не получает.</p>
          <p class="muted">{{ permanentEnabled ? "Включён" : "Выключен" }}</p>
          <form @submit.prevent="setPermanentPassword" class="settings-row">
            <input type="password" v-model="permanentPassword" minlength="12"
              maxlength="256" autocomplete="new-password" placeholder="Новый пароль (от 12 символов)" />
            <button class="primary" :disabled="permanentBusy || permanentPassword.length<12"
              type="submit">{{ permanentEnabled ? "Изменить" : "Включить" }}</button>
          </form>
          <button v-if="permanentEnabled" type="button" class="danger-outline"
            :disabled="permanentBusy" @click="disablePermanentPassword">Отключить постоянный пароль</button>
          <p class="muted" v-if="permanentMessage" role="status">{{ permanentMessage }}</p>
        </div>
        <div v-if="busy" class="settings-actions">
          <button class="danger-outline" @click="act('quit', '')">Отключиться от сервера</button>
          <p class="muted">Это также завершит текущий сеанс. Для завершения только сеанса используйте отдельную кнопку ниже.</p>
        </div>
      </section>

      <section class="server-strip" aria-label="Подключение к серверу">
        <div class="server-ident">
          <span class="section-kicker">СЕРВЕР</span>
          <strong class="server-origin" :title="server">{{ server || "Не выбран — откройте настройки" }}</strong>
          <span class="server-status">
            <span class="dot" :class="{ active: online, waiting: phase === 'connecting' }"></span>
            {{ status }}<span v-if="serverSaved"> · Адрес сохранён</span>
          </span>
        </div>
        <button v-if="!busy && packageMode === 'legacy'" class="primary connect-button" :disabled="!canConnect" @click="start">
          Подключиться
        </button>
        <button v-if="packageMode === 'product' && !busy && userDisconnected" class="secondary connect-button" @click="userDisconnected=false;autoConnect()">Возобновить связь</button>
      </section>

      <div class="cards">
        <section class="card identity-card">
          <div class="section-kicker">ЭТОТ КОМПЬЮТЕР</div>
          <div class="card-top">
            <h2>Ваш ID</h2>
            <span v-if="online" class="ready-mark">Подтверждён</span>
          </div>
          <div class="device-id-row">
            <div class="device-id" :class="{ placeholder: !displayedDeviceId }">{{ displayedDeviceId || "— — — — — — — — —" }}</div>
            <button type="button" class="secondary copy-id" :disabled="!online || !displayedDeviceId"
              @click="copyDeviceId">Копировать</button>
          </div>
          <p class="muted" role="status">{{ copyMessage || "Сообщите этот ID тому, кто хочет подключиться к вам." }}</p>
          <details class="identity-details">
            <summary>Об устройстве</summary>
            <p class="muted">{{ identityLabel }}</p>
            <div v-if="identityPhase === 'ready'">
              <p class="fingerprint-label">Публичный SHA-256 fingerprint</p>
              <code class="fingerprint">{{ fingerprint }}</code>
            </div>
            <p class="muted">Приватный ключ защищён Windows DPAPI и не передаётся серверу.</p>
          </details>
        </section>

        <section class="card connect-card">
          <div class="section-kicker">ПОДКЛЮЧЕНИЕ</div>
          <h2>Другой компьютер</h2>
          <form @submit.prevent="requestConnection">
            <label class="field-label" for="target-id">ID компьютера</label>
            <input id="target-id" v-model="targetId"
              :disabled="!online || !!pending || !!session || requestSending"
              :aria-invalid="!!targetProblem" aria-describedby="target-help"
              placeholder="123 456 789" inputmode="numeric" autocomplete="off" spellcheck="false" />
            <p v-if="targetProblem" id="target-help" class="target-problem" role="status">{{ targetProblem }}</p>
            <span v-else id="target-help" class="sr-only">Девятизначный ID компьютера</span>
            <button type="submit" class="primary wide" :disabled="!canRequest">
              {{ requestSending ? "Отправляем…" : "Запросить подключение" }}
            </button>
          </form>
          <p v-if="packageMode === 'legacy'" class="muted">В этой версии отправляем запрос согласия. Доступ к экрану пока отключён.</p>
          <p v-else class="muted">Подключение по запросу согласия или по постоянному паролю,
            если владелец удалённого компьютера его включил.</p>
        </section>
      </div>

      <section v-if="pending" class="request-card" aria-live="polite">
        <div class="section-kicker">{{ incoming ? "ВХОДЯЩЕЕ ПРИГЛАШЕНИЕ" : "ОЖИДАНИЕ СОГЛАСИЯ" }}</div>
        <div class="request-content">
          <div>
            <h2>{{ incoming ? "Запрос от " + pending.requester_id : "Ожидаем " + pending.target_id }}</h2>
            <p class="muted">Осталось не более {{ Math.ceil(pending.remaining_ms / 1000) }} сек. Срок действия проверяется локальным агентом.</p>
            <p v-if="incoming && packageMode === 'product'" class="muted">Разрешение откроет просмотр экрана, управление мышью и клавиатурой и обмен текстом через буфер обмена до завершения сеанса.</p>
          </div>
          <div class="actions">
            <template v-if="incoming">
              <button class="secondary" @click="act('decline', pending.request_id)">Отклонить</button>
              <button class="primary" @click="act('accept', pending.request_id)">{{ packageMode === 'product' ? 'Разрешить управление' : 'Разрешить' }}</button>
            </template>
            <button v-else-if="outgoing" class="secondary"
              @click="act('cancel', pending.request_id)">Отменить запрос</button>
          </div>
        </div>
        <form v-if="outgoing && packageMode === 'product'" @submit.prevent="submitRemotePassword">
          <label class="field-label" for="remote-password">Постоянный пароль удалённого компьютера</label>
          <div class="settings-row">
            <input id="remote-password" type="password" v-model="remotePassword"
              autocomplete="off" minlength="12" maxlength="256" placeholder="Введите пароль" />
            <button class="primary" type="submit"
              :disabled="remotePasswordBusy || remotePassword.length<12">Подключиться по паролю</button>
          </div>
          <p v-if="remotePasswordMessage" class="muted" role="status">{{ remotePasswordMessage }}</p>
        </form>
      </section>

      <section v-if="sessionActive" class="session-card" aria-live="polite">
        <div class="section-kicker">СЕАНС СОГЛАСОВАН</div>
        <div class="session-content">
          <div>
            <h2>Компьютер {{ remotePeer }}</h2>
            <p class="muted">Обе стороны подтвердили запрос. Связь с сервером остаётся активной.</p>
          </div>
          <div class="actions">
            <button v-if="packageMode === 'product'" class="secondary"
              :disabled="endingSession || sendingFileDialog" @click="pickFile">
              {{ sendingFileDialog ? "Выбираем файл…" : "Отправить файл" }}
            </button>
            <button class="danger" :disabled="endingSession" @click="endSession">
              {{ endingSession ? "Завершаем…" : "Завершить сеанс" }}
            </button>
          </div>
        </div>
        <div v-if="packageMode === 'product' && incomingFile" class="media-gate">
          <div class="file-consent">
            <strong>Вам отправляют файл «{{ incomingFile.name }}» ({{ formatSize(incomingFile.size) }})</strong>
            <p class="muted">Файл будет сохранён в «Загрузки/EloneAl Remote». Существующие файлы не перезаписываются.</p>
            <div class="actions">
              <button class="secondary" @click="decideFile(false)">Отклонить</button>
              <button class="primary" @click="decideFile(true)">Принять файл</button>
            </div>
          </div>
        </div>
        <div v-if="packageMode === 'product' && fileProgress" class="actions" role="status">
          <p class="muted">
            {{ fileProgress.direction === 'send' ? 'Отправка' : 'Получение' }}
            «{{ fileProgress.name }}»: {{ formatSize(fileProgress.done) }} из {{ formatSize(fileProgress.size) }}
            ({{ fileProgress.size ? Math.min(100, Math.floor(fileProgress.done * 100 / fileProgress.size)) : 100 }}%)
          </p>
          <button type="button" class="secondary" :disabled="cancellingFile" @click="cancelFile">
            {{ cancellingFile ? "Отменяем…" : "Отменить передачу" }}
          </button>
        </div>
        <p v-if="packageMode === 'product' && fileMessage" class="muted" role="status">{{ fileMessage }}</p>
        <div v-if="packageMode === 'legacy'" class="media-gate">
          <span class="media-icon" aria-hidden="true">▣</span>
          <span><strong>Экран пока не передаётся.</strong> Защищённый медиасеанс ещё не реализован. Подтверждение запроса само по себе не даёт права на захват экрана или управление.</span>
        </div>
        <ProductRemoteViewer
          v-if="packageMode === 'product' && session?.viewerId === deviceId && !endingSession"
          :key="session.requestId"
          :request-id="session.requestId"
          :viewer-id="session.viewerId"
          :sender-id="session.hostId"
          :monitor-catalog="monitorCatalog"
        />
        <p v-else-if="packageMode === 'product' && session?.hostId === deviceId" class="muted">
          Вы разрешили просмотр экрана, управление мышью и клавиатурой и синхронизацию текстового буфера обмена. Для немедленного отключения завершите сеанс.
        </p>
      </section>

      <section v-if="diagnosticRequest && packageMode === 'legacy'" class="session-card">
        <div class="section-kicker">AUTHORITY · ДИАГНОСТИКА</div>
        <p class="muted">Запрос {{ diagnosticRequest.slice(0, 12) }}</p>
        <p v-if="authorizationSample">
          Остаток разрешения при последнем локальном замере:
          <strong>{{ authorizationSample.remaining }} мс</strong>
          ({{ authorizationSample.at }})
        </p>
        <p v-else>Нет свежего результата локального замера.</p>
        <p class="muted">Снимок локального состояния, не разрешение на удалённый доступ. Экран и ввод отключены.</p>
      </section>
      <section class="notice" role="status" aria-live="polite">{{ notice }}</section>
      <details v-if="entries.length" class="history">
        <summary>Журнал событий <span class="history-count">{{ entries.length }}</span></summary>
        <div class="history-entries">
          <div v-for="(entry, index) in entries" :key="index">{{ entry }}</div>
        </div>
      </details>
    </main>

    <main v-else class="content">
      <section class="notice" role="status">{{ identityPhase === 'error' ? notice : 'Проверяем режим приложения…' }}</section>
    </main>
    <footer>Self-hosted · EloneAl Remote</footer>
  </div>
</template>
