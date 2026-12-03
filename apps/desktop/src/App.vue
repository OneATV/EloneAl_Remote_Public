<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { invoke } from "@tauri-apps/api/core";
import { emitTo, listen, type UnlistenFn } from "@tauri-apps/api/event";
import { formatDeviceId, normalizeDeviceId } from "./device-id";
import { validateAuthorizationSample } from "./authorization-sample";
import Stage7CandidateControls from "./components/Stage7CandidateControls.vue";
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
  | { mode: "product"; host_only: boolean; host_standard: boolean; host_configured: boolean; host_build_marker: string; installed_copy: boolean }
  | { mode: "stage7_candidate"; network_admitted: boolean; state: "profile_unavailable" }
  | { mode: "stage7_candidate"; network_admitted: boolean; state: "identity_unavailable" | "identity_unapproved"; server: string; registration_error?: string }
  | { mode: "stage7_candidate"; network_admitted: boolean; state: "identity_matched"; server: string; device_id: string };
const packageMode = ref<"unknown" | "legacy" | "product" | "stage7_candidate">("unknown");
const hostOnly = ref(false);
const hostStandard = ref(false);
const hostConfigured = ref(false);
// Only the generated, configured one-time Host hides connection details.
// Other Host editions retain their ordinary settings and server controls.
const temporaryHost = computed(() => packageMode.value === "product" && hostOnly.value && hostConfigured.value && !hostStandard.value);
const serviceInstalled = ref(false);
const runningInstalledCopy = ref(false);
const serviceReady = ref(false);
const serviceBusy = ref(false);
const serviceMessage = ref("");
async function refreshServiceStatus():Promise<void>{
  if(packageMode.value!=="product" || temporaryHost.value)return;
  try{
    serviceInstalled.value=await invoke<boolean>("installed_service_status");
    serviceReady.value=serviceInstalled.value
      ? await invoke<boolean>("installed_service_ready") : false;
    serviceMessage.value=serviceReady.value
      ? "Служба отвечает. Для ввода PIN и UAC необходим установленный Host и действующий разрешённый E2E-сеанс. Доступность Winlogon отображается в диагностике оператора."
      : serviceInstalled.value
        ? "Служба зарегистрирована, но локальный канал пока не отвечает. Ввод PIN недоступен."
        : "";
  }catch(error){
    serviceReady.value=false;
    serviceMessage.value="Проверка службы: "+String(error);
  }
}
async function requestServiceInstall():Promise<void>{
  if(serviceBusy.value || serviceInstalled.value || runningInstalledCopy.value ||
     packageMode.value!=="product" || temporaryHost.value)return;
  if(!window.confirm("Установить EloneAl Remote в Program Files?\n\nПосле успешной установки службы на рабочем столе появится ярлык. Портативное приложение закроется, а его EXE будет удалён.\n\nID, пароли, адресная книга и остальные настройки сохранятся. Текущие подключения завершатся."))return;
  serviceBusy.value=true;
  serviceMessage.value="Устанавливаем службу и переносим приложение…";
  try{
    await invoke("installed_service_request");
  }catch(error){
    // UAC may have installed the service even if shortcut/cleanup failed.
    // Refresh the button state first, then retain the actionable error.
    await refreshServiceStatus();
    serviceMessage.value="Перенос не завершён: "+String(error)
      +". Исходный EXE сохранён. Если служба установилась, нажмите «Завершить перенос».";
  }finally{serviceBusy.value=false;}
}

async function finishServiceInstall():Promise<void>{
  if(serviceBusy.value || !serviceInstalled.value || runningInstalledCopy.value ||
     packageMode.value!=="product" || temporaryHost.value)return;
  if(!window.confirm("Создать ярлык на рабочем столе и удалить текущую портативную копию EloneAl Remote?\n\nСлужба в Program Files и все настройки останутся. Текущие подключения завершатся."))return;
  serviceBusy.value=true;
  serviceMessage.value="Создаём ярлык и завершаем перенос…";
  try{
    await invoke("installed_service_finish");
  }catch(error){
    serviceMessage.value="Не удалось завершить перенос: "+String(error)
      +". Исходная копия сохранена.";
  }finally{serviceBusy.value=false;}
}
async function launchInstalledClient():Promise<void>{
  if(!serviceInstalled.value || serviceBusy.value)return;
  try{
    await invoke("installed_service_launch");
    serviceMessage.value="Установленная копия запущена. Закройте это портативное окно.";
  }catch(error){
    serviceMessage.value="Не удалось запустить установленную версию: "+String(error);
  }
}
async function requestServiceUninstall():Promise<void>{
  if(serviceBusy.value || !serviceInstalled.value || packageMode.value!=="product" || temporaryHost.value)return;
  if(!window.confirm("Удалить системную службу EloneAl Remote?\n\nID, настройки подключения и пользовательские данные сохранятся. Если установленное приложение запущено, удаление его EXE может завершиться после перезагрузки Windows."))return;
  serviceBusy.value=true;
  try{
    await invoke("installed_service_uninstall");
    serviceMessage.value="Запрошены права администратора для удаления службы. После завершения нажмите «Проверить установку».";
  }catch(error){
    serviceMessage.value="Удаление службы не началось: "+String(error);
  }finally{serviceBusy.value=false;}
}
async function requestServiceUpdate():Promise<void>{
  if(serviceBusy.value || !serviceInstalled.value || packageMode.value!=="product" || temporaryHost.value)return;
  serviceBusy.value=true;
  try{
    await invoke("installed_service_update");
    serviceMessage.value="Запрошены права администратора для обновления службы. После завершения нажмите «Проверить установку».";
  }catch(error){
    serviceMessage.value="Обновление не началось: "+String(error);
  }finally{serviceBusy.value=false;}
}
const generatorServer = ref("");
const generatorBusy = ref(false);
const generatorMessage = ref("");
async function generateHostExe(): Promise<void> {
  if (hostOnly.value || generatorBusy.value || packageMode.value !== "product") return;
  generatorBusy.value = true;
  generatorMessage.value = "Готовим Host-клиент…";
  try {
    const saved = await invoke<string | null>("generate_host_package", {server:generatorServer.value.trim()});
    generatorMessage.value = saved
      ? "Готовый Host EXE сохранён: " + saved + ". Отправьте файл клиенту."
      : "Создание архива отменено.";
  } catch (error) {
    generatorMessage.value = "Не удалось создать Host: " + String(error);
  } finally {
    generatorBusy.value = false;
  }
}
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

type RemoteComputer = {
  device_id: string;
  label: string;
  favorite: boolean;
  last_connected_ms: number | null;
};
const addressBook = ref<RemoteComputer[]>([]);
const bookTab = ref<"recent" | "favorites" | "all">("recent");
const bookSearch = ref("");
const bookBusy = ref(false);
const bookMessage = ref("");
const bookError = ref("");
const editingDeviceId = ref("");
const editingName = ref("");
let unlistenBook: UnlistenFn | undefined;
let unlistenBookError: UnlistenFn | undefined;
let unlistenSessionReady: UnlistenFn | undefined;
let unlistenSessionClose: UnlistenFn | undefined;
let bookGeneration = 0;

const bookCounts = computed(() => ({
  recent: addressBook.value.filter(c => c.last_connected_ms !== null).length,
  favorites: addressBook.value.filter(c => c.favorite).length,
  all: addressBook.value.length,
}));
const visibleComputers = computed(() => {
  const query = bookSearch.value.toLocaleLowerCase("ru-RU").replace(/\s+/g, "").trim();
  return addressBook.value
    .filter(c => bookTab.value !== "recent" || c.last_connected_ms !== null)
    .filter(c => bookTab.value !== "favorites" || c.favorite)
    .filter(c => !query || [c.label, c.device_id, formatDeviceId(c.device_id)]
      .some(value => value.toLocaleLowerCase("ru-RU").replace(/\s+/g, "").includes(query)))
    .slice(0, bookTab.value === "recent" ? 30 : 250);
});
function lastVisit(c:RemoteComputer):string {
  return c.last_connected_ms === null
    ? "Добавлен вручную"
    : "Были на связи: " + new Date(c.last_connected_ms).toLocaleString("ru-RU");
}
async function loadBook():Promise<void>{
  if (packageMode.value !== "product" || hostOnly.value) return;
  const generation=++bookGeneration;
  try {
    const items=await invoke<RemoteComputer[]>("book_list");
    if (generation === bookGeneration) {
      addressBook.value=items;
      bookError.value="";
    }
  }catch(error){
    if (generation === bookGeneration) bookError.value="Не удалось открыть адресную книгу: "+String(error);
  }
}
async function addCurrentId():Promise<void>{
  if (bookBusy.value || hostOnly.value || packageMode.value !== "product" ||
      !normalizedTarget.value || !!targetProblem.value) return;
  bookBusy.value=true;
  try {
    await invoke("book_add",{deviceId:normalizedTarget.value});
    bookTab.value="all";
    bookMessage.value="Компьютер добавлен.";
    await loadBook();
  } catch(error){bookMessage.value="Не удалось добавить компьютер: "+String(error);}
  finally{bookBusy.value=false;}
}
async function editComputer(c:RemoteComputer,action:"rename"|"favorite"|"remove",value:string):Promise<void>{
  if(bookBusy.value)return;
  bookBusy.value=true;
  try{
    await invoke("book_edit",{deviceId:c.device_id,action,value});
    editingDeviceId.value="";
    bookMessage.value=action==="remove"?"Карточка удалена.":action==="rename"?"Название изменено.":"Избранное обновлено.";
    await loadBook();
  }catch(error){bookMessage.value="Не удалось изменить карточку: "+String(error);}
  finally{bookBusy.value=false;}
}
function removeComputer(c:RemoteComputer):void{
  if(window.confirm("Удалить компьютер "+(c.label || formatDeviceId(c.device_id))+" из адресной книги?")){
    void editComputer(c,"remove","");
  }
}
function renameComputer(c:RemoteComputer):void{
  editingDeviceId.value=c.device_id;
  editingName.value=c.label;
}
async function connectComputer(c:RemoteComputer):Promise<void>{
  // The only connection route is the operator's already configured server.
  targetId.value=formatDeviceId(c.device_id);
  if(!online.value){
    bookMessage.value="ID подставлен. Подключитесь к своему серверу.";
    return;
  }
  if(!!pending.value || activeSessions.value.length>=5 || requestSending.value){
    bookMessage.value="Дождитесь текущего запроса или освободите одно из пяти окон сеанса.";
    return;
  }
  bookMessage.value="";
  await requestConnection();
}

type MonitorCatalog = {
  selected:number;
  session_locked?:boolean|null;
  secure_desktop?:boolean|null;
  secure_desktop_status?:string|null;
  secure_capture_status?:string|null;
  input_status?:string|null;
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
const sessions=ref<Record<string,Session>>({});
const activeSessions=computed(()=>Object.values(sessions.value));
const sessionWindowErrors=ref<Record<string,string>>({});
// A dead E2E transport must never leave a stale interactive screen.
const endedProductTransports=ref<Record<string,boolean>>({});
const monitorCatalogs=ref<Record<string,MonitorCatalog>>({});
type IncomingFile = Extract<BridgeEvent,{type:"file_offer"}>;
type FileProgress = {id:number;name:string;done:number;size:number;direction:string};
const incomingFiles=ref<Record<string,IncomingFile>>({});
const fileProgresses=ref<Record<string,FileProgress>>({});
const fileMessages=ref<Record<string,string>>({});
const sendingFileDialog=ref(false);
const cancellingFiles=ref<Record<string,boolean>>({});
const endingRequests=ref<Record<string,boolean>>({});
const withdrawnRequests=new Set<string>();

async function showSessionWindow(requestId:string):Promise<void>{
  const current=sessions.value[requestId];
  if(!current || packageMode.value!=="product" || hostOnly.value ||
     current.viewerId!==deviceId.value || endingRequests.value[requestId] ||
     endedProductTransports.value[requestId])return;
  try{
    await invoke("product_session_window_open",{
      requestId:current.requestId,viewerId:current.viewerId,hostId:current.hostId,
    });
    if(!sessions.value[requestId] || endedProductTransports.value[requestId] ||
       endingRequests.value[requestId]){
      closeSessionWindow(requestId);
      return;
    }
    delete sessionWindowErrors.value[requestId];
  }catch(error){sessionWindowErrors.value[requestId]="Не удалось открыть окно сеанса: "+String(error);}
}
function closeSessionWindow(requestId:string):void{
  void invoke("product_session_window_close",{requestId}).catch(error=>{
    sessionWindowErrors.value[requestId]="Не удалось закрыть окно сеанса: "+String(error);
  });
}
function sendMonitorCatalog(requestId:string,catalog:MonitorCatalog):void{
  void emitTo("session-"+requestId,"er-session-monitor-catalog",{
    request_id:requestId,catalog,
  }).catch(()=>{});
}
async function cancelFile(requestId:string):Promise<void>{
  const current=fileProgresses.value[requestId];
  if(!current || cancellingFiles.value[requestId])return;
  cancellingFiles.value[requestId]=true;
  try{
    await invoke("product_file_cancel",{
      requestId,id:current.id,direction:current.direction,
    });
    fileMessages.value[requestId]="Отменяем передачу «"+current.name+"»…";
  }catch(error){
    cancellingFiles.value[requestId]=false;
    fileMessages.value[requestId]="Не удалось отменить передачу: "+String(error);
  }
}
function fileProgressLabel(requestId:string):string{
  const p=fileProgresses.value[requestId];
  if(!p)return "";
  const percent=p.size?Math.min(100,Math.floor(p.done*100/p.size)):100;
  return (p.direction==="send"?"Отправка":"Получение")+" «"+p.name+"»: "
    +formatSize(p.done)+" из "+formatSize(p.size)+" ("+percent+"%)";
}
function formatSize(bytes:number):string {
  if(bytes<1024)return bytes+" Б";
  if(bytes<1048576)return (bytes/1024).toFixed(1)+" КБ";
  if(bytes<1073741824)return (bytes/1048576).toFixed(1)+" МБ";
  return (bytes/1073741824).toFixed(2)+" ГБ";
}
async function openFileManager(requestId:string):Promise<void>{
  if(!sessions.value[requestId])return;
  try{
    await invoke("product_file_manager_window_open",{requestId});
  }catch(error){
    fileMessages.value[requestId]="Не удалось открыть файловый менеджер: "+String(error);
  }
}
async function pickFile(requestId:string):Promise<void>{
  if(!sessions.value[requestId] || sendingFileDialog.value)return;
  sendingFileDialog.value=true;
  try{
    await invoke("product_file_pick",{requestId});
  }catch(err){fileMessages.value[requestId]="Отправка недоступна: "+String(err);}
  finally{sendingFileDialog.value=false;}
}
async function decideFile(requestId:string,accept:boolean):Promise<void>{
  const offer=incomingFiles.value[requestId];
  if(!offer)return;
  delete incomingFiles.value[requestId];
  try{
    await invoke("product_file_decide",{requestId:offer.request_id,id:offer.id,accept});
    fileMessages.value[requestId]=accept?"Получаем файл «"+offer.name+"»…":"Передача отклонена";
  }catch(err){fileMessages.value[requestId]="Не удалось ответить на запрос: "+String(err);}
}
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
const normalizedTarget = computed(() => normalizeDeviceId(targetId.value));
const displayedDeviceId = computed(() => formatDeviceId(deviceId.value));
const targetProblem = computed(() => {
  if (!targetId.value.trim()) return "";
  if (!normalizedTarget.value) return "Введите девять цифр: 123 456 789.";
  if (normalizedTarget.value === deviceId.value) return "Нельзя подключиться к собственному ID.";
  return "";
});
const canRequest = computed(
  () => !hostOnly.value && online.value && !pending.value &&
    activeSessions.value.length<5 && !requestSending.value &&
    normalizedTarget.value !== "" && normalizedTarget.value !== deviceId.value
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
      notice.value = hostOnly.value
        ? (hostConfigured.value && !hostStandard.value
          ? "Компьютер принимает подключения. ID временного комплекта действует 24 часа с первой регистрации."
          : "Компьютер принимает подключения. ID сохраняется без недельного ограничения.")
        : "Сервер проверил идентичность устройства. Можно отправить запрос.";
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
      const key=event.request_id+":"+event.state;
      if(!rememberEvent(key))break;
      if(pending.value?.request_id===event.request_id)pending.value=null;
      if(event.state==="accepted"){
        const current:Session={
          requestId:event.request_id,
          peerId:event.requester_id===deviceId.value?event.target_id:event.requester_id,
          viewerId:event.requester_id,
          hostId:event.target_id,
        };
        sessions.value[event.request_id]=current;
        delete endedProductTransports.value[event.request_id];
        delete sessionWindowErrors.value[event.request_id];
        delete endingRequests.value[event.request_id];
        delete incomingFiles.value[event.request_id];
        delete monitorCatalogs.value[event.request_id];
        delete fileProgresses.value[event.request_id];
        delete cancellingFiles.value[event.request_id];
        delete fileMessages.value[event.request_id];
        withdrawnRequests.delete(event.request_id);
        resetAuthorizationSample(event.request_id);
        void sampleAuthorization();
        if(packageMode.value==="product" && !hostOnly.value &&
           current.viewerId===deviceId.value)void showSessionWindow(current.requestId);
        notice.value=packageMode.value==="product"
          ?"Согласие принято. Устанавливаем E2E-соединения для экрана и управления с "+current.peerId+"."
          :"Согласие подтверждено. Диагностический сеанс с "+current.peerId+" активен — без доступа к экрану.";
      }else if(event.state==="ended"){
        if(sessions.value[event.request_id]){
          closeSessionWindow(event.request_id);
          delete sessions.value[event.request_id];
          delete endedProductTransports.value[event.request_id];
          delete monitorCatalogs.value[event.request_id];
          delete incomingFiles.value[event.request_id];
          delete fileProgresses.value[event.request_id];
          delete cancellingFiles.value[event.request_id];
          delete fileMessages.value[event.request_id];
          delete sessionWindowErrors.value[event.request_id];
          resetAuthorizationSample();
        }
        delete endingRequests.value[event.request_id];
        withdrawnRequests.delete(event.request_id);
        notice.value=packageMode.value==="product"
          ?"Удалённый сеанс завершён. Компьютер остаётся на связи."
          :"Диагностический сеанс завершён. Связь с сервером сохранена.";
      }else{
        notice.value="Запрос завершён: "+event.state+". Удалённый доступ не открывался.";
      }
      log("Запрос "+event.request_id.slice(0,8)+": "+event.state);
      break;
    }
    case "peer_pins":
      if(!sessions.value[event.request_id])break;
      if(event.ok){
        log("Authority: сертификаты обоих участников подтверждены");
        notice.value="Сертификаты обоих участников подтверждены. Подключаем удалённый экран.";
      }else{
        log("Authority: "+(event.error??"проверка сертификатов не пройдена"));
        notice.value="Не удалось подтвердить сертификаты участников. Удалённый экран отключён.";
      }
      break;
    case "product_session":
      if(packageMode.value!=="product" || !sessions.value[event.request_id])break;
      if(event.ok){
        notice.value="Установлено разрешение Authority. Подключаем защищённую трансляцию.";
      }else{
        notice.value="Состояние удалённого сеанса: "+event.message;
        if(event.message==="session ended"){
          endedProductTransports.value[event.request_id]=true;
          closeSessionWindow(event.request_id);
          delete monitorCatalogs.value[event.request_id];
        }
      }
      break;
    case "file_offer":
      if(sessions.value[event.request_id] && packageMode.value==="product"){
        incomingFiles.value[event.request_id]=event;
        fileMessages.value[event.request_id]="Входящий файл «"+event.name+"» ("+formatSize(event.size)+")";
      }
      break;
    case "file_progress":
      if(sessions.value[event.request_id]){
        const previous=fileProgresses.value[event.request_id];
        if(!previous || previous.id!==event.id ||
           previous.direction!==event.direction)delete cancellingFiles.value[event.request_id];
        fileProgresses.value[event.request_id]={
          id:event.id,name:event.name,done:event.done,size:event.size,direction:event.direction,
        };
      }
      break;
    case "file_complete":
      if(sessions.value[event.request_id]){
        delete fileProgresses.value[event.request_id];
        delete cancellingFiles.value[event.request_id];
        if(incomingFiles.value[event.request_id]?.id===event.id && event.direction==="receive")
          delete incomingFiles.value[event.request_id];
        fileMessages.value[event.request_id]=event.detail==="cancelled"
          ?"Передача файла «"+event.name+"» отменена"
          :event.detail==="rejected"?"Передача файла «"+event.name+"» отклонена"
          :event.direction==="receive"?"Файл «"+event.name+"» сохранён: "+event.detail
          :event.detail==="saved"?"Файл «"+event.name+"» отправлен"
          :"Передача файла «"+event.name+"»: "+event.detail;
      }
      break;
    case "file_error":
      if(sessions.value[event.request_id]){
        fileMessages.value[event.request_id]="Ошибка передачи файла: "+event.detail;
        delete fileProgresses.value[event.request_id];
        delete cancellingFiles.value[event.request_id];
      }
      break;
    case "product_monitors":
      if(packageMode.value==="product" && sessions.value[event.request_id]){
        monitorCatalogs.value[event.request_id]=event.catalog;
        sendMonitorCatalog(event.request_id,event.catalog);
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
      if(packageMode.value!=="product" || !sessions.value[event.request_id])break;
      if(!event.ok){
        notice.value="Управление мышью и клавиатурой недоступно: "+event.message;
        log("E2E input: "+event.message);
      }
      break;
    case "authorization_probe":
      if(!sessions.value[event.request_id] ||
         endingRequests.value[event.request_id] ||
         withdrawnRequests.has(event.request_id))break;
      if(event.ok){
        log("Authority: получено двустороннее подтверждение (история, не текущий допуск)");
        notice.value="Получен результат проверки Authority.";
      }else{
        log("Authority: "+(event.error??"авторизация недоступна"));
        notice.value="Защищённый сеанс не авторизован.";
      }
      break;
    case "operation":
      log("Ответ сервера: "+event.result);
      if(event.result!=="ok"){
        delete endingRequests.value[event.request_id];
        notice.value="Сервер отклонил действие: "+event.result;
      }
      break;
    case "action_rejected":
      // A rejected command carries no request ID in the legacy event API;
      // unlock any pending End button, but never close a valid session.
      endingRequests.value={};
      notice.value="Действие отклонено: запрос уже недействителен или срок истёк.";
      break;
    case "stopped":
      for(const requestId of Object.keys(sessions.value))closeSessionWindow(requestId);
      phase.value="offline";
      deviceId.value="";
      copyMessage.value="";
      pending.value=null;
      remotePassword.value="";
      remotePasswordBusy.value=false;
      sessions.value={};
      endedProductTransports.value={};
      monitorCatalogs.value={};
      incomingFiles.value={};
      fileProgresses.value={};
      fileMessages.value={};
      cancellingFiles.value={};
      endingRequests.value={};
      sessionWindowErrors.value={};
      withdrawnRequests.clear();
      resetAuthorizationSample();
      reportedEvents.clear();
      reportedOrder.length = 0;
      notice.value = event.error
        ? (temporaryHost.value
          ? "Связь с сервером поддержки прервана. Приложение попробует подключиться снова."
          : "Не удалось подключиться: " + event.error + ". Проверьте адрес и доступность сервера.")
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
    const detail=String(error);
    const duplicateIdentity=detail.includes("Этот ID перенесён в установленный Host") ||
      detail.includes("Этот ID уже обслуживается другим экземпляром");
    notice.value = temporaryHost.value
      ? "Не удалось подключиться к серверу поддержки. Повторная попытка будет выполнена автоматически."
      : detail;
    // Do not retry an intentionally rejected duplicate indefinitely.
    // The operator can retry once the other Host has been closed.
    if(!duplicateIdentity) scheduleReconnect();
    else clearReconnect();
  }
}

async function endSession(requestId:string):Promise<void>{
  if(!sessions.value[requestId] || !online.value || endingRequests.value[requestId])return;
  endingRequests.value[requestId]=true;
  withdrawnRequests.add(requestId);
  resetAuthorizationSample();
  notice.value="Локально закрываем разрешение сеанса "+requestId.slice(0,8)+"…";
  try{
    await invoke("consent_action",{kind:"end",requestId});
    resetAuthorizationSample();
    void sampleAuthorization();
    notice.value="Отправлен запрос на завершение выбранного удалённого сеанса.";
  }catch(error){
    delete endingRequests.value[requestId];
    withdrawnRequests.delete(requestId);
    notice.value="Не удалось завершить сеанс: "+String(error);
  }
}

function applyServer() {
  if (busy.value || temporaryHost.value) return;
  server.value = serverDraft.value.trim();
  generatorServer.value = server.value;
  userDisconnected = false;
  reconnectFailures = 0;
  clearReconnect();
  serverSaved.value = false;
  settingsMessage.value = "Новый адрес будет сохранён только после успешного подключения.";
  settingsOpen.value = false;
  autoConnect();
}

function toggleSettings() {
  if (temporaryHost.value) return;
  settingsOpen.value = !settingsOpen.value;
  if (settingsOpen.value) {
    serverDraft.value = server.value;
    // Service inspection is optional settings work, not part of connecting
    // the operator to its Relay. It runs only if settings are opened.
    void refreshServiceStatus();
  }
}

async function act(kind: "request" | "accept" | "decline" | "cancel" | "quit", requestId: string) {
  if (hostOnly.value && kind === "request") {
    notice.value = "Эта версия принимает подключения, но не инициирует их.";
    return;
  }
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
    if (info.mode === "product" && (typeof info.host_only !== "boolean" || typeof info.host_standard !== "boolean" || typeof info.host_configured !== "boolean")) throw new Error("Неизвестный тип продуктовой сборки");
    packageMode.value = info.mode;
    hostOnly.value = info.mode === "product" && info.host_only;
    hostStandard.value = info.mode === "product" && info.host_standard;
    if (hostStandard.value && !hostOnly.value) throw new Error("Host должен иметь режим только приёма");
    hostConfigured.value = info.mode === "product" && info.host_configured;
    runningInstalledCopy.value = info.mode === "product" && info.installed_copy === true;
    if (info.mode === "product" && !hostOnly.value) void loadBook();
    if(info.mode==="product" && !(hostOnly.value && hostConfigured.value && !hostStandard.value)){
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
    if (packageMode.value === "product" && !hostOnly.value) {
      unlistenSessionReady=await listen<{request_id:string}>("er-session-window-ready",({payload})=>{
        const catalog=monitorCatalogs.value[payload.request_id];
        if(sessions.value[payload.request_id] && catalog){
          sendMonitorCatalog(payload.request_id,catalog);
        }
      });
      unlistenSessionClose=await listen<{request_id:string}>("er-session-window-close-requested",({payload})=>{
        if(sessions.value[payload.request_id] && !endingRequests.value[payload.request_id]){
          void endSession(payload.request_id);
        }
      });
      unlistenBook = await listen("er-book-updated", () => { void loadBook(); });
      unlistenBookError = await listen<string>("er-book-error", ({ payload }) => {
        bookError.value="Не удалось сохранить карточку: "+payload;
      });
    }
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
      serverDraft.value = temporaryHost.value ? "" : saved;
      generatorServer.value = temporaryHost.value ? "" : saved;
      serverSaved.value = true;
      settingsMessage.value = hostConfigured.value
        ? "Этот Host настроен на сервер из приложенного профиля."
        : "Сервер восстановлен из сохранённых настроек.";
    } else {
      settingsOpen.value = !temporaryHost.value;
    }
  } catch (error) {
    settingsOpen.value = !temporaryHost.value;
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
  unlistenBook?.();
  unlistenBookError?.();
  unlistenSessionReady?.();
  unlistenSessionClose?.();
  bookGeneration++;
});
</script>

<template>
  <div class="shell">
    <header class="header">
      <div class="brand">
        <div class="logo" aria-hidden="true">ER</div>
        <div class="brand-text">
          <strong>EloneAl Remote</strong>
          <small>{{ hostStandard ? "Host · стандартный интерфейс, только приём" : hostOnly ? "Host · только приём подключений" : "Свободный удалённый доступ" }}</small>
        </div>
      </div>
      <div class="header-tools">
        <span class="connection-pill" :class="{ online, connecting: phase === 'connecting' }">
          <span class="dot" :class="{ active: online, waiting: phase === 'connecting' }"></span>
          {{ online ? "На связи" : phase === "connecting" ? "Подключение" : "Не в сети" }}
        </span>
        <button v-if="(packageMode === 'legacy' || packageMode === 'product') && !temporaryHost" type="button" class="settings-toggle" :aria-expanded="settingsOpen"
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
      <section v-if="settingsOpen && !temporaryHost" id="server-settings" class="settings-panel" aria-label="Настройки сервера">
        <div class="section-kicker">НАСТРОЙКИ</div>
        <h2>Ваш сервер</h2>
        <label for="server-setting">Адрес HTTPS</label>
        <div class="settings-row">
          <input id="server-setting" v-model="serverDraft" :disabled="busy || hostConfigured"
            placeholder="https://remote.example.org:43871" autocomplete="off" spellcheck="false" />
          <button class="secondary" :disabled="busy || hostConfigured || !serverDraft.trim()" @click="applyServer">Применить</button>
        </div>
        <p class="muted">{{ hostConfigured ? "Сервер уже встроен в Host-приложение и не изменяется через интерфейс." : "Адрес сохраняется автоматически после успешной аутентификации. Сменить сервер можно, когда вы не подключены." }}</p>
        <p v-if="settingsMessage" class="settings-note" role="status">{{ settingsMessage }}</p>
        <p v-if="hostOnly && hostConfigured && !hostStandard" class="muted">Это временный Host для разовой поддержки. Постоянный пароль отключён: каждое подключение разрешается вручную.</p>
        <div v-if="packageMode === 'product' && !(hostOnly && hostConfigured && !hostStandard)" class="settings-actions">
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
        <div v-if="packageMode === 'product' && !hostOnly" class="settings-actions">
          <h3>Создать Host для клиента</h3>
          <p class="muted">Создайте один EXE с уже встроенным адресом вашего сервера. Никаких дополнительных файлов, паролей и ключей.</p>
          <form class="settings-row" @submit.prevent="generateHostExe">
            <input v-model="generatorServer" type="url" required
              placeholder="https://remote.example.com:43871"
              aria-label="HTTPS-адрес сервера для Host-клиента" autocomplete="url" spellcheck="false" />
            <button class="primary" type="submit" :disabled="generatorBusy || !generatorServer.trim()">
              {{ generatorBusy ? "Готовим…" : "Создать EXE" }}
            </button>
          </form>
          <p class="muted" role="status" v-if="generatorMessage">{{ generatorMessage }}</p>
          <p class="muted">Отправьте готовый EXE клиенту. Ему нужно только запустить приложение — сервер уже настроен внутри.</p>
        </div>
        <div v-if="packageMode === 'product' && !temporaryHost" class="settings-actions">
          <div>
            <h3>Установка на компьютер</h3>
            <p class="muted">Системный ввод PIN и захват Winlogon/UAC входят в обычную установленную версию. Требуются запущенная служба и разрешённый E2E-сеанс. Портативный режим не получает системных привилегий.</p>
            <p v-if="!runningInstalledCopy" class="muted">После установки появится ярлык EloneAl Remote на рабочем столе. Портативный EXE будет удалён после закрытия приложения; личные настройки и ID сохранятся.</p>
            <p class="muted">{{ serviceReady ? "Системная служба работает · Локальный канал отвечает" : serviceInstalled ? "Служба зарегистрирована · Нет ответа от локального канала" : "Приложение работает без системной службы" }}</p>
            <div class="actions">
              <button v-if="!serviceInstalled && !runningInstalledCopy" type="button" class="secondary"
                :disabled="serviceBusy" @click="requestServiceInstall">
                {{ serviceBusy ? "Устанавливаем…" : "Установить на компьютер" }}
              </button>
              <button v-if="serviceInstalled && !runningInstalledCopy" type="button" class="primary"
                :disabled="serviceBusy" @click="finishServiceInstall">Завершить перенос</button>
              <button v-if="serviceInstalled && !runningInstalledCopy" type="button" class="secondary"
                :disabled="serviceBusy || busy" @click="launchInstalledClient">Запустить установленную версию</button>
              <button v-if="serviceInstalled" type="button" class="secondary"
                :disabled="serviceBusy" @click="requestServiceUpdate">Обновить службу</button>
              <button v-if="serviceInstalled" type="button" class="danger-outline"
                :disabled="serviceBusy || activeSessions.length > 0 || !!pending" @click="requestServiceUninstall">Удалить службу</button>
              <button type="button" class="secondary" :disabled="serviceBusy" @click="refreshServiceStatus">Проверить установку</button>
            </div>
            <p v-if="serviceMessage" class="settings-note" role="status">{{ serviceMessage }}</p>
          </div>
        </div>
        <div v-if="busy" class="settings-actions">
          <button class="danger-outline" @click="act('quit', '')">Отключиться от сервера</button>
          <p class="muted">Это также завершит текущий сеанс. Для завершения только сеанса используйте отдельную кнопку ниже.</p>
        </div>
      </section>

      <section class="server-strip" aria-label="Подключение к серверу">
        <div class="server-ident">
          <span class="section-kicker">СЕРВЕР</span>
          <strong class="server-origin" :title="temporaryHost ? undefined : server">{{ temporaryHost ? "Сервер поддержки настроен" : (server || "Не выбран — откройте настройки") }}</strong>
          <span class="server-status">
            <span class="dot" :class="{ active: online, waiting: phase === 'connecting' }"></span>
            {{ status }}<span v-if="serverSaved && !temporaryHost"> · Адрес сохранён</span>
          </span>
        </div>
        <button v-if="!busy && packageMode === 'legacy'" class="primary connect-button" :disabled="!canConnect" @click="start">
          Подключиться
        </button>
        <button v-if="packageMode === 'product' && !busy && userDisconnected" class="secondary connect-button" @click="userDisconnected=false;autoConnect()">Возобновить связь</button>
      </section>

      <div class="cards" :class="{ 'host-cards': hostOnly && !hostStandard }">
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
          <p class="muted" role="status">{{ copyMessage || (hostOnly ? (hostConfigured && !hostStandard ? "Сообщите ID специалисту. Временный Host EXE действует 24 часа после первой регистрации." : "Сообщите ID специалисту. Эта версия сохраняет постоянный ID.") : "Сообщите этот ID тому, кто хочет подключиться к вам.") }}</p>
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

        <section v-if="!hostOnly" class="card connect-card">
          <div class="section-kicker">ПОДКЛЮЧЕНИЕ</div>
          <h2>Другой компьютер</h2>
          <form @submit.prevent="requestConnection">
            <label class="field-label" for="target-id">ID компьютера</label>
            <input id="target-id" v-model="targetId"
              :disabled="!online || !!pending || activeSessions.length >= 5 || requestSending"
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
          <button v-if="packageMode === 'product'" type="button" class="secondary wide"
            :disabled="bookBusy || !normalizedTarget || !!targetProblem"
            @click="addCurrentId">Сохранить в адресную книгу</button>
        </section>
        <section v-else-if="hostStandard" class="card connect-card host-standard-card">
          <div class="section-kicker">УДАЛЁННАЯ ПОДДЕРЖКА</div>
          <h2>Помощь с вашим компьютером</h2>
          <p class="muted">Передайте свой ID специалисту, чтобы он мог отправить запрос на подключение.</p>
          <div class="host-standard-status" role="status">
            <span class="dot" :class="{ active: online, waiting: phase === 'connecting' }"></span>
            <strong>{{ online ? "Готов принимать подключения" : phase === "connecting" ? "Соединяемся с сервером…" : "Нет связи с сервером" }}</strong>
          </div>
          <p class="muted">Вы решаете, принимать ли входящий запрос. Показ экрана, получение файлов и завершение сеанса работают как в полной версии.</p>
          <button type="button" class="secondary wide" :disabled="!online || !displayedDeviceId"
            @click="copyDeviceId">Копировать ID для специалиста</button>
          <p class="muted">Подключаться к чужим компьютерам и управлять ими эта редакция не может.</p>
        </section>
      </div>


      <section v-if="packageMode === 'product' && !hostOnly" class="computer-book" aria-label="Сохранённые удалённые компьютеры">
        <div class="computer-book-header">
          <div>
            <div class="section-kicker">МОИ КОМПЬЮТЕРЫ</div>
            <h2>Быстрый доступ</h2>
          </div>
          <label class="computer-book-search">
            <span class="sr-only">Поиск сохранённых компьютеров</span>
            <input v-model="bookSearch" type="search" autocomplete="off" placeholder="Поиск по имени или ID" />
          </label>
        </div>
        <div class="computer-book-tabs" aria-label="Разделы адресной книги">
          <button type="button" :class="{ selected: bookTab === 'recent' }"
            @click="bookTab='recent'">Последние <span>{{ bookCounts.recent }}</span></button>
          <button type="button" :class="{ selected: bookTab === 'favorites' }"
            @click="bookTab='favorites'">Избранное <span>{{ bookCounts.favorites }}</span></button>
          <button type="button" :class="{ selected: bookTab === 'all' }"
            @click="bookTab='all'">Адресная книга <span>{{ bookCounts.all }}</span></button>
        </div>
        <p v-if="bookError" class="computer-book-message" role="alert">{{ bookError }}</p>
        <p v-if="bookMessage" class="computer-book-message" role="status">{{ bookMessage }}</p>
        <div v-if="visibleComputers.length===0" class="computer-book-empty">
          {{ bookSearch.trim() ? "Ничего не найдено." :
            bookTab === 'favorites' ? "Избранных компьютеров пока нет." :
            bookTab === 'recent' ? "После первого удалённого сеанса компьютер появится здесь." :
            "Адресная книга пуста. Подключитесь к компьютеру или сохраните его ID." }}
        </div>
        <div v-else class="computer-book-grid">
          <article v-for="(c,index) in visibleComputers" :key="c.device_id"
            class="computer-book-card" :class="'computer-book-color-' + (index % 5)">
            <button type="button" class="computer-card-open"
              :disabled="requestSending || !!pending || activeSessions.length >= 5 || phase === 'connecting'"
              :title="'Подключиться к ' + (c.label || formatDeviceId(c.device_id))"
              @click="connectComputer(c)">
              <span class="computer-card-symbol" aria-hidden="true">▣</span>
              <strong>{{ c.label || "Удалённый компьютер" }}</strong>
              <span class="computer-card-id">{{ formatDeviceId(c.device_id) }}</span>
            </button>
            <div class="computer-card-bottom">
              <div class="computer-card-date">{{ lastVisit(c) }}</div>
              <div class="computer-card-actions">
                <button type="button" :disabled="bookBusy"
                  :aria-label="c.favorite ? 'Убрать из избранного' : 'В избранное'"
                  :title="c.favorite ? 'Убрать из избранного' : 'В избранное'"
                  @click="editComputer(c,'favorite',String(!c.favorite))">{{ c.favorite ? "★" : "☆" }}</button>
                <button type="button" :disabled="bookBusy" @click="renameComputer(c)">Название</button>
                <button type="button" :disabled="bookBusy" class="computer-card-delete"
                  @click="removeComputer(c)">Удалить</button>
              </div>
              <form v-if="editingDeviceId===c.device_id" class="computer-card-rename"
                @submit.prevent="editComputer(c,'rename',editingName.trim())">
                <input v-model="editingName" type="text" maxlength="80" aria-label="Название компьютера"
                  placeholder="Имя компьютера" />
                <button type="submit" class="secondary" :disabled="bookBusy">Сохранить</button>
                <button type="button" @click="editingDeviceId=''">Отмена</button>
              </form>
            </div>
          </article>
        </div>
      </section>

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

      <section v-for="current in activeSessions" :key="current.requestId"
        class="session-card" aria-live="polite">
        <div class="section-kicker">АКТИВНЫЙ УДАЛЁННЫЙ СЕАНС</div>
        <div class="session-content">
          <div>
            <h2>Компьютер {{ current.peerId }}</h2>
            <p class="muted">Сеанс {{ current.requestId.slice(0,8) }} · Серверная связь с остальными компьютерами не прерывается.</p>
          </div>
          <div class="actions">
            <button v-if="packageMode === 'product' && !hostOnly && current.viewerId===deviceId &&
                !endedProductTransports[current.requestId]" class="secondary"
              :disabled="!!endingRequests[current.requestId]"
              @click="showSessionWindow(current.requestId)">
              Открыть окно сеанса
            </button>
            <button v-if="packageMode === 'product' && !hostOnly && current.viewerId===deviceId &&
                !endedProductTransports[current.requestId]"
              class="secondary" :disabled="!!endingRequests[current.requestId]"
              @click="openFileManager(current.requestId)">Файловый менеджер</button>
            <button v-if="packageMode === 'product' && !hostOnly"
              class="secondary" :disabled="!!endingRequests[current.requestId] || sendingFileDialog"
              @click="pickFile(current.requestId)">
              {{ sendingFileDialog ? "Выбираем файл…" : "Отправить файл" }}
            </button>
            <button class="danger" :disabled="!!endingRequests[current.requestId]"
              @click="endSession(current.requestId)">
              {{ endingRequests[current.requestId] ? "Завершаем…" : "Завершить сеанс" }}
            </button>
          </div>
        </div>
        <div v-if="packageMode === 'product' && incomingFiles[current.requestId]" class="media-gate">
          <div class="file-consent">
            <strong>Вам отправляют файл «{{ incomingFiles[current.requestId]?.name }}»
              ({{ formatSize(incomingFiles[current.requestId]?.size ?? 0) }})</strong>
            <p class="muted">Файл будет сохранён в «Загрузки/EloneAl Remote». Существующие файлы не перезаписываются.</p>
            <div class="actions">
              <button class="secondary" @click="decideFile(current.requestId,false)">Отклонить</button>
              <button class="primary" @click="decideFile(current.requestId,true)">Принять файл</button>
            </div>
          </div>
        </div>
        <div v-if="packageMode === 'product' && fileProgresses[current.requestId]"
          class="actions" role="status">
          <p class="muted">{{ fileProgressLabel(current.requestId) }}</p>
          <button type="button" class="secondary"
            :disabled="!!cancellingFiles[current.requestId]"
            @click="cancelFile(current.requestId)">
            {{ cancellingFiles[current.requestId] ? "Отменяем…" : "Отменить передачу" }}
          </button>
        </div>
        <p v-if="packageMode === 'product' && fileMessages[current.requestId]"
          class="muted" role="status">{{ fileMessages[current.requestId] }}</p>
        <div v-if="packageMode === 'legacy'" class="media-gate">
          <span class="media-icon" aria-hidden="true">▣</span>
          <span><strong>Экран пока не передаётся.</strong> Защищённый медиасеанс доступен только в продуктовой версии.</span>
        </div>
        <p v-if="packageMode === 'product' && sessionWindowErrors[current.requestId]"
          class="muted" role="alert">{{ sessionWindowErrors[current.requestId] }}</p>
        <p v-if="packageMode === 'product' && !hostOnly &&
          current.viewerId === deviceId && endedProductTransports[current.requestId]"
          class="muted" role="status">
          Передача экрана этого компьютера завершилась. Последний кадр скрыт, управление недоступно.
          Завершите только этот сеанс, чтобы подключиться заново.
        </p>
        <p v-else-if="packageMode === 'product' && current.hostId === deviceId" class="muted">
          Вы разрешили просмотр экрана, управление мышью и клавиатурой и синхронизацию
          текстового буфера обмена. Для немедленного отключения завершите этот сеанс.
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
