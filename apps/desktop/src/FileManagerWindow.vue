<script setup lang="ts">
import {computed, onBeforeUnmount, onMounted, ref} from "vue";
import {invoke} from "@tauri-apps/api/core";
import {listen, type UnlistenFn} from "@tauri-apps/api/event";

type Session={request_id:string;viewer_id:string;host_id:string};
type Entry={name:string;path:string;dir:boolean;size:number};
type Listing={path:string;parent:string|null;roots:boolean;truncated:boolean;offset:number;total:number;entries:Entry[]};
type Result={ok:boolean;data?:Listing|{scheduled:boolean};error?:string};
type Event={
  type:string;request_id?:string;serial?:number;result?:Result;
  state?:string;name?:string;direction?:string;done?:number;
  size?:number;detail?:string;message?:string;ok?:boolean;
};
type Pending={resolve:(value:Result)=>void;reject:(reason:Error)=>void};
const session=ref<Session|null>(null);
const local=ref<Listing|null>(null);
const remote=ref<Listing|null>(null);
const leftSelected=ref<Entry|null>(null);
const rightSelected=ref<Entry|null>(null);
const localBusy=ref(false);
const remoteBusy=ref(false);
const actionBusy=ref(false);
const offline=ref(false);
const notice=ref("Выберите папку слева и справа, затем файл для передачи.");
const transfer=ref("");
const pending=new Map<number,Pending>();
let serial=0;
let localGeneration=0;
let remoteGeneration=0;
let disposed=false;
const unlisten:UnlistenFn[]=[];
const active=computed(()=>!!session.value && !offline.value);
const localFile=computed(()=>leftSelected.value?.dir===false);
const remoteFile=computed(()=>rightSelected.value?.dir===false);
function formatSize(bytes:number):string{
  if(bytes<1024)return bytes+" Б";
  if(bytes<1048576)return (bytes/1024).toFixed(1)+" КБ";
  if(bytes<1073741824)return (bytes/1048576).toFixed(1)+" МБ";
  return (bytes/1073741824).toFixed(2)+" ГБ";
}
function fail(error:unknown):void{notice.value=String(error);}
function nextSerial():number{
  serial+=1;
  if(!Number.isSafeInteger(serial))throw new Error("Счётчик запросов исчерпан");
  return serial;
}
async function requestRemote(op:string,path:string,newName?:string,offset=0):Promise<Result>{
  if(!active.value)throw new Error("Защищённый сеанс завершён");
  const seq=nextSerial();
  return new Promise<Result>((resolve,reject)=>{
    pending.set(seq,{resolve,reject});
    void invoke<void>("product_manager_remote",{
      requestId:session.value!.request_id,serial:seq,op,path,
      newName:newName??null,offset,
    }).catch(err=>{
      pending.delete(seq);
      reject(new Error(String(err)));
    });
  });
}
async function listLocal(path:string,offset=0):Promise<void>{
  if(!active.value)return;
  const generation=++localGeneration;
  localBusy.value=true;
  try{
    const result=await invoke<Listing>("product_manager_local_list",{path,offset});
    if(disposed || generation!==localGeneration)return;
    local.value=result;
    leftSelected.value=null;
  }catch(error){if(generation===localGeneration)fail(error);}
  finally{if(generation===localGeneration)localBusy.value=false;}
}
async function listRemote(path:string,offset=0):Promise<void>{
  if(!active.value)return;
  const generation=++remoteGeneration;
  remoteBusy.value=true;
  try{
    const result=await requestRemote("list",path,undefined,offset);
    if(!result.ok)throw new Error(result.error||"Не удалось открыть папку");
    if(disposed || generation!==remoteGeneration)return;
    remote.value=result.data as Listing;
    rightSelected.value=null;
  }catch(error){if(generation===remoteGeneration)fail(error);}
  finally{if(generation===remoteGeneration)remoteBusy.value=false;}
}
async function refreshBoth():Promise<void>{
  await Promise.all([
    listLocal(local.value?.path??"",local.value?.offset??0),
    listRemote(remote.value?.path??"",remote.value?.offset??0)
  ]);
}
function openEntry(side:"local"|"remote",entry:Entry):void{
  if(!entry.dir)return;
  if(side==="local")void listLocal(entry.path);
  else void listRemote(entry.path);
}
async function modify(side:"local"|"remote",op:"mkdir"|"rename"|"remove"):Promise<void>{
  if(actionBusy.value || !active.value)return;
  const listing=side==="local"?local.value:remote.value;
  const selected=side==="local"?leftSelected.value:rightSelected.value;
  if(!listing || (op!=="mkdir" && !selected))return;
  let newName:string|undefined;
  if(op==="mkdir"){
    newName=window.prompt("Название новой папки:")?.trim();
    if(!newName)return;
  }else if(op==="rename"){
    newName=window.prompt("Новое имя:",selected!.name)?.trim();
    if(!newName || newName===selected!.name)return;
  }else if(!window.confirm(
    "Удалить «"+selected!.name+"»?\n\nФайлы удаляются без корзины; допускается удалять только пустые папки."
  ))return;
  actionBusy.value=true;
  try{
    const path=op==="mkdir"?listing.path:selected!.path;
    if(side==="local"){
      await invoke("product_manager_local_edit",{op,path,newName:newName??null});
      await listLocal(listing.path,listing.offset);
    }else{
      const answer=await requestRemote(op,path,newName);
      if(!answer.ok)throw new Error(answer.error||"Операция отклонена удалённым компьютером");
      await listRemote(listing.path,listing.offset);
    }
    notice.value="Операция выполнена.";
  }catch(error){fail(error);}
  finally{actionBusy.value=false;}
}
async function copy(direction:"upload"|"download"):Promise<void>{
  if(!session.value || !active.value || actionBusy.value)return;
  if(direction==="upload"){
    if(!leftSelected.value || leftSelected.value.dir || !remote.value?.path)return;
  }else if(!rightSelected.value || rightSelected.value.dir || !local.value?.path)return;
  actionBusy.value=true;
  try{
    if(direction==="upload"){
      await invoke("product_manager_upload",{
        requestId:session.value.request_id,
        path:leftSelected.value!.path,destination:remote.value!.path
      });
      notice.value="Файл поставлен в очередь отправки на удалённый компьютер.";
    }else{
      const seq=nextSerial();
      await invoke("product_manager_download",{
        requestId:session.value.request_id,serial:seq,
        path:rightSelected.value!.path,destination:local.value!.path
      });
      notice.value="Файл поставлен в очередь получения на этот компьютер.";
    }
  }catch(error){fail(error);}
  finally{actionBusy.value=false;}
}
onMounted(async()=>{
  try{
    const off=await listen<Event>("er-consent",({payload})=>{
      if(payload.type==="stopped"){
        offline.value=true;
      }
      if(!session.value || payload.request_id!==session.value.request_id)return;
      if(payload.type==="fm_result" && payload.serial!==undefined && payload.result){
        const callback=pending.get(payload.serial);
        pending.delete(payload.serial);
        callback?.resolve(payload.result);
      }else if(payload.type==="file_progress"){
        transfer.value=(payload.direction==="send"?"Отправка":"Получение")+
          " «"+(payload.name||"файл")+"» — "+
          formatSize(payload.done||0)+" / "+formatSize(payload.size||0);
      }else if(payload.type==="file_complete"){
        transfer.value="«"+(payload.name||"Файл")+"»: "+
          (payload.detail==="saved"?"отправлен":payload.detail==="cancelled"?"отменён":
            payload.detail==="rejected"?"отклонён":payload.detail||"готово");
        if(payload.direction==="receive")
          void listLocal(local.value?.path??"",local.value?.offset??0);
        else if(payload.direction==="send")
          void listRemote(remote.value?.path??"",remote.value?.offset??0);
      }else if(payload.type==="file_error"){
        transfer.value="Ошибка передачи: "+(payload.detail||"неизвестно");
      }else if(payload.type==="terminal" && payload.state==="ended" ||
        payload.type==="product_session" && payload.ok===false && payload.message==="session ended"){
        offline.value=true;
      }
      if(offline.value){
        for(const entry of pending.values())entry.reject(new Error("Сеанс завершён"));
        pending.clear();
      }
    });
    if(disposed){off();return;}
    unlisten.push(off);
    const context=await invoke<Session>("product_file_manager_window_context");
    if(disposed)return;
    session.value=context;
    await refreshBoth();
  }catch(error){fail(error);}
});
onBeforeUnmount(()=>{
  disposed=true;
  for(const off of unlisten)off();
  for(const entry of pending.values())entry.reject(new Error("Окно закрыто"));
  pending.clear();
});
</script>

<template>
  <div class="manager-shell">
    <header class="manager-header">
      <div>
        <h1>Файловый менеджер</h1>
        <p>Локальный компьютер ↔ Компьютер {{session?.host_id||"…"}}</p>
      </div>
      <button class="refresh" :disabled="!active || actionBusy" @click="refreshBoth">
        Обновить
      </button>
    </header>
    <div class="manager-panels">
      <section class="pane" aria-label="Локальные файлы">
        <header class="pane-title"><strong>Этот компьютер</strong><span>Локальные файлы</span></header>
        <nav class="path-bar">
          <button :disabled="!active || localBusy" @click="listLocal('')">Диски</button>
          <button :disabled="!active || localBusy" @click="listLocal(local?.parent??'')">↑</button>
          <div class="path" :title="local?.path||'Диски'">{{local?.path||"Этот компьютер"}}</div>
        </nav>
        <div class="file-list" role="list">
          <div v-if="localBusy" class="empty">Читаем папку…</div>
          <div v-else-if="!local?.entries.length" class="empty">Нет доступных файлов</div>
          <div v-for="entry in local?.entries??[]" :key="entry.path" class="file-entry"
            :class="{selected:leftSelected?.path===entry.path}" role="listitem"
            tabindex="0" @click="leftSelected=entry" @dblclick="openEntry('local',entry)"
            @keydown.enter="openEntry('local',entry)">
            <span class="file-icon">{{entry.dir?"📁":"📄"}}</span>
            <span class="filename" :title="entry.name">{{entry.name}}</span>
            <small>{{entry.dir?"":formatSize(entry.size)}}</small>
          </div>
        </div>
        <div v-if="local && local.total>local.entries.length" class="pagination">
          <button :disabled="!active || localBusy || local.offset===0"
            @click="listLocal(local.path,Math.max(0,local.offset-120))">← Ранее</button>
          <span>{{local.offset+1}}–{{local.offset+local.entries.length}} из {{local.total}}</span>
          <button :disabled="!active || localBusy || !local.truncated"
            @click="listLocal(local.path,local.offset+local.entries.length)">Далее →</button>
        </div>
        <footer class="pane-footer">
          <button :disabled="!active || actionBusy || !local?.path" @click="modify('local','mkdir')">+ Папка</button>
          <button :disabled="!active || actionBusy || !leftSelected" @click="modify('local','rename')">Переименовать</button>
          <button class="danger" :disabled="!active || actionBusy || !leftSelected" @click="modify('local','remove')">Удалить</button>
        </footer>
      </section>
      <div class="transfer-actions">
        <button class="arrow" title="Передать выбранный локальный файл в открытую удалённую папку"
          :disabled="!active || actionBusy || !localFile || !remote?.path"
          @click="copy('upload')">→</button>
        <button class="arrow" title="Скачать выбранный удалённый файл в открытую локальную папку"
          :disabled="!active || actionBusy || !remoteFile || !local?.path"
          @click="copy('download')">←</button>
      </div>
      <section class="pane" aria-label="Удалённые файлы">
        <header class="pane-title"><strong>Удалённый компьютер</strong><span>Файлы Host</span></header>
        <nav class="path-bar">
          <button :disabled="!active || remoteBusy" @click="listRemote('')">Диски</button>
          <button :disabled="!active || remoteBusy" @click="listRemote(remote?.parent??'')">↑</button>
          <div class="path" :title="remote?.path||'Диски'">{{remote?.path||"Удалённый компьютер"}}</div>
        </nav>
        <div class="file-list" role="list">
          <div v-if="remoteBusy" class="empty">Читаем удалённую папку…</div>
          <div v-else-if="!remote?.entries.length" class="empty">Нет доступных файлов</div>
          <div v-for="entry in remote?.entries??[]" :key="entry.path" class="file-entry"
            :class="{selected:rightSelected?.path===entry.path}" role="listitem"
            tabindex="0" @click="rightSelected=entry" @dblclick="openEntry('remote',entry)"
            @keydown.enter="openEntry('remote',entry)">
            <span class="file-icon">{{entry.dir?"📁":"📄"}}</span>
            <span class="filename" :title="entry.name">{{entry.name}}</span>
            <small>{{entry.dir?"":formatSize(entry.size)}}</small>
          </div>
        </div>
        <div v-if="remote && remote.total>remote.entries.length" class="pagination">
          <button :disabled="!active || remoteBusy || remote.offset===0"
            @click="listRemote(remote.path,Math.max(0,remote.offset-120))">← Ранее</button>
          <span>{{remote.offset+1}}–{{remote.offset+remote.entries.length}} из {{remote.total}}</span>
          <button :disabled="!active || remoteBusy || !remote.truncated"
            @click="listRemote(remote.path,remote.offset+remote.entries.length)">Далее →</button>
        </div>
        <footer class="pane-footer">
          <button :disabled="!active || actionBusy || !remote?.path" @click="modify('remote','mkdir')">+ Папка</button>
          <button :disabled="!active || actionBusy || !rightSelected" @click="modify('remote','rename')">Переименовать</button>
          <button class="danger" :disabled="!active || actionBusy || !rightSelected" @click="modify('remote','remove')">Удалить</button>
        </footer>
      </section>
    </div>
    <footer class="manager-status" role="status">
      <div>{{offline?"Защищённый сеанс завершён.":notice}}</div>
      <div v-if="transfer" class="transfer">{{transfer}}</div>
      <small>Двойной щелчок — открыть папку. Выберите файл и нажмите стрелку передачи. Перезаписи нет.</small>
    </footer>
  </div>
</template>

<style scoped>
.manager-shell{height:100vh;min-height:0;display:flex;flex-direction:column;background:#101522;color:#e5eaf7;font:13px/1.45 system-ui,sans-serif}
.manager-header{display:flex;align-items:center;justify-content:space-between;padding:15px 20px;gap:12px;border-bottom:1px solid #30394d;background:#171e2d}
.manager-header h1{font-size:19px;margin:0;font-weight:680}
.manager-header p{margin:2px 0 0;color:#a6b4d0}
.manager-shell button{border:1px solid #45516a;border-radius:6px;color:#ebefff;background:#29334a;padding:7px 10px;cursor:pointer;font:inherit}
.manager-shell button:hover:not(:disabled){background:#394967}
.manager-shell button:disabled{opacity:.42;cursor:default}
.manager-panels{display:flex;gap:10px;padding:12px;flex:1;min-height:0}
.pane{display:flex;flex-direction:column;min-width:0;flex:1;border:1px solid #334058;border-radius:10px;overflow:hidden;background:#1a2131}
.pane-title{display:flex;align-items:baseline;gap:9px;padding:12px;background:#232d42;border-bottom:1px solid #354057}
.pane-title span{color:#9ba9c3;font-size:11px}
.path-bar{display:flex;align-items:center;gap:5px;padding:7px;border-bottom:1px solid #354057}
.path-bar button{padding:5px 8px;flex:none}
.path{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0;color:#c5d5f8;padding:0 6px}
.file-list{flex:1;min-height:0;overflow:auto;padding:5px}
.file-entry{display:flex;align-items:center;gap:6px;border-radius:5px;padding:6px 8px;cursor:pointer;outline:none}
.file-entry:hover,.file-entry:focus{background:#2b3750}
.file-entry.selected{background:#314b76;box-shadow:inset 0 0 0 1px #567ab1}
.file-icon{width:21px;flex-shrink:0}
.filename{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;flex:1}
.file-entry small{color:#aab8d2;white-space:nowrap}
.empty{padding:22px;text-align:center;color:#8e9bb4}
.pagination{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:5px 10px;border-top:1px solid #354057;font-size:11px;color:#aab8d2}
.pagination button{padding:4px 8px;font-size:11px}
.pane-footer{display:flex;gap:6px;flex-wrap:wrap;padding:9px;border-top:1px solid #354057}
.pane-footer button{font-size:11px}
.pane-footer .danger{color:#ffd2d4;border-color:#745060}
.transfer-actions{display:flex;flex-direction:column;justify-content:center;gap:12px;flex-shrink:0}
.transfer-actions .arrow{font-size:26px;font-weight:700;width:45px;padding:6px 0;background:#334968;color:#e3efff}
.manager-status{border-top:1px solid #30394d;padding:10px 20px;display:grid;gap:3px;background:#171e2d;color:#ced7e8}
.manager-status .transfer{color:#a5e5c4}
.manager-status small{color:#8e9cb9}
@media(max-width:850px){.manager-panels{flex-direction:column}.transfer-actions{flex-direction:row}.pane{min-height:180px}}
</style>
