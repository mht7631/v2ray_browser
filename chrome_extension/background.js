// language: JavaScript, file: background.js, target: Chrome Manifest V3
const NATIVE_HOST = "com.v2ray.browser";
const DEFAULT_BYPASS = ["<local>", "localhost", "127.0.0.1", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "169.254.0.0/16", "*.ir"];

function nativeRequest(message) {
  return new Promise((resolve, reject) => {
    let port;
    try { port = chrome.runtime.connectNative(NATIVE_HOST); }
    catch (e) { reject(new Error(`Native Host نصب یا ثبت نشده است: ${e.message}`)); return; }
    let settled = false;
    const finish = (fn, value) => { if (settled) return; settled = true; try { port.disconnect(); } catch (_) {} fn(value); };
    port.onMessage.addListener(response => finish(resolve, response));
    port.onDisconnect.addListener(() => {
      const reason = chrome.runtime.lastError?.message || "Native Host ارتباط را بست.";
      finish(reject, new Error(reason));
    });
    try { port.postMessage(message); } catch (e) { finish(reject, e); }
    setTimeout(() => finish(reject, new Error("مهلت پاسخ Native Host تمام شد.")), 25000);
  });
}
function getProxySettings() { return new Promise((resolve,reject)=>chrome.proxy.settings.get({incognito:false},v=>chrome.runtime.lastError?reject(new Error(chrome.runtime.lastError.message)):resolve(v||{}))); }
function setProxySettings(value) { return new Promise((resolve,reject)=>chrome.proxy.settings.set({value,scope:"regular"},()=>chrome.runtime.lastError?reject(new Error(chrome.runtime.lastError.message)):resolve())); }
async function badge(on,error=false){await chrome.action.setBadgeText({text:error?"ERR":on?"ON":""});if(error)await chrome.action.setBadgeBackgroundColor({color:"#dc2626"});else if(on)await chrome.action.setBadgeBackgroundColor({color:"#16a34a"});}
async function applyProxy(bypassIr=true){
  const saved=await chrome.storage.local.get("previousProxySettings");
  if(!saved.previousProxySettings){const old=await getProxySettings();await chrome.storage.local.set({previousProxySettings:{value:old.value||{mode:"system"}}});}
  const bypass=bypassIr?DEFAULT_BYPASS:DEFAULT_BYPASS.filter(x=>x!=="*.ir");
  await setProxySettings({mode:"fixed_servers",rules:{singleProxy:{scheme:"socks5",host:"127.0.0.1",port:10809},bypassList:bypass}});
}
async function restoreProxy(){const s=await chrome.storage.local.get("previousProxySettings");if(s.previousProxySettings?.value)await setProxySettings(s.previousProxySettings.value);await chrome.storage.local.remove("previousProxySettings");}
async function disconnect(){try{await nativeRequest({action:"DISCONNECT"});}catch(_){};try{await restoreProxy();}finally{await chrome.storage.local.set({isConnected:false,activeProfileId:null,lastStatus:null,securityWarning:""});await badge(false);}return {ok:true};}
async function connect(profile,settings={}){
  if(!profile?.uri)throw new Error("پروفایل یا لینک کانفیگ معتبر نیست.");
  const r=await nativeRequest({action:"CONNECT",uri:profile.uri});if(!r?.ok)throw new Error(r?.error||"اتصال Xray ناموفق بود.");
  try{await applyProxy(settings.bypassIr!==false);}catch(e){try{await nativeRequest({action:"DISCONNECT"});}catch(_){};throw new Error(`Xray آماده شد اما تنظیم پراکسی Chrome ناموفق بود: ${e.message}`);}
  await chrome.storage.local.set({isConnected:true,activeProfileId:profile.id,lastStatus:r,securityWarning:r.warning||""});await badge(true);return r;
}
async function reconcile(){const r=await nativeRequest({action:"GET_STATUS"});if(r.ok&&r.running){const s=await chrome.storage.local.get("settings");await applyProxy(s.settings?.bypassIr!==false);await chrome.storage.local.set({isConnected:true,lastStatus:r});await badge(true);return true;}await restoreProxy().catch(()=>{});await chrome.storage.local.set({isConnected:false,activeProfileId:null,lastStatus:null,securityWarning:""});await badge(false);return false;}
chrome.runtime.onInstalled.addListener(async()=>{const s=await chrome.storage.local.get(["profiles","settings"]);await chrome.storage.local.set({profiles:s.profiles||[],settings:s.settings||{bypassIr:true},isConnected:false});try{await reconcile();}catch(_){await badge(false,true);}});
chrome.runtime.onStartup.addListener(()=>reconcile().catch(()=>badge(false,true)));
chrome.runtime.onMessage.addListener((m,_sender,sendResponse)=>{(async()=>{try{
  if(m.action==="CONNECT")sendResponse({ok:true,data:await connect(m.profile,m.settings||{})});
  else if(m.action==="DISCONNECT")sendResponse(await disconnect());
  else if(m.action==="PING")sendResponse(await nativeRequest({action:"PING",uri:m.uri}));
  else if(m.action==="GET_STATUS"){const connected=await reconcile();const s=await chrome.storage.local.get(["lastStatus","activeProfileId"]);sendResponse({ok:true,connected,data:s.lastStatus||null,activeProfileId:s.activeProfileId||null});}
  else if(m.action==="UPDATE_BYPASS"){const s=await chrome.storage.local.get("isConnected");if(s.isConnected)await applyProxy(m.bypassIr!==false);sendResponse({ok:true});}
  else sendResponse({ok:false,error:"عملیات ناشناخته"});
}catch(e){await badge(false,true);sendResponse({ok:false,error:e.message||String(e)});}})();return true;});
