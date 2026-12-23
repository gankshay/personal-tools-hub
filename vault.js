'use strict';
const url='https://api.github.com/repos/gankshay/personal-vault', table='/contents/vault.json';
const $=id=>document.getElementById(id), say=t=>$('msg').textContent=t;
const gate=$('gate'),panel=$('panel'),editor=$('editor'),list=$('list');
const enc=new TextEncoder(), random=n=>crypto.getRandomValues(new Uint8Array(n));
const base=a=>Array.from(a,x=>String.fromCharCode(x)).join('');
const pack=a=>btoa(base(a)), unpack=s=>Uint8Array.from(atob(s),x=>x.charCodeAt(0));
let token,key,salt,rev=0,items=[],index,busy=false,timer;
async function lock(){
 if(trusted){
 try{await deviceStore('delete');tabs?.postMessage('lock')}catch{say('无法取消信任，请清除此站点数据。');return}
 }
 location.replace(location.pathname)
}
$('lock').onclick=lock;
function touch(){clearTimeout(timer);timer=setTimeout(()=>{if(trusted){if(!cover.open)cover.showModal()}else lock()},300000)}
for(const event of ['pointerdown','keydown'])document.addEventListener(event,touch);
window.onpageshow=e=>{if(e.persisted)lock()};
async function request(path,method='GET',data){
 const headers={Authorization:'Bearer '+token,Accept:'application/vnd.github+json'};
 if(data)headers['Content-Type']='application/json';
 const r=await fetch(url+path,{method,headers,body:JSON.stringify(data),cache:'no-store',credentials:'omit',redirect:'error',signal:AbortSignal.timeout(15000)});
 if(r.status===404 && path===table && !rev && method==='GET')return null;
 if([409,422].includes(r.status))throw Error('其他设备已更新或提交被拒绝，请重新解锁后再编辑。');
 if(!r.ok)throw Error('GitHub 请求失败（'+r.status+'），请检查私有仓库、令牌权限和有效期。');
 return r.json();
}
async function checkRepo(){
 const repo=await request('');
 if(repo.private!==true || repo.full_name.toLowerCase()!=='gankshay/personal-vault')throw Error('仅允许连接指定的私有仓库。');
}
async function loadVault(){
 await checkRepo();
 const file=await request(table);
 if(!file)return null;
 if(file.type!=='file'||file.encoding!=='base64'||!file.content)throw Error('文件无法读取，请检查大小或格式。');
 const row=JSON.parse(new TextDecoder().decode(unpack(file.content)));
 if(row.version!==1)throw Error('无法识别密码本版本。');
 return {...row,rev:file.sha};
}
async function run(fn){
 if(busy)return;
 busy=true;say('正在同步…');
 document.querySelectorAll('form input,form button').forEach(x=>x.disabled=true);
 try{say(await fn()||'已同步')}catch(e){say(e.constructor===Error?e.message:'同步未确认，请检查网络并重新解锁。')}
 finally{busy=false;document.querySelectorAll('form input,form button').forEach(x=>x.disabled=false)}
}

async function save(next){
 const iv=random(12);
 const box=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,enc.encode(JSON.stringify(next)));
 const content=enc.encode(JSON.stringify({version:1,salt:pack(salt),iv:pack(iv),box:pack(new Uint8Array(box))}));
 if(content.length>1000000)throw Error('密码本超过 1 MB，未提交。');
 await checkRepo();
 const result=await request(table,'PUT',{message:'Update encrypted vault',content:pack(content),...(rev?{sha:rev}:{})});
 rev=result.content.sha;items=next;if(gate.hidden)show();
}
async function read(row){
 try{
 const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:unpack(row.iv)},key,unpack(row.box));
 items=JSON.parse(new TextDecoder().decode(plain));rev=row.rev;
 }catch{throw Error('主密码不正确或数据损坏，未覆盖云端记录。')}
}
const deviceId='personal-vault.device.v1';
let device;
try{device=localStorage.getItem(deviceId)}catch{}
$('connect').hidden=!!device;
$('pass').required=!device;
$('forget').hidden=!device;
$('forget').onclick=()=>{
 try{localStorage.removeItem(deviceId);lock()}catch{say('请在浏览器中清除此站点数据。')}
};
async function derive(password,s){
 const material=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveKey']);
 return crypto.subtle.deriveKey({name:'PBKDF2',salt:s,iterations:600000,hash:'SHA-256'},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function rememberToken(password){
 const s=random(16),iv=random(12);
 const box=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(deviceId)},await derive(password,s),enc.encode(token));
 localStorage.setItem(deviceId,JSON.stringify([pack(s),pack(iv),pack(new Uint8Array(box))]));
}
async function recover(password){
 try{
 const [s,iv,box]=JSON.parse(device).map(unpack);
 return new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:enc.encode(deviceId)},await derive(password,s),box));
 }catch{throw Error('主密码不正确或设备数据损坏，可忘记此设备后重新输入令牌。')}
}
$('change').onclick=()=>{if(gate.reportValidity())unlock(true)};
gate.onsubmit=e=>{e.preventDefault();unlock(false)};
function unlock(change){
 run(async()=>{
 const password=$('master').value,next=$('newpw').value;
 if(change && (Array.from(next).length<10||next!==$('repeat').value||next===password))throw Error('请两次输入相同的新密码，至少 10 位且与原密码不同。');
 if(!change && (next||$('repeat').value))throw Error('修改密码请点击下方「验证并更换主密码」。');
 rev=0;
 token=device?await recover(password):$('pass').value.trim();
 if(!token.startsWith('github_pat_'))throw Error('请使用 GitHub 精细授权令牌。');
 if(password===token||next===token)throw Error('主密码不能与令牌相同。');
 const row=await loadVault();
 if(!row && (change||device||!confirm('首次创建，请确认已单独记好主密码。')))throw Error('未创建新密码本，请检查仓库。');
 salt=row?unpack(row.salt):random(16);
 key=await derive(password,salt);
 if(row)await read(row);else await save([]);
 if(change){
 if(!confirm('确认用新主密码重新加密全部记录？请先记好新密码。'))throw Error('已取消修改。');
 salt=random(16);key=await derive(next,salt);
 await save(items);
 }
 let warning='';
 if($('trust').checked){
 try{await trustBrowser();localStorage.removeItem(deviceId)}catch{warning='已同步，但未能保存信任设置。'}
 }else if(device&&change||!device&&$('remember').checked){
 try{await rememberToken(change?next:password)}catch{warning='已同步，但浏览器未能保存新令牌。下次请重新输入令牌。'}
 }
 gate.reset();gate.hidden=true;$('lock').hidden=false;touch();show();
 return warning || (trusted?'已信任此浏览器，下次自动解锁':change?'主密码已更换':'已同步');
 });
}
function show(){editor.reset();editor.hidden=true;panel.hidden=false;render()}
function edit(i){
 if(busy)return;
 index=i;panel.hidden=true;editor.hidden=false;say('');
 fields.forEach((f,j)=>$(f).value=items[i]?.[j]??'');
 $('platform').focus();
}
const fields=['platform','account','secret','rule'];
$('add').onclick=()=>edit(items.length);
$('cancel').onclick=show;
editor.onsubmit=e=>{
 e.preventDefault();
 const next=items.slice();next[index]=fields.map(f=>$(f).value);
 run(()=>save(next));
};
function node(parent,type,text='',fn){
 const el=document.createElement(type);el.textContent=text;
 if(fn)el.onclick=fn;parent.append(el);return el;
}
async function copy(value){
 try{await navigator.clipboard.writeText(value);say('已复制，请注意系统剪贴板历史。')}
 catch{say('浏览器未允许复制，请手动复制。')}
}
function render(){
 list.replaceChildren();
 const q=$('search').value.trim().toLowerCase();
 items.forEach(([site,user,pwd,rule],i)=>{
 if(![site,user].some(v=>v.toLowerCase().includes(q)))return;
 const card=node(list,'article');
 const line=()=>{const el=node(card,'div');el.className='row';return el};
 const top=line();node(top,'strong',site);
 node(top,'button','编辑',()=>edit(i));
 node(top,'button','删除',()=>{if(!busy&&confirm('删除 '+site+' 的这条记录？'))run(()=>save(items.filter((_,j)=>j!==i)))});
 const a=line();node(a,'span',user);node(a,'button','复制账号',()=>copy(user));
 const p=line(),mask=node(p,'span','••••••••');
 const toggle=node(p,'button','显示',()=>{
 const reveal=toggle.textContent==='显示';mask.textContent=reveal?pwd:'••••••••';toggle.textContent=reveal?'隐藏':'显示';
 });
 node(p,'button','复制密码',()=>copy(pwd));
 if(rule)node(card,'p','格式要求　'+rule);
 });
 if(!list.childElementCount)node(list,'p',items.length?'没有匹配的记录':'还没有记录，点击「新增」开始。');
}
$('search').oninput=render;
async function refresh(){
 if(busy||panel.hidden||document.hidden)return;
 run(async()=>{
 const row=await loadVault();
 if(!row||!row.rev)throw Error('云端版本异常，请重新解锁。');
 if(row.rev!==rev){await read(row);render()}
 });
}
setInterval(refresh,60000);
document.addEventListener('visibilitychange',()=>{if(document.hidden)list.replaceChildren();else if(!panel.hidden){render();refresh()}});

let trusted=false;
function deviceStore(action,value){
 return new Promise((resolve,reject)=>{
 const dbReq=indexedDB.open('tools-vault-trust',1);
 dbReq.onupgradeneeded=()=>dbReq.result.createObjectStore('devices');
 dbReq.onerror=()=>reject(dbReq.error);
 dbReq.onsuccess=()=>{
 const db=dbReq.result,tx=db.transaction('devices',action==='get'?'readonly':'readwrite');
 const store=tx.objectStore('devices');
 const op=action==='put'?store.put(value,deviceId):store[action](deviceId);
 tx.oncomplete=()=>{db.close();resolve(op.result)};
 tx.onabort=()=>{db.close();reject(tx.error)};
 };
 });
}
async function trustBrowser(){
 const wrap=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 const iv=random(12);
 const box=await crypto.subtle.encrypt({name:'AES-GCM',iv},wrap,enc.encode(token));
 await deviceStore('put',{wrap,iv,box,key,salt});
 trusted=true;
 $('lock').textContent='取消信任并上锁';
}
$('trust').onchange=()=>{
 $('risk').hidden=!$('trust').checked;
 if($('trust').checked)$('remember').checked=false;
};
$('remember').onchange=()=>{if($('remember').checked){$('trust').checked=false;$('risk').hidden=true}};
const cover=document.createElement('dialog');
const resume=node(cover,'button','继续使用密码本',()=>{cover.close();touch()});
node(cover,'button','取消信任并上锁',lock);
document.body.append(cover);
cover.oncancel=e=>e.preventDefault();
async function start(){
 if(window.top!==window.self){gate.hidden=true;say('请在独立页面打开密码本。');return}
 gate.hidden=true;
 let saved;
 try{saved=await deviceStore('get')}catch{}
 if(!saved){gate.hidden=false;return}
 trusted=true;
 $('lock').hidden=false;$('lock').textContent='取消信任并上锁';
 await run(async()=>{
 token=new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:saved.iv},saved.wrap,saved.box));
 const row=await loadVault();
 if(!row||row.salt!==pack(saved.salt))throw Error('密码本已变更，请取消信任后用当前主密码解锁。');
 key=saved.key;salt=saved.salt;await read(row);show();touch();
 return '已自动解锁 · 仅信任此浏览器';
 });
}
start();
const tabs=typeof BroadcastChannel==='function'?new BroadcastChannel('vault-lock-v1'):null;
if(tabs)tabs.onmessage=()=>location.reload();

