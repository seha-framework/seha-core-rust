(function(){
var d=document.documentElement,K='seha-theme';
try{var s=localStorage.getItem(K);if(s==='light'||s==='dark')d.setAttribute('data-theme',s)}catch(_){}
document.addEventListener('DOMContentLoaded',function(){
var T=JSON.parse(document.getElementById('seha-t').textContent),$=function(id){return document.getElementById(id)};
var tb=$('theme');
function dark(){var a=d.getAttribute('data-theme');return a?a==='dark':matchMedia('(prefers-color-scheme: dark)').matches}
function label(){var l=dark()?T.day:T.night;tb.dataset.mode=dark()?'dark':'light';tb.setAttribute('aria-label',l);tb.title=l}
tb.addEventListener('click',function(){var v=dark()?'light':'dark';d.setAttribute('data-theme',v);try{localStorage.setItem(K,v)}catch(_){}label()});
label();
var dlg=$('auth');if(!dlg)return;
var S=null,timer=null,mode='login',forms={login:$('f-login'),signup:$('f-signup')},msg=$('msg');
function say(text,kind){msg.className='msg'+(kind?' '+kind:'');msg.textContent='';if(!text)return;msg.append(text)}
function err(j,status){var e=j&&j.error;if(!e){say(T.network,'err');return}
if(e.fields&&e.fields.some(function(f){return f.rule==='password_policy'})){say(T.policy,'err');return}
msg.className='msg err';msg.textContent=e.message+' ';var c=document.createElement('code');c.textContent=e.code;msg.append(c)}
function tab(m){mode=m;['login','signup'].forEach(function(k){var b=$('t-'+k);if(b)b.setAttribute('aria-selected',String(k===m));if(forms[k])forms[k].hidden=k!==m});say('')}
function open(m){tab(forms[m]?m:'login');dlg.showModal();var f=forms[mode];if(f)f.querySelector('input').focus()}
[].forEach.call(document.querySelectorAll('[data-open]'),function(b){b.addEventListener('click',function(){open(b.getAttribute('data-open'))})});
['login','signup'].forEach(function(k){var b=$('t-'+k);if(b)b.addEventListener('click',function(){tab(k)})});
$('close').addEventListener('click',function(){dlg.close()});
async function call(path,body,token){var h={'Content-Type':'application/json'};if(token)h.Authorization='Bearer '+token;
var r=await fetch(path,{method:'POST',headers:h,body:JSON.stringify(body),credentials:'omit',cache:'no-store'});
var j=null;try{j=await r.json()}catch(_){}return{r:r,j:j}}
function claims(tok){try{var p=tok.split('.')[2].replace(/-/g,'+').replace(/_/g,'/');var b=atob(p+'==='.slice((p.length+3)%4));
return JSON.parse(new TextDecoder().decode(Uint8Array.from(b.slice(0,b.length-64),function(c){return c.charCodeAt(0)})))}catch(_){return{}}}
function render(){document.body.classList.toggle('in',!!S);if(timer){clearInterval(timer);timer=null}if(!S)return;
$('who').textContent=S.email;var c=claims(S.access);$('s-sub').textContent=c.sub||'—';$('s-scopes').textContent=(c.scp&&c.scp.length?c.scp.join(' '):'—');
function tick(){var left=Math.max(0,Math.round((S.exp-Date.now())/1000));$('s-exp').textContent=Math.floor(left/60)+' min '+('0'+left%60).slice(-2)+' s';if(!left){S=null;render()}}
tick();timer=setInterval(tick,1000)}
forms.login&&forms.login.addEventListener('submit',async function(ev){ev.preventDefault();var f=ev.target,b=f.querySelector('button');b.disabled=true;say(T.wait);
try{var x=await call('/v1/auth/login',{email:f.email.value,password:f.password.value,transport:'body'});
if(x.r.ok){var dt=x.j.data;S={email:f.email.value.toLowerCase(),access:dt.access_token,refresh:dt.refresh_token,exp:Date.now()+dt.expires_in*1000};f.password.value='';dlg.close();render()}else err(x.j,x.r.status)}
catch(_){say(T.network,'err')}b.disabled=false});
forms.signup&&forms.signup.addEventListener('submit',async function(ev){ev.preventDefault();var f=ev.target,b=f.querySelector('button');b.disabled=true;say(T.wait);
try{var x=await call('/v1/auth/register',{email:f.email.value,password:f.password.value});
if(x.r.ok){var em=f.email.value;f.reset();tab('login');forms.login.email.value=em;forms.login.password.focus();say(T.accepted,'ok')}else err(x.j,x.r.status)}
catch(_){say(T.network,'err')}b.disabled=false});
$('logout').addEventListener('click',async function(){if(!S)return;var s=S;S=null;render();try{await call('/v1/auth/logout',{refresh_token:s.refresh},s.access)}catch(_){}});
})})();