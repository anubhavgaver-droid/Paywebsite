(function(){
var R=document.documentElement,dark=matchMedia('(prefers-color-scheme: dark)');
function get(k){try{return localStorage.getItem(k)}catch(e){return null}}
function set(k,v){try{localStorage.setItem(k,v)}catch(e){}}
var theme=get('pv-theme')||'system';
function apply(){R.dataset.theme=theme==='system'?(dark.matches?'dark':'light'):theme}
function accent(c){if(!/^#[0-9a-f]{6}$/i.test(c||''))return;var n=parseInt(c.slice(1),16);R.style.setProperty('--ac',c);
 R.style.setProperty('--on',((n>>16)*299+(n>>8&255)*587+(n&255)*114)/1000>150?'#000':'#fff');set('pv-accent',c)}
apply();accent(get('pv-accent'));dark.addEventListener('change',apply);
function el(t,text,p){var e=document.createElement(t);if(text)e.textContent=text;if(p)p.appendChild(e);return e}
document.addEventListener('DOMContentLoaded',function(){
 var h=el('header');document.body.prepend(h);
 var logo=el('a','',h);logo.className='logo';logo.href='/';logo.textContent='Pay';el('span','Verify',logo);
 var t=el('button','◐',h);t.setAttribute('aria-label','Switch light or dark');
 var cta=el('a','Log in',h);cta.className='btn';cta.href='/login';
 var d=el('button','☰',h);d.setAttribute('aria-label','Menu');d.setAttribute('aria-expanded','false');
 var m=el('div','',document.body);m.id='menu';m.hidden=true;
 var prof=el('div','',m);
 el('b','Theme',m);var row=el('div','',m);row.className='row';var btns={};
 function mark(){for(var k in btns)btns[k].className=k===theme?'':'alt'}
 function pick(v){theme=v;set('pv-theme',v);apply();mark()}
 [['light','Light'],['dark','Dark'],['system','System']].forEach(function(o){var b=btns[o[0]]=el('button',o[1],row);b.onclick=function(){pick(o[0])}});mark();
 t.onclick=function(){pick(R.dataset.theme==='dark'?'light':'dark')};
 el('b','Colour',m);var sw=el('div','',m);sw.className='sw';
 ['#0a8f55','#2563eb','#7c3aed','#db2777','#ea580c'].forEach(function(c){var b=el('button','',sw);b.style.background=c;b.setAttribute('aria-label','Colour '+c);b.onclick=function(){accent(c)}});
 var ci=el('input','',sw);ci.type='color';ci.value=get('pv-accent')||'#0a8f55';ci.setAttribute('aria-label','Custom colour');ci.oninput=function(){accent(ci.value)};
 function link(text,href){var a=el('a',text,m);a.href=href;a.onclick=function(){show(false)}}
 function show(v){m.hidden=!v;d.setAttribute('aria-expanded',v)}
 d.onclick=function(e){e.stopPropagation();show(m.hidden)};
 m.onclick=function(e){e.stopPropagation()};document.addEventListener('click',function(){show(false)});
 document.querySelectorAll('.base').forEach(function(s){s.textContent=location.origin});
 document.querySelectorAll('main pre:not(.term):not([id])').forEach(function(p){var t=p.textContent,b=el('button','Copy',p);b.onclick=function(){navigator.clipboard.writeText(t).then(function(){b.textContent='Copied'})}});
 document.addEventListener('keydown',function(e){if(e.key==='Escape')show(false)});
 document.querySelectorAll('footer').forEach(function(x){x.remove()});
 var f=el('footer','',document.body);
 if(location.pathname!=='/privacy'){var pb=el('a','Privacy & data',f);pb.className='btn alt';pb.href='/privacy'}
 var by=el('p','',f);by.className='by';by.appendChild(document.createTextNode('Made by '));
 var tg=el('a','@KCXRY',by);tg.href='https://t.me/KCXRY';tg.target='_blank';tg.rel='noopener';
 fetch('/api/me').then(function(r){return r.ok?r.json():null}).then(function(u){
  if(!u){link('Log in','/login');link('Create account','/signup');link('Overview','/#overview');link('API docs','/#docs');link('Privacy','/privacy');return}
  cta.textContent='Connect Gmail';cta.href='/dashboard#gmail';el('b','My profile',prof);var dl=el('dl','',prof);
  [['Name',u.name||'Not set'],['Email',u.email],['Gmail',u.gmail||'Not connected'],['API key',u.key_prefix?u.key_prefix+'…':'Not created'],['Payments verified',String(u.verified)],['Member since',new Date(u.created*1000).toLocaleDateString()]].forEach(function(x){el('dt',x[0],dl);el('dd',x[1],dl)});
  link('Connect Gmail','/dashboard#gmail');link('API key','/dashboard#key');link('Test console','/dashboard#test');link('Change password','/dashboard#password');link('API docs','/#docs');link('Log out','/logout');
 }).catch(function(){});
});
})();
