const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"']/g,c=>`&#${c.charCodeAt(0)};`);
let links=[],current=null;
async function api(path,data){
  const opt=data instanceof FormData?{method:'POST',body:data}:data&&{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)};
  const r=await fetch(path,opt||{});const j=await r.json().catch(()=>({error:'Request failed. Check the server terminal and file size (1 MB max).'}));
  if(!r.ok)throw new Error(j.error);return j;
}
const run=fn=>async()=>{$('error').textContent='';try{await fn()}catch(e){$('error').textContent=e.message}};
const linkHtml=u=>`<p><b>${esc(u.verdict)}</b>: ${esc(u.url)}<br>${esc(u.reasons.join('; '))}</p>`;
function show(r){
  current=r.id;const list=a=>a.join('')||'<p>None found.</p>';
  $('result').className='panel '+r.label;
  $('result').innerHTML=`<p class="verdict">${r.label==='Safe'?'✅':r.label==='Phishing'?'⛔':'⚠️'} ${r.label}</p>
  <b>Risk score ${r.score}/100</b><div class="bar" role="progressbar" aria-valuenow="${r.score}" aria-valuemin="0" aria-valuemax="100"><i style="width:${r.score}%"></i></div>
  <h3>Why this score</h3><p>Model: ${r.ml_probability}% phishing likelihood (+${r.model_points}). Total is capped at 100; a secret request with a dangerous link scores at least 80.</p>
  ${list(r.indicators.map(h=>`<p><b>+${h.points} ${esc(h.name)}</b><br>${esc(h.detail)}</p>`))}
  <h3>Suspicious sentences</h3>${list(r.sentences.map(s=>`<mark>${esc(s.text)}<br><small>${esc(s.reasons.join(', '))}</small></mark>`))}
  <p>Keywords: ${esc(r.keywords.join(', ')||'none')}</p><h3>Links</h3>${list(r.urls.map(linkHtml))}
  <h3>What to do</h3><ul>${r.advice.map(a=>`<li>${esc(a)}</li>`).join('')}</ul><a href="/api/report/${r.id}">⬇ Download report</a>`;
}
async function dash(){
  const d=await api('/api/dashboard');
  $('stats').innerHTML=[['Analyzed',d.total,''],...Object.entries(d.counts).map(([k,v])=>[k,v,k])].map(([n,v,c])=>`<div class="${c}">${n}<b>${v}</b></div>`).join('');
  $('history').innerHTML=d.history.map(h=>`<button class="${h.label}" data-id="${h.id}">${h.label} ${h.score} · ${esc(h.subject||'(no subject)')} <small>${h.created}</small></button>`).join('')||'<p>Analyze an email to start your history.</p>';
}
$('history').onclick=async e=>{const b=e.target.closest('button');if(b){show(await api('/api/scan/'+b.dataset.id));$('result').scrollIntoView({behavior:'smooth'})}};
$('analyze').onclick=run(async()=>{const b=$('analyze');b.disabled=true;b.textContent='Analyzing…';
  try{show(await api('/api/analyze',{sender:$('sender').value,subject:$('subject').value,body:$('body').value,links}));await dash()}
  finally{b.disabled=false;b.textContent='🔍 Analyze email'}});
$('file').onchange=run(async()=>{const f=new FormData();f.append('file',$('file').files[0]);const d=await api('/api/upload',f);
  for(const k of ['sender','subject','body'])$(k).value=d[k];links=d.links});
$('clear').onclick=()=>{for(const k of ['sender','subject','body','file'])$(k).value='';links=[];current=null;$('error').textContent='';$('result').className='panel';$('result').innerHTML='<p>Your result will appear here.</p>'};
$('checkurl').onclick=run(async()=>{$('urlout').innerHTML=linkHtml(await api('/api/url',{url:$('url').value}))});
$('send').onclick=run(async()=>{const m=$('msg').value.trim();if(!m)return;const d=await api('/api/chat',{message:m,id:current});
  $('log').insertAdjacentHTML('beforeend',`<p><b>You:</b> ${esc(m)}<br><b>Bot:</b> ${esc(d.reply)}</p>`);$('msg').value='';$('log').scrollTop=1e6});
$('msg').onkeydown=e=>{if(e.key==='Enter')$('send').click()};
dash();
