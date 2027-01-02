'use strict';
(() => {
const $=id=>document.getElementById(id), root=document.documentElement;
const el=(name,text,cls)=>{const n=document.createElement(name);n.textContent=text;if(cls)n.className=cls;return n};
const fmt=n=>Number(n).toLocaleString('en-US');
$('theme').onclick=()=>{
  root.dataset.theme=root.dataset.theme==='light'?'dark':'light';
  localStorage.setItem('ps-theme',root.dataset.theme);
};
function menu(open){
 document.body.classList.toggle('open',open);
 $('collapse').setAttribute('aria-expanded',String(open));
}
$('collapse').onclick=()=>menu(!document.body.classList.contains('open'));
document.addEventListener('click',e=>{if(!e.target.closest('#collapse'))menu(false)});
document.addEventListener('keydown',e=>{if(e.key==='Escape')menu(false)});
if(!$('flow-data'))return;
const flows=JSON.parse($('flow-data').textContent);
for(const f of flows){
 f.app=f.identity?.label||f.services.join(', ')||f.application;
 f.label=f.prediction?.label||'—';
 f.host=f.identity?.hostname||f.domains.join(', ');
}
const apps=Object.entries(JSON.parse($('app-data').textContent)).sort((a,b)=>b[1]-a[1]);
const total=apps.reduce((a,b)=>a+b[1],0);
// Summaries use the loaded report only. Estimates stay labeled as such.
const quantity=(n,singular,plural=singular+'s')=>fmt(n)+' '+(n===1?singular:plural);
const predicted=flows.filter(f=>f.prediction);
const flagged=predicted.filter(f=>f.label!=='Benign');
const likely=flagged.filter(f=>f.prediction.triage?.startsWith('Review'));
const short=predicted.filter(f=>f.prediction.triage==='Insufficient observation');
const ordinary=predicted.length-flagged.length;
const summary=()=>{
 if(!predicted.length)return 'No eligible TCP or UDP flows to classify. Tunnel matches are excluded.';
 if(short.length===predicted.length)return 'There wasn’t enough traffic to judge these flows reliably.';
 if(likely.length)return quantity(likely.length,'flow')+' met the threshold for review. Open a row to check the evidence.';
 if(!flagged.length)return 'The model labeled all '+quantity(ordinary,'flow')+' benign.';
 if(flagged.every(f=>f.prediction.triage==='Insufficient observation'))return 'The flagged flows had too little traffic for a reliable assessment.';
 const labels=[...new Set(flagged.map(f=>f.label))];
 const target=labels.length===1?'possible '+labels[0]:'possible threats';
 if(labels[0]==='DoS'&&labels.length===1)return quantity(flagged.length,'flow')+' resembled denial-of-service traffic. The evidence was weak.';
 return 'The model flagged '+quantity(flagged.length,'flow')+' as '+target+'. The evidence was weak.';
};
const verdict=summary();
$('verdict').textContent=verdict;
$('lead').textContent=verdict;
const headline=()=>{
 if(!total)return 'No supported packets in this capture';
 if(!apps.length||apps[0][1]===apps[1]?.[1])return quantity(flows.length,'flow')+' across '+quantity(total,'parsed packet');
 const [name,n]=apps[0];
 const ratio=n*100/total;
 const pct=ratio<1?'Less than 1%':ratio>99&&n!==total?'Over 99%':Math.round(ratio)+'%';
 if(n===total)return quantity(n,'parsed packet')+' labeled '+name;
 if(!name.includes('(') && flows.some(f=>f.services?.includes(name)))return 'Packet Analyzer linked '+pct.toLowerCase()+' of packets to '+name;
 return pct+' of parsed packets were labeled '+name;
};
let medians;
function comparison(f){
 if(!medians){
  medians={};
  for(const key of ['bytes','packets','duration_seconds']){
   const v=flows.map(row=>row[key]).sort((a,b)=>a-b);
   medians[key]=(v[Math.floor((v.length-1)/2)]+v[Math.floor(v.length/2)])/2;
  }
 }
 const m=medians;
 const sec=n=>n<1?fmt(n*1000)+' ms':fmt(n)+' s';
 const section=el('section','','comparison');
 section.append(el('h3','How this flow compares'),el('small','Compared with the median across this file. These differences alone don’t explain the model’s decision.'));
 const table=el('table',''),head=el('tr','');
 for(const name of ['','This flow','File median'])head.append(el('th',name));
 table.append(head);
 for(const [label,key,format] of [['Packets','packets',fmt],['Bytes','bytes',fmt],['Duration','duration_seconds',sec]]){
  const row=el('tr','');
  row.append(el('th',label),el('td',format(f[key])),el('td',format(m[key])));table.append(row);
 }
 section.append(table);return section;
}
const colors=['var(--accent)','var(--rust)','var(--muted)'];
let appFilter='';
for(const [label,n] of apps){
 const item=el('button','','app-row');
 const bar=el('span','','meter');
 const fill=el('span','');
 fill.style.width=(100*n/apps[0][1])+'%';
 bar.append(fill);
 item.append(el('span',label),bar,el('b',fmt(n)));
 item.title='Show '+label+' flows · '+(n*100/total).toFixed(1)+'% of parsed packets';
 item.onclick=()=>{
  clearFilters();
  appFilter=label;refresh();
  document.querySelector('.tablepanel').scrollIntoView({block:'start'});
 };
 $('apps').append(item);
}
if(!total)$('apps').textContent='No packets to identify.';
document.querySelectorAll('.summary dd').forEach(n=>{
 const text=n.firstChild;
 if(/^\d+$/.test(text.textContent.trim()) && text.textContent.trim())text.textContent=fmt(text.textContent);
});
const start=flows.reduce((m,f)=>Math.min(m,f.first_seen),Infinity);
const end=flows.reduce((m,f)=>Math.max(m,f.first_seen),0);
const span=end-start;
const names=['TCP','UDP','Other'].filter(x=>flows.some(f=>(['TCP','UDP'].includes(f.protocol)?f.protocol:'Other')===x));
names.forEach((name,i)=>{
 const n=el('span',name);n.style.setProperty('--dot',colors[i]);$('legend').append(n);
});
const svg=$('timeline'),tip=$('tip');
function paint(){
 const w=svg.clientWidth,h=svg.clientHeight;
 if(!w||!h)return;
 svg.replaceChildren();tip.hidden=true;
 function add(tag,attrs,parent=svg){
  const n=document.createElementNS('http://www.w3.org/2000/svg',tag);
  for(const [k,v] of Object.entries(attrs))n.setAttribute(k,v);
  parent.append(n);return n;
 }
 if(!flows.length){add('text',{x:8,y:45}).textContent='No supported flows';return}
 const bytes=$('metric').value==='bytes';
 const bins=span===0?1:Math.min(48,Math.max(2,flows.length));
 const series=names.map(()=>Array(bins).fill(0));
 flows.forEach(f=>{
   const k=names.indexOf(f.protocol);
   series[k<0?names.indexOf('Other'):k][Math.min(bins-1,Math.floor((f.first_seen-start)/(span||1)*bins))]+=bytes?f.bytes:1;
 });
 const max=4*Math.ceil(Math.max(...series.flat(),1)/4);
 const left=bytes?54:34,right=w-18,bottom=h-25;
 const x=i=>bins===1?(left+right)/2:left+(right-left)*i/(bins-1);
 const y=v=>bottom-(bottom-10)*v/max;
 const val=n=>bytes?Intl.NumberFormat('en',{notation:'compact',maximumFractionDigits:1}).format(n)+'B':fmt(n);
 const when=i=>(i*(span||0)/bins).toFixed(span<1?3:span<10?2:1)+'s';
 for(let i=0;i<=4;i++){
  let v=i*max/4;
  add('line',{x1:left,x2:right,y1:y(v),y2:y(v),stroke:'var(--border)','stroke-dasharray':'3 4'});
  add('text',{x:left-8,y:y(v)+4,'text-anchor':'end'}).textContent=val(v);
 }
 const steps=Math.min(bins-1,w<450?3:5);
 for(let i=0;i<=steps;i++){
  const j=Math.round(i*(bins-1)/(steps||1));
  add('text',{x:x(j),y:h-3,'text-anchor':i===steps?'end':i?'middle':'start'}).textContent=when(j);
 }
 series.forEach((values,k)=>{
  const grad=add('linearGradient',{id:'shade'+k,x1:0,x2:0,y1:0,y2:1});
  [0,1].forEach(t=>add('stop',{offset:t,'stop-color':colors[k],'stop-opacity':t?.01:.32},grad));
  const d=values.map((v,i)=>(i?'L':'M')+x(i)+' '+y(v)).join(' ');
  add('path',{d:d+' L'+x(bins-1)+' '+bottom+' L'+x(0)+' '+bottom+' Z',fill:'url(#shade'+k+')'});
  add('path',{d,stroke:colors[k],'stroke-width':2.3,fill:'none','stroke-linejoin':'round'});
  add('circle',{cx:x(bins-1),cy:y(values[bins-1]),r:3.5,fill:colors[k]});
 });
 const guide=add('line',{y1:6,y2:bottom,stroke:'var(--muted)',visibility:'hidden'});
 svg.onpointermove=e=>{
  const i=Math.max(0,Math.min(bins-1,Math.round((e.clientX-svg.getBoundingClientRect().left-left)/(right-left)*(bins-1))));
  guide.setAttribute('x1',x(i));guide.setAttribute('x2',x(i));guide.setAttribute('visibility','visible');
  tip.textContent=when(i)+' – '+when(i+1)+' · '+names.map((n,k)=>n+' '+val(series[k][i])).join(' / ');
  tip.hidden=false;tip.style.left=Math.max(0,Math.min(w-tip.offsetWidth,x(i)-tip.offsetWidth/2))+'px';
 };
 svg.onpointerleave=()=>{tip.hidden=true;guide.setAttribute('visibility','hidden')};
}
new ResizeObserver(paint).observe(svg);
$('metric').onchange=paint;
let tab,sort='bytes',direction=-1,page=0,filtered=[];
function details(f){
 const facts=$('facts');facts.replaceChildren();
 $('detail-title').textContent=f.app+' · '+quantity(f.packets,'packet');
 const p=f.prediction;
 const insight=p?.triage==='Insufficient observation'?'There are too few packets or too little elapsed time to trust this prediction.':
  f.anomaly&&f.label==='Benign'?'Why is this marked benign and unusual? The classifier recognized ordinary traffic, but the size, timing or packet count stood out in this file.':
  p?.triage==='Uncertain prediction'?'The model suggested '+p.label+', but the score fell below 0.90. Check the addresses and timing before drawing conclusions.':
  p?.triage?.startsWith('Review')?'This resembles '+p.label+' traffic. Check the source and destination against your logs before treating it as an incident.':
  f.anomaly?'This pattern stood out from other flows in this file.':'';
 if(insight)facts.append(el('p',insight,'explain'));

 const basis=f.identity?.basis||f.application;
 const why=f.tunnel?'This flow matches a tunnel header. Applications inside are unknown. The intrusion classifier skips these flows.':basis.includes('DNS estimate')?'A recent DNS reply linked this address to '+f.host+'. Other services can share the same address.':
 basis.includes('DNS query')?'This device looked up '+f.host+'. A lookup alone does not mean the site opened.':
 f.host?'Packet Analyzer found '+f.host+' in the connection metadata ('+basis+'). It can’t tell which page you visited.':
 'There was no visible hostname. This label is based on the protocol or port.';
 facts.append(el('p',why));
 if(f.anomaly)facts.append(comparison(f));
 const pair=(key,value)=>{const n=el('div','');n.append(el('small',key),el('strong',value));facts.append(n)};
 pair('Connection',f.key);pair('Application',f.app);pair('Evidence',f.identity?.basis||f.application);
 if(f.tunnel)pair('Likely server',f.tunnel.server_hint||'Direction unknown');
 if(f.traffic_estimate)pair('Experimental VPN score / category',f.traffic_estimate.vpn_score+' · '+f.traffic_estimate.category+' (uncalibrated)');
 pair('Hostname',f.host||'—');pair('Duration',f.duration_seconds.toFixed(4)+' s');
 pair('Packets / bytes',fmt(f.packets)+' / '+fmt(f.bytes));
 pair('Export rule',f.blocked?'Excluded':f.selected?'Matched':'Unmatched');
 pair('Outlier',f.anomaly==null?'Unscored':f.anomaly?'Flagged':'No');
 if(p){
  pair('XGBoost class / score',p.label+' · '+p.score.toFixed(3));pair('Review',p.triage);
  if(p.shap){
   const whyPanel=el('details','');
   whyPanel.append(el('summary','What affected the prediction?'),el('p','TreeSHAP shows which measurements pushed the model toward this label (+) or away from it (−).'));
   facts.append(whyPanel);
   const addEffect=v=>{const n=el('p','');n.textContent=v.feature.replaceAll('_',' ')+' ('+v.value+')  '+(v.effect>0?'+':'')+v.effect.toFixed(3);whyPanel.append(n)};
   p.shap.forEach(addEffect);
  }else facts.append(el('p','Explanations are available for the 25 largest scored flows.'));
 }
 $('detail').showModal();$('detail').scrollTop=0;
}
$('show-vpn')?.addEventListener('click',()=>{
 clearFilters();$('filter').value='vpn';refresh();
 document.querySelector('.tablepanel').scrollIntoView({block:'start'});
});
const filters={
 vpn:f=>!!f.tunnel,'vpn-model':f=>f.traffic_estimate?.vpn_score>=0.8,
 matched:f=>f.selected,blocked:f=>f.blocked,outlier:f=>f.anomaly,
 prediction:f=>f.prediction&&f.label!=='Benign',
 review:f=>f.anomaly||f.prediction?.triage?.startsWith('Review')
};
function refresh(){
 $('app-filter').hidden=!appFilter; $('app-filter').textContent=appFilter+' ×';
 const query=$('query').value.trim().toLowerCase(),value=$('filter').value,test=value.startsWith('class:')?f=>f.label===value.slice(6):filters[value];
 filtered=flows.filter(f=>(!appFilter||appFilter===f.app)&&(!test||test(f))&&(!$('protocol').value||$('protocol').value===f.protocol)&&
 (!query||[f.key,f.host,f.app,f.label,f.prediction?.triage].join(' ').toLowerCase().includes(query)));
 filtered.sort((a,b)=>direction*(typeof a[sort]==='number'?a[sort]-b[sort]:a[sort].localeCompare(b[sort],'en',{numeric:true})));
 page=0;render();
}
function clearFilters(){
 appFilter='';$('query').value='';$('filter').value='';$('protocol').value='';
}
$('reset').onclick=()=>{clearFilters();refresh()};
$('app-filter').onclick=()=>{appFilter='';refresh()};
function render(){
 $('reset').hidden=filtered.length>0||!flows.length;
 const size=tab==='overview'?8:25;
 const items=filtered.slice(page*size,(page+1)*size);
 $('rows').replaceChildren();
 items.forEach(f=>{
  const tr=el('tr','');const cell=(v,c)=>{const td=el('td',v,c);tr.append(td);return td};
  cell(f.source+':'+f.source_port,'mono');cell(f.destination+':'+f.destination_port,'mono');
  cell('').append(el('span',f.protocol,'proto '+(f.protocol==='TCP'?'tcp':'udp')));
  const app=cell(f.app);app.title=f.host;cell(fmt(f.packets));cell(fmt(f.bytes));
  const prediction=cell(f.label,f.label==='Benign'?'ok':f.prediction?'warn':'');
  if(f.prediction && f.label!=='Benign'){
   prediction.append(el('br',''),el('small',f.prediction.triage));
  }
  cell(f.anomaly==null?'Unscored':f.anomaly?'Unusual':'Typical',f.anomaly?'warn':'muted');
  const more=el('button','›','icon');more.setAttribute('aria-label','View details for '+f.key);
  cell('').append(more);tr.onclick=()=>details(f);$('rows').append(tr);
 });
 $('count').textContent=items.length?(page*size+1)+'–'+(page*size+items.length)+' of '+fmt(filtered.length)+' flows':flows.length?'No flows match these filters.':'No supported flows in this file.';
 $('prev').disabled=!page;$('next').disabled=(page+1)*size>=filtered.length;
 document.querySelectorAll('[data-sort]').forEach(b=>b.parentNode.setAttribute('aria-sort',sort===b.dataset.sort?direction===1?'ascending':'descending':'none'));
}
document.querySelectorAll('[data-sort]').forEach(b=>b.onclick=()=>{direction=sort===b.dataset.sort?-direction:1;sort=b.dataset.sort;refresh()});
$('prev').onclick=()=>{page--;render()};$('next').onclick=()=>{page++;render()};
['query','filter','protocol'].forEach(id=>$(id).oninput=refresh);
document.querySelectorAll('.class-filter').forEach(b=>b.onclick=()=>{$('filter').value='class:'+b.dataset.label;$('protocol').value='';$('query').value='';refresh()});
const titles={overview:headline(),live:'Live capture',explore:'All flows',threats:'Flagged flows',reports:'Saved reports'};
function route(){
 const key=location.hash.slice(1);
 tab=Object.hasOwn(titles,key)?key:'overview';
 document.querySelectorAll('[data-view]').forEach(n=>n.hidden=!n.dataset.view.split(' ').includes(tab));
 document.querySelectorAll('[data-tab]').forEach(n=>{
  if(n.dataset.tab===tab){n.setAttribute('aria-current','page')}
  else n.removeAttribute('aria-current');

 });
 clearFilters();

 $('title').textContent=titles[tab];$('subtitle').hidden=['live','reports'].includes(tab);
 $('go-live').hidden=tab==='live';$('all').hidden=tab!=='overview';
 $('table-title').textContent=tab==='threats'?'Review queue':'Network flows';
 $('filter').value=tab==='threats'?'review':'';$('protocol').value='';$('query').value='';
 refresh();window.scrollTo(0,0);
}
window.addEventListener('hashchange',route);route();
$('outliers')?.addEventListener('click',()=>{
 window.addEventListener('hashchange',()=>{$('filter').value='outlier';refresh()},{once:true});
});
$('import').onclick=()=>$('upload-dialog').showModal();
document.querySelectorAll('.dismiss').forEach(b=>b.onclick=()=>b.closest('dialog').close());
if($('upload-dialog').dataset.error)$('upload-dialog').showModal();
})();
