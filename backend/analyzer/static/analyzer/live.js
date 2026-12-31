(() => {
  const el=id=>document.getElementById(id);
  let token=sessionStorage.getItem('monitorKey');
  if(!token){
    token=Array.from(crypto.getRandomValues(new Uint8Array(24)),b=>b.toString(16).padStart(2,'0')).join('');
    sessionStorage.setItem('monitorKey',token);
  }
  const history=[];
  let state='idle', busy=false, buffered=0;
  function controls(){
    const active=['running','paused'].includes(state);
    const demo=el('source').value==='replay';
    el('capacity').disabled=el('source').disabled=el('refresh').disabled=active||busy;
    el('permission').hidden=demo||active;
    el('start').textContent=demo?'Start replay':'Start capture';
    el('start').disabled=active||busy||(!demo&&!el('consent').checked);
    el('pause').disabled=el('stop').disabled=!active||busy;
    el('pause').textContent=state==='paused'?'Resume':'Pause';
    el('export').disabled=!buffered||busy;
    el('clear').disabled=state==='idle'||busy;
  }
  function draw(d){
    const c=el('trend'),ctx=c.getContext('2d'),w=c.width,h=c.height;
    history.push([d.down,d.up]);
    if(history.length>60) history.shift();
    const peak=Math.max(.001,...history.flat());
    ctx.clearRect(0,0,w,h);
    ctx.strokeStyle='#233649';ctx.lineWidth=1;
    for(let y=24;y<h;y+=24){ctx.beginPath();ctx.moveTo(0,y);ctx.lineTo(w,y);ctx.stroke();}
    ['#5ce0ce','#85afff'].forEach((color,k)=>{
      ctx.beginPath();ctx.strokeStyle=color;ctx.lineWidth=2.5;
      history.forEach((v,i)=>ctx.lineTo((60-history.length+i)*w/59,h-4-v[k]*(h-12)/peak));
      ctx.stroke();
    });
  }
  function error(message){
    el('liveError').hidden=!message;el('liveError').textContent=message||'';
  }
  function show(d){
    state=d.state;buffered=d.retained||0;
    el('readings').hidden=state==='idle';
    el('phase').textContent=state==='idle'?'Idle':(d.source==='replay'?'Synthetic replay':'Local adapter')+' · '+state;
    error(d.error||d.warning);
    if(state==='idle'){history.length=0;return;}
    if([...el('source').options].some(o=>o.value===d.source))el('source').value=d.source;
    const s=d.summary||{};
    if(state!=='stopped')el('capacity').value=String(d.buffer_mib);
    el('evidence').replaceChildren();
    for(const e of s.evidence||[]){
      const line=document.createElement('p');
      line.className='hint';
      line.textContent=e.label+(e.label===e.basis?'':' · '+e.basis)+' · '+e.packets+(e.packets===1?' packet':' packets');
      el('evidence').append(line);
    }
    el('down').textContent=d.down.toFixed(3);el('up').textContent=d.up.toFixed(3);
    el('pps').textContent=d.pps;el('flows').textContent=s.flow_count??'—';
    el('counts').textContent=d.total+' captured · '+buffered+' buffered · '+d.evicted+' evicted';
    if(state==='running')draw(d);
    el('protocols').textContent=Object.entries(s.protocols||{}).map(([k,v])=>k+' '+v).join(' · ')||'Waiting for parsed packets';
    el('predictions').textContent=Object.entries(s.ids?.counts||{}).map(([name,n])=>name+' '+n).join(' · ')||'Waiting for TCP/UDP flows';
    if(s.ids?.triage) el('predictions').textContent+=' | Triage: '+Object.entries(s.ids.triage).map(([name,n])=>name+' '+n).join(' · ');
    el('ml').textContent=(s.anomaly_count==null?'':s.anomaly_count+' flagged. ')+(s.ml_status||'Waiting for a window');
    el('services').replaceChildren();
    Object.entries(s.applications||{}).sort((a,b)=>b[1]-a[1]).slice(0,8).forEach(([label,n])=>{
      const row=document.createElement('div'),bar=document.createElement('progress');
      row.className='history';bar.max=s.parsed_packets;bar.value=n;bar.style.cssText='flex:1;min-width:0;accent-color:var(--accent)';
      row.append(label,bar,String(n));el('services').append(row);
    });
  }
  async function request(action){
    if(busy)return;
    busy=true;controls();
    try{
      const body=new URLSearchParams({action,token,buffer_mib:el('capacity').value,source:el('source').value,
        authorized:el('consent').checked?'yes':'no'});
      const res=await fetch(el('monitor').dataset.url,{method:'POST',body,
        headers:{'X-CSRFToken':document.querySelector('[name=csrfmiddlewaretoken]').value}});
      if(res.ok && action==='export' && res.headers.get('Content-Type').includes('pcap')){
        const a=document.createElement('a');a.href=URL.createObjectURL(await res.blob());
        a.download='capture.pcap';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000);return;
      }
      const d=await res.json();
      if(!res.ok)throw Error(d.error||'Request failed');
      if(action==='devices'){
        el('source').replaceChildren(new Option('Synthetic replay · no adapter','replay'));
        Object.entries(d.devices).forEach(([id,name])=>el('source').add(new Option(name,id)));
        el('deviceNote').textContent=d.note||(Object.keys(d.devices).length?'':'No compatible IPv4 adapters found. Replay is available.');
      }else{
        if(action==='start')history.length=0;
        show(d);
      }
    }catch(e){error(e.message);}finally{busy=false;controls();}
  }
  el('source').onchange=()=>{el('consent').checked=false;controls();};
  el('consent').onchange=controls;
  el('refresh').onclick=()=>request('devices');
  ['start','stop','clear','export'].forEach(id=>el(id).onclick=()=>request(id));
  el('pause').onclick=()=>request(state==='paused'?'resume':'pause');
  controls();
  request('devices').then(()=>request('status'));
  setInterval(()=>{if(state!=='idle')request('status');},1000);
})();
