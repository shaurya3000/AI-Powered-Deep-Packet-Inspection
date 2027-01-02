(() => {
  const el=id=>document.getElementById(id);
  let token=sessionStorage.getItem('monitorKey');
  if(!token){
    token=Array.from(crypto.getRandomValues(new Uint8Array(24)),b=>b.toString(16).padStart(2,'0')).join('');
    sessionStorage.setItem('monitorKey',token);
  }
  const history=[];
  let state='idle', busy=false, polling=false, queued=null, buffered=0;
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
  const chart=el('trend'),tip=el('bandwidth-tip');
  let origin=0, pointer=null, interrupted=false;
  function resetChart(){
    history.length=0;
    pointer=null;
    tip.hidden=true;
    interrupted=false;
  }
  function sample(d){
    const now=performance.now();
    if(!history.length)origin=now;
    const t=(now-origin)/1000;
    const gap=interrupted || (history.length && t-history.at(-1).t>2.5);
    history.push({t,down:d.down,up:d.up,gap});
    interrupted=false;
    while(history.length>60 || t-history[0].t>60)history.shift();
    draw();
  }
  function draw(){
    const w=chart.clientWidth,h=chart.clientHeight;
    if(!w || !h || !history.length)return;
    const ctx=chart.getContext('2d'),ratio=window.devicePixelRatio||1;
    chart.width=Math.round(w*ratio);
    chart.height=Math.round(h*ratio);
    ctx.scale(ratio,ratio);
    const css=getComputedStyle(chart);
    const color=name=>css.getPropertyValue('--'+name).trim();
    const peak=Math.max(...history.map(p=>Math.max(p.down,p.up)));
    const raw=Math.max(peak,.001)/4;
    const power=10**Math.floor(Math.log10(raw));
    const step=[1,2,2.5,5,10].find(n=>n*power>=raw)*power;
    const digits=Math.max(0,Math.ceil(-Math.log10(step))+1);
    const label=n=>String(Number(n.toFixed(digits)));
    const precise=n=>String(Number(n.toFixed(6)));
    el('rate').textContent='Chart peak '+precise(peak)+' Mbps';
    ctx.font='12px "Segoe UI",Arial,sans-serif';
    const left=32+Math.max(...[0,1,2,3,4].map(i=>ctx.measureText(label(i*step)).width));
    const right=w-23,top=18,bottom=h-48;
    const first=history[0].t,last=history.at(-1).t;
    const span=Math.max(1,last-first);
    const x=t=>left+(t-first)*(right-left)/span;
    const y=n=>bottom-n*(bottom-top)/(4*step);
    const text=(s,a,b,align='center')=>{
      ctx.fillStyle=color('muted');ctx.textAlign=align;ctx.fillText(s,a,b);
    };
    const line=(a,b,c,d,ink)=>{
      ctx.beginPath();ctx.strokeStyle=ink;ctx.lineWidth=1;
      ctx.moveTo(a,b);ctx.lineTo(c,d);ctx.stroke();
    };
    for(let i=0;i<=4;i++){
      const pos=y(i*step);
      line(left-4,pos,right,pos,color('border'));
      text(label(i*step),left-8,pos+4,'right');
    }
    ctx.save();ctx.translate(14,(top+bottom)/2);ctx.rotate(-Math.PI/2);
    text('Bandwidth (Mbps)',0,0);ctx.restore();
    line(left,top,left,bottom,color('muted'));
    line(left,bottom,right,bottom,color('muted'));
    const ticks=Math.max(2,Math.min(6,Math.floor((right-left)/70)));
    for(let i=0;i<=ticks;i++){
      const t=first+span*i/ticks;
      line(x(t),bottom,x(t),bottom+4,color('muted'));
      text(String(Number(t.toFixed(span<10?2:1))),x(t),bottom+18);
    }
    text('Elapsed time (seconds)',(left+right)/2,h-7);
    const focus=pointer===null?null:history.reduce((a,b)=>
      Math.abs(x(a.t)-pointer)<Math.abs(x(b.t)-pointer)?a:b);
    if(focus)line(x(focus.t),top,x(focus.t),bottom,color('muted'));
    for(const [key,ink] of [['down',color('rust')],['up',color('accent')]]){
      ctx.strokeStyle=ink;ctx.lineWidth=2;ctx.beginPath();
      history.forEach((p,i)=>{
        if(!i||p.gap)ctx.moveTo(x(p.t),y(p[key]));
        else ctx.lineTo(x(p.t),y(p[key]));
      });
      ctx.stroke();
      ctx.fillStyle=ink;
      for(const p of history){
        ctx.beginPath();ctx.arc(x(p.t),y(p[key]),p===focus?4:2,0,2*Math.PI);ctx.fill();
      }
    }
    tip.hidden=!focus;
    if(focus){
      tip.textContent=focus.t.toFixed(2)+' s · Received '+precise(focus.down)+' Mbps · Sent '+precise(focus.up)+' Mbps';
      tip.style.left=Math.max(0,Math.min(w-tip.offsetWidth,x(focus.t)-tip.offsetWidth/2))+'px';
    }
  }
  function inspectPoint(event){
    pointer=event.clientX-chart.getBoundingClientRect().left;
    draw();
  }
  chart.onpointermove=chart.onpointerdown=inspectPoint;
  chart.onpointerleave=event=>{if(event.pointerType!=='touch'){pointer=null;draw()}};
  chart.onblur=()=>{pointer=null;draw()};
  new ResizeObserver(draw).observe(chart);
  new MutationObserver(draw).observe(document.documentElement,{attributes:true,attributeFilter:['data-theme']});
  function error(message){
    el('liveError').hidden=!message;el('liveError').textContent=message||'';
  }
  const format=n=>n.toLocaleString('en-US');
  function distribution(id,counts,total){
    const panel=el(id);
    const rows=Object.entries(counts).sort((a,b)=>b[1]-a[1]);
    // Allocate tenths of a percent by largest remainder so rounding sums to 100%.
    const tenths=rows.map(([,n])=>Math.floor(n*1000/total));
    const remainder=1000-tenths.reduce((a,b)=>a+b,0);
    rows.map(([,n],i)=>({i,r:(n*1000)%total})).sort((a,b)=>b.r-a.r)
      .slice(0,remainder).forEach(({i})=>tenths[i]++);
    const fragment=document.createDocumentFragment();
    function row(label,n,percent,isTotal){
      const line=document.createElement('div');
      line.className='history breakdown';
      const name=document.createElement('span'),count=document.createElement('b'),share=document.createElement('small');
      name.textContent=label;count.textContent=format(n);share.textContent=percent;
      line.append(name,count,share);
      if(!isTotal){
        const bar=document.createElement('progress');
        bar.max=total;bar.value=n;bar.setAttribute('aria-label',label);
        line.append(bar);
      }
      fragment.append(line);
    }
    rows.forEach(([label,n],i)=>row(label,n,(tenths[i]/10).toFixed(1)+'%',false));
    row('Total',total,total?'100%':'—',true);
    panel.replaceChildren(fragment);
  }
  function show(d){
    state=d.state;buffered=d.retained||0;
    el('readings').hidden=state==='idle';
    el('active-dot').hidden=!['running','paused'].includes(state);
    el('phase').textContent=state==='idle'?'Idle':(d.source==='replay'?'Synthetic replay':'Local adapter')+' · '+state;
    error(d.error||d.warning);
    if(state==='idle'){resetChart();return;}
    if(state!=='stopped'&&[...el('source').options].some(o=>o.value===d.source))el('source').value=d.source;
    const s=d.summary||{};
    if(state!=='stopped')el('capacity').value=String(d.buffer_mib);
    const vpn=el('vpn-live'), info=s.vpn;
    vpn.replaceChildren();
    vpn.textContent=!info?'Waiting for analysis':info.flows?
      format(info.flows)+' matching flows · '+format(info.packets)+' packets':'No supported tunnel headers found';
    for(const hit of info?.examples||[]){
      const line=document.createElement('p');
      line.textContent=hit.protocol+' · '+(hit.server_hint?'Likely server '+hit.server_hint:hit.connection)+' · '+hit.reason;
      vpn.append(line);
    }
    if(info?.estimated)vpn.append(document.createTextNode('Experimental VPN scores ≥ 0.8 · '+info.estimated));
    el('evidence').replaceChildren();
    for(const e of s.evidence||[]){
      const line=document.createElement('p');
      line.className='hint';
      line.textContent=e.label+(e.label===e.basis?'':' · '+e.basis)+' · '+e.packets+(e.packets===1?' packet':' packets');
      el('evidence').append(line);
    }
    el('down').textContent=d.down.toFixed(3);el('up').textContent=d.up.toFixed(3);
    el('pps').textContent=d.pps;el('flows').textContent=s.flow_count??'—';
    el('session-total').textContent=format(d.total);
    el('session-peak').textContent=String(Number(d.peak.toFixed(6)));
    el('counts').textContent=format(buffered)+' available to save · '+format(d.evicted)+' evicted';
    distribution('services',d.session_apps,d.total);
    distribution('protocols',d.session_protocols,d.total);
    el('account-note').textContent=d.session_apps['Missed before analysis']?
      'Some packets left the buffer or time window before classification. They are included in both totals.':'';
    if(state==='running')sample(d);
    else if(!history.length)sample(d);
    else interrupted=true;
    el('predictions').textContent=Object.entries(s.ids?.counts||{}).map(([name,n])=>name+' '+n).join(' · ')||(s.vpn?.flows?'No eligible flows · tunnel matches excluded':'Waiting for TCP/UDP flows');
    if(s.ids?.triage) el('predictions').textContent+=' | Triage: '+Object.entries(s.ids.triage).map(([name,n])=>name+' '+n).join(' · ');
    el('ml').textContent=(s.anomaly_count==null?'':s.anomaly_count+' flagged. ')+(s.ml_status||'Waiting for a window');
  }
  async function request(action){
    if(busy){
      if(polling && action!=='status' && !queued)queued=action;
      return;
    }
    polling=action==='status';
    busy=true;if(action!=='status')controls();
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
        el('consent').checked=false;
        el('source').replaceChildren(new Option('Synthetic replay · no adapter','replay'));
        Object.entries(d.devices).forEach(([id,name])=>el('source').add(new Option(name,id)));
        el('deviceNote').textContent=d.note||(Object.keys(d.devices).length?'':'No compatible IPv4 adapters found. Replay is available.');
      }else{
        if(action==='start')resetChart();
        show(d);
      }
    }catch(e){error(e.message);}finally{
      busy=false;polling=false;controls();
      if(queued){const next=queued;queued=null;request(next);}
    }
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
