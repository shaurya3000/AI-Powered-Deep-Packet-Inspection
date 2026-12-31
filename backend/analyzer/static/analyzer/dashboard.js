'use strict';
const dataNode = document.getElementById('protocol-data');
if (dataNode) {
    const protocols = JSON.parse(dataNode.textContent);
    const chart = document.getElementById('protocol-chart');
    const total = Object.values(protocols).reduce((a,b)=>a+b,0);
    for (const [name,count] of Object.entries(protocols)) {
        const row=document.createElement('div'); row.className='barrow';
        const label=document.createElement('span'); label.textContent=name;
        const track=document.createElement('div'); track.className='track';
        const bar=document.createElement('div'); bar.className='bar'; bar.style.width=(100*count/total)+'%';
        const value=document.createElement('span'); value.textContent=count;
        track.append(bar);row.append(label,track,value);chart.append(row);
    }
    if (!total) chart.textContent='No supported packets.';
}
const filter=document.getElementById('matches-only');
if(filter) filter.addEventListener('change',()=>{
    document.querySelectorAll('tr[data-selected]').forEach(row=>{
        row.hidden=filter.checked && row.dataset.selected!=='yes';
    });
});
