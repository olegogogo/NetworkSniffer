'use strict';
const hosts = ['10.69.0.65', '10.69.0.1', 'google.com'];
const names = {up:'Доступен', partial:'Есть потери', down:'Нет ответов', dns_error:'Ошибка DNS', error:'Ошибка замера', timeout:'Тайм-аут'};
const $ = id => document.getElementById(id);
let latest = null, history = null, serverOffset = 0, busy = false;
const num = value => value == null ? '—' : Number(value).toLocaleString('ru-RU', {maximumFractionDigits:1});
const date = ts => new Date(ts * 1000).toLocaleString('ru-RU');
const esc = text => String(text).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function renderCards() {
  $('cards').innerHTML = hosts.map(host => {
    const m = latest?.hosts[host];
    const stale = m && Date.now()/1000 + serverOffset - m.timestamp > 75;
    return `<article class="card"><div class="card-top"><span class="host">${host}</span><span class="badge ${stale ? '' : m?.state || ''}">${stale ? 'Данные устарели' : names[m?.state] || 'Ожидание'}</span></div><div class="metrics"><div class="metric"><small>Средний пинг</small><span class="value">${num(m?.rtt_avg)}</span><span class="unit">мс</span></div><div class="metric"><small>Потери</small><span class="value">${num(m?.loss)}</span><span class="unit">%</span></div></div><div class="card-bottom">${m ? `${date(m.timestamp)} · ответов ${m.received} из ${m.sent}` : 'Ожидание первого замера…'}</div>${m?.error ? `<div class="error-detail">${esc(m.error)}</div>` : ''}</article>`;
  }).join('');
}
function plot(points, key, hours, now) {
  const valid = points.filter(p => p[key] != null);
  if (!valid.length) return '<div class="empty">Нет данных за выбранный период</div>';
  const w=500, h=160, left=40, right=12, top=12, bottom=30;
  const end=now, start=end-hours*3600;
  const max=key==='loss' ? 100 : Math.max(10, Math.ceil(Math.max(...valid.map(p=>p[key]))*1.15));
  const x=t=>left+(Math.max(start,t)-start)/(end-start)*(w-left-right);
  const y=v=>h-bottom-v/max*(h-top-bottom);
  let grid='', paths='', segment=[];
  for (let i=0;i<3;i++) {
    const v=max*i/2;
    grid+=`<line x1="${left}" x2="${w-right}" y1="${y(v)}" y2="${y(v)}" stroke="#263346"/><text x="${left-7}" y="${y(v)+4}" text-anchor="end">${num(v)}</text>`;
    const t=start+(end-start)*i/2;
    const label=new Date(t*1000).toLocaleString('ru-RU',hours>24?{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}:{hour:'2-digit',minute:'2-digit'});
    grid+=`<text x="${left+(w-left-right)*i/2}" y="${h-5}" text-anchor="${i===0?'start':i===2?'end':'middle'}">${label}</text>`;
  }
  const color=key==='loss'?'#ffbc75':'#76b4ff';
  function flush(){if(segment.length) paths+=`<polyline points="${segment.join(' ')}" fill="none" stroke="${color}" stroke-width="2"/>`;segment=[];}
  points.forEach((p,i)=>{
    if(p[key]==null){flush();return;}
    if(i && p.timestamp-points[i-1].timestamp>history.bucket_seconds*1.8) flush();
    segment.push(`${x(p.timestamp)},${y(p[key])}`);
    paths+=`<circle cx="${x(p.timestamp)}" cy="${y(p[key])}" r="2.4" fill="${color}"><title>${esc(date(p.timestamp))}: ${num(p[key])} ${key==='loss'?'%':'мс'}; пакетов ${p.sent}, ответов ${p.received}; ошибок ${p.errors}</title></circle>`;
  });flush();
  return `<svg viewBox="0 0 ${w} ${h}" role="img" aria-label="${key==='loss'?'Потери пакетов в процентах':'Средний пинг в миллисекундах'}">${grid}${paths}</svg>`;
}
function renderCharts(){
  const now=Date.now()/1000+serverOffset;
  $('charts').innerHTML=hosts.map(host=>{
    const points=history?.series[host] || [];
    const errors=points.reduce((sum,p)=>sum+p.errors,0);
    return `<article class="chart-row"><div class="chart-heading"><strong>${host}</strong><span class="chart-note">${history ? `Шаг графика: ${history.bucket_seconds} с${errors ? ` · ошибок замера: ${errors}`:''}`:'Загрузка истории…'}</span></div><div class="plots"><div><div class="plot-label"><span></span>Средний пинг · мс</div>${plot(points,'rtt_avg',history?.hours||24,now)}</div><div><div class="plot-label loss"><span></span>Потери пакетов · %</div>${plot(points,'loss',history?.hours||24,now)}</div></div></article>`;
  }).join('');
}
async function get(url){const r=await fetch(url,{signal:AbortSignal.timeout(4500)});if(!r.ok)throw new Error(`HTTP ${r.status}`);return r.json();}
async function refresh(){
  if(busy)return;
  busy=true;
  const period=$('period').value;
  try{
    const [status, data]=await Promise.all([get('/api/status'),get(`/api/history?hours=${period}`)]);
    latest=status;serverOffset=status.server_time-Date.now()/1000;
    if(period===$('period').value)history=data;
    $('connection').textContent='● Мониторинг подключён';
    $('notice').hidden=true;
  }catch(error){
    $('connection').textContent='● Нет связи с сервером';
    $('notice').textContent='Сервер недоступен. Показаны последние полученные данные; повторное подключение каждые 5 секунд.';
    $('notice').hidden=false;
  }finally{busy=false;renderCards();renderCharts();if(period!==$('period').value)refresh();}
}
$('period').addEventListener('change',()=>{history=null;renderCharts();refresh();});
renderCards();renderCharts();refresh();setInterval(refresh,5000);setInterval(renderCards,1000);
