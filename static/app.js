'use strict';
const hosts = ['10.69.0.65', '10.69.0.1', 'google.com'];
const names = {up:'Доступен', partial:'Есть потери', down:'Нет ответов', dns_error:'Ошибка DNS', error:'Ошибка замера', timeout:'Тайм-аут'};
const $ = id => document.getElementById(id);
let latest = null, history = null, serverOffset = 0, busy = false, savingMode = false;
const num = value => value == null ? '—' : Number(value).toLocaleString('ru-RU', {maximumFractionDigits:1});
const date = ts => new Date(ts * 1000).toLocaleString('ru-RU');
const esc = text => String(text).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function renderResults() {
  $('results').innerHTML = hosts.map(host => {
    const measurement = latest?.hosts[host];
    const stale = measurement && Date.now() / 1000 + serverOffset - measurement.timestamp > 75;
    const state = stale ? 'stale' : Object.hasOwn(names, measurement?.state) ? measurement.state : 'pending';
    const status = stale ? 'Данные устарели' : names[state] || 'Ожидание';
    const measuredAt = measurement
      ? `<time datetime="${new Date(measurement.timestamp * 1000).toISOString()}">${esc(date(measurement.timestamp))}</time>`
      : '—';
    return `<tr>
      <th scope="row">${host}</th>
      <td class="status ${state}">${status}${measurement?.error ? `<small>${esc(measurement.error)}</small>` : ''}</td>
      <td class="number">${num(measurement?.rtt_avg)}</td>
      <td class="number">${num(measurement?.loss)}</td>
      <td class="measured-at">${measuredAt}</td>
    </tr>`;
  }).join('');
}
function plot(points, key, hours, now, host) {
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
    paths+=`<circle data-point="${i}" cx="${x(p.timestamp)}" cy="${y(p[key])}" r="2.4" fill="${color}"></circle>`;
  });flush();
  return `<svg class="interactive-plot" data-host="${host}" data-key="${key}" viewBox="0 0 ${w} ${h}" tabindex="0" role="group" aria-label="${host}: ${key==='loss'?'Потери пакетов в процентах':'Средний пинг в миллисекундах'}. Наведите курсор или используйте стрелки для выбора точки.">${grid}${paths}<line class="chart-cursor" y1="${top}" y2="${h-bottom}" hidden /></svg>`;
}
function renderCharts(){
  const selected=inspectedPoint ? {...inspectedPoint} : null;
  const focused=document.activeElement?.matches('.interactive-plot') ? {...document.activeElement.dataset} : null;
  const now=Date.now()/1000+serverOffset;
  $('charts').innerHTML = history ? hosts.map(host => {
    const points = history.series[host] || [];
    const errors = points.reduce((sum, point) => sum + Number(point.errors), 0);
    return `<article class="chart-row">
      <h3>${host}${errors ? ` <small>Ошибок замера: ${errors}</small>` : ''}</h3>
      <div class="plots">
        <div><div class="plot-label">Пинг, мс</div>${plot(points, 'rtt_avg', history.hours, now, host)}</div>
        <div><div class="plot-label">Потери, %</div>${plot(points, 'loss', history.hours, now, host)}</div>
      </div>
    </article>`;
  }).join('') : '<p class="empty">История пока недоступна</p>';
  inspectedPoint=selected;
  if(focused){
    const svg=Array.from(document.querySelectorAll('.interactive-plot')).find(el=>el.dataset.host===focused.host && el.dataset.key===focused.key);
    svg?.focus({preventScroll:true});
  }
  restoreChartPoint();
}
// Keep the inspected timestamp selected while live data redraws the SVGs.
let inspectedPoint = null;
const tooltip = document.createElement('div');
tooltip.id='chart-tooltip';
tooltip.className='chart-tooltip';
tooltip.setAttribute('role','tooltip');
tooltip.hidden=true;
document.body.appendChild(tooltip);
function hideChartPoint(){
  inspectedPoint=null;
  tooltip.hidden=true;
  document.querySelectorAll('.chart-selected').forEach(p=>p.classList.remove('chart-selected'));
  document.querySelectorAll('.chart-cursor').forEach(p=>p.setAttribute('hidden',''));
}
function showChartPoint(svg, index){
  const {host,key}=svg.dataset;
  const p=history?.series[host]?.[index];
  const circle=svg.querySelector(`[data-point="${index}"]`);
  if(!p || !circle){hideChartPoint();return;}
  document.querySelectorAll('.chart-selected').forEach(el=>el.classList.remove('chart-selected'));
  document.querySelectorAll('.chart-cursor').forEach(el=>el.setAttribute('hidden',''));
  circle.classList.add('chart-selected');
  const guide=svg.querySelector('.chart-cursor');
  guide.setAttribute('x1',circle.getAttribute('cx'));
  guide.setAttribute('x2',circle.getAttribute('cx'));
  guide.removeAttribute('hidden');
  inspectedPoint={host,key,timestamp:p.timestamp};
  const modes=(p.modes||'periodic').split(',').map(m=>m==='continuous'?'Непрерывный':'Каждые 30 секунд').join(', ');
  tooltip.innerHTML=`<strong>${esc(host)}</strong><div class="tooltip-time">${esc(date(p.timestamp))}${p.samples>1 ? ` · окно ${num(history.bucket_seconds)} с` : ''}</div><dl><dt>Средний пинг</dt><dd>${num(p.rtt_avg)} мс</dd><dt>Минимум / максимум</dt><dd>${num(p.rtt_min)} / ${num(p.rtt_max)} мс</dd><dt>Потери</dt><dd>${num(p.loss)} %</dd><dt>Отправлено / получено</dt><dd>${num(p.sent)} / ${num(p.received)}</dd><dt>Серий / ошибок</dt><dd>${num(p.samples)} / ${num(p.errors)}</dd></dl><div class="tooltip-mode">${esc(modes)}${p.samples>1?' · агрегированные данные':''}</div>`;
  tooltip.hidden=false;
  svg.setAttribute('aria-describedby',tooltip.id);
  const anchor=circle.getBoundingClientRect();
  const rect=tooltip.getBoundingClientRect();
  const x=Math.max(8, Math.min(innerWidth-rect.width-8,anchor.x+anchor.width/2-rect.width/2));
  let y=anchor.top-rect.height-14;
  if(y<8)y=anchor.bottom+14;
  y=Math.max(8,Math.min(innerHeight-rect.height-8,y));
  tooltip.style.left=`${x}px`;
  tooltip.style.top=`${y}px`;
}
function restoreChartPoint(){
  if(!inspectedPoint)return;
  const {host,key,timestamp}=inspectedPoint;
  const svg=Array.from(document.querySelectorAll('.interactive-plot')).find(el=>el.dataset.host===host && el.dataset.key===key);
  const index=history?.series[host]?.findIndex(p=>p.timestamp===timestamp) ?? -1;
  if(svg && index>=0)showChartPoint(svg,index);else hideChartPoint();
}
function inspectAtPointer(event){
  const svg=event.target.closest('.interactive-plot');
  if(!svg)return;
  const matrix=svg.getScreenCTM();
  if(!matrix)return;
  const cursor=new DOMPoint(event.clientX,event.clientY).matrixTransform(matrix.inverse());
  const circles=Array.from(svg.querySelectorAll('[data-point]'));
  const nearest=circles.reduce((best,c)=>!best || Math.abs(Number(c.getAttribute('cx'))-cursor.x)<Math.abs(Number(best.getAttribute('cx'))-cursor.x)?c:best,null);
  if(nearest)showChartPoint(svg,Number(nearest.dataset.point));
}
$('charts').addEventListener('pointermove',inspectAtPointer);
$('charts').addEventListener('click',inspectAtPointer);
$('charts').addEventListener('pointerout',event=>{
  const svg=event.target.closest('.interactive-plot');
  if(svg && !svg.contains(event.relatedTarget) && event.pointerType!=='touch')hideChartPoint();
});
$('charts').addEventListener('focusin',event=>{
  const svg=event.target.closest('.interactive-plot');
  const first=svg?.querySelector('[data-point]');
  const previous=inspectedPoint?.host===svg?.dataset.host && inspectedPoint?.key===svg?.dataset.key
    ? history.series[svg.dataset.host].findIndex(p=>p.timestamp===inspectedPoint.timestamp) : -1;
  if(first)showChartPoint(svg,previous>=0?previous:Number(first.dataset.point));
});
$('charts').addEventListener('focusout',hideChartPoint);
$('charts').addEventListener('keydown',event=>{
  const svg=event.target.closest('.interactive-plot');
  if(!svg)return;
  if(event.key==='Escape'){hideChartPoint();return;}
  if(!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;
  event.preventDefault();
  const points=Array.from(svg.querySelectorAll('[data-point]'));
  let i=points.findIndex(p=>p.classList.contains('chart-selected'));
  if(event.key==='Home')i=0;
  else if(event.key==='End')i=points.length-1;
  else i=Math.max(0,Math.min(points.length-1,i+(event.key==='ArrowRight'?1:-1)));
  if(points[i])showChartPoint(svg,Number(points[i].dataset.point));
});
document.addEventListener('pointerdown',event=>{if(!event.target.closest('.interactive-plot'))hideChartPoint();});
window.addEventListener('scroll',hideChartPoint,true);
window.addEventListener('resize',hideChartPoint);
function applyMode(settings){
  $('mode').value=settings.mode;
  $('mode').disabled=false;
}
$('mode').addEventListener('change', async()=>{
  const mode=$('mode').value;
  savingMode=true;
  $('mode').disabled=true;
  $('mode-feedback').hidden=false;
  $('mode-feedback').textContent='Сохранение…';
  try{
    const r=await fetch('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({mode}),signal:AbortSignal.timeout(4500)});
    if(!r.ok)throw new Error(`HTTP ${r.status}`);
    applyMode(await r.json());
    $('mode-feedback').hidden=true;
  }catch(error){
    if(latest && !selectedPeer)applyMode(latest);
    $('mode-feedback').textContent='Не удалось подтвердить сохранение. Повторите попытку.';
  }finally{savingMode=false;refresh();}
});
async function get(url){const r=await fetch(url,{signal:AbortSignal.timeout(4500)});if(!r.ok)throw new Error(`HTTP ${r.status}`);return r.json();}
let selectedPeer = "";
let viewRevision = 0;

async function refreshPeers() {
  const discovery = await get('/api/peers');
  $('peer-list').hidden = !discovery.enabled;
  const rows = $('peer-rows');
  const existing = new Map(Array.from(rows.rows, row => [row.dataset.peer, row]));
  rows.querySelector('.peer-empty')?.remove();

  for (const {id, name} of discovery.peers) {
    const row = existing.get(id) || rows.insertRow();
    existing.delete(id);
    if (!row.cells.length) {
      row.dataset.peer = id;
      row.insertCell();
      row.insertCell().textContent = id;
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = 'Перейти';
      row.insertCell().append(button);
      button.addEventListener('click', () => selectPeer(id, row.cells[0].textContent));
    }
    row.cells[0].textContent = name;
    row.querySelector('button').setAttribute('aria-label', `Перейти: ${name} (${id})`);
  }

  for (const row of existing.values()) row.remove();
  if (!rows.rows.length) {
    const cell = rows.insertRow().insertCell();
    cell.className = 'peer-empty';
    cell.colSpan = 3;
    cell.textContent = 'Другие машины пока не обнаружены';
  }
}

async function refresh() {
  if (busy) return;
  busy = true;
  const period = $('period').value;
  const peer = selectedPeer;
  const revision = viewRevision;
  const currentView = () => revision === viewRevision;
  const discovery = refreshPeers().catch(() => {});
  try {
    let status, data;
    if (peer) {
      const query = new URLSearchParams({peer, hours: period});
      ({status, history: data} = await get(`/api/peer-measurements?${query}`));
    } else {
      [status, data] = await Promise.all([get('/api/status'), get(`/api/history?hours=${period}`)]);
    }
    if (!currentView()) return;
    latest = status;
    history = data;
    if (!peer && !savingMode) applyMode(status);
    serverOffset = status.server_time - Date.now() / 1000;
    $('notice').hidden = true;
  } catch (error) {
    if (!currentView()) return;
    $('notice').textContent = peer
      ? 'Выбранный компьютер недоступен. Данные не обновляются.'
      : 'Нет связи с сервером. Данные не обновляются.';
    $('notice').hidden = false;
  } finally {
    await discovery;
    busy = false;
    if (currentView()) {
      renderResults();
      renderCharts();
    } else {
      refresh();
    }
  }
}

function selectPeer(id, name) {
  selectedPeer = id;
  viewRevision++;
  const remote = Boolean(id);
  $('measurement-heading').textContent = remote ? `${name} (${id})` : 'Этот компьютер';
  $('peer-back').hidden = !remote;
  latest = null;
  history = null;
  hideChartPoint();
  $('mode-control').hidden = remote;
  $('mode').disabled = true;
  $('mode-feedback').hidden = true;
  $('notice').textContent = 'Загрузка замеров…';
  $('notice').hidden = false;
  renderResults();
  renderCharts();
  $('measurement-heading').focus();
  refresh();
}
$('peer-back').addEventListener('click', () => selectPeer(''));
$('period').addEventListener('change', () => {
  viewRevision++;
  hideChartPoint();
  history = null;
  renderCharts();
  refresh();
});
renderResults();
renderCharts();
refresh();
setInterval(refresh, 5000);
setInterval(renderResults, 1000);
