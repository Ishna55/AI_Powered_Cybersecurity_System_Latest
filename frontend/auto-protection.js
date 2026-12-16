const API=location.port==='5000'?location.origin:'http://127.0.0.1:5000';
const $=id=>document.getElementById(id);
const esc=value=>String(value??'').replace(/[&<>"']/g,char=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
const date=value=>{const parsed=new Date(value);return value&&!Number.isNaN(parsed.getTime())?parsed.toLocaleString():'—'};
const riskClass=value=>{const level=String(value||'unknown').toLowerCase();return level==='critical'?'risk-critical':['low','medium','high'].includes(level)?`risk-${level}`:'risk-unknown'};
const detailLabels={message:'Message',url:'Link',phone:'Phone number',activity:'Activity'};
let currentStatus=null;
let historyOffset=0;
let refreshInProgress=false;
const HISTORY_PAGE_SIZE=20;

async function api(path,options={}){
  const key=localStorage.getItem('sentinelApiKey')||'';
  let response;
  try{
    response=await fetch(API+path,{...options,headers:{...(options.body?{'Content-Type':'application/json'}:{}),...(key?{'X-Sentinel-Key':key}:{}),...(options.headers||{})}});
  }catch(error){
    throw new Error(`Cannot connect to Flask at ${API}. Start the backend with python app.py.`);
  }
  const body=await response.json().catch(()=>({}));
  if(!response.ok)throw new Error(response.status===401?'Unauthorized. Save the configured Sentinel API key.':body.error||`Request failed (${response.status}).`);
  return body;
}

function showConnection(connected,lastSeen){
  $('backend-dot').classList.toggle('offline',!connected);
  $('api-dot').classList.toggle('offline',!connected);
  $('api-label').textContent=connected?'Local API connected':'API offline';
  $('api-detail').textContent=connected?'Flask service online':'Connection failed';
  $('backend-state').textContent=connected?'Connected':'Disconnected';
  $('backend-time').textContent=lastSeen?`Checked ${date(lastSeen)}`:'localhost Flask API';
}

function showProtection(status){
  currentStatus=status;
  $('auto-toggle').checked=Boolean(status.enabled);
  $('auto-toggle-label').textContent=status.enabled?'ON':'OFF';
  $('feature-sms').checked=Boolean(status.features?.sms);
  $('feature-urls').checked=Boolean(status.features?.urls);
  $('feature-calls').checked=Boolean(status.features?.calls);
  $('protection-message').textContent=status.enabled
    ?`Auto Detection is ON. Simulator endpoint is limited to ${status.event_limit_per_minute} events per minute.`
    :'Auto Detection is OFF. Enable it before starting a simulation.';
  const online=Boolean(status.simulator_connected);
  $('simulator-dot').classList.toggle('offline',!online);
  $('simulator-state').textContent=online?'Connected':'Not connected';
  $('simulator-time').textContent=status.simulator_last_seen
    ?`Last heartbeat ${date(status.simulator_last_seen)}`
    :'Waiting for simulator heartbeat';
}

function renderEventDetails(item){
  const details=item.details&&typeof item.details==='object'?item.details:{};
  const entries=Object.entries(details).filter(([key,value])=>
    Object.prototype.hasOwnProperty.call(detailLabels,key)&&typeof value==='string'
  );
  if(!entries.length){
    return '<div class="auto-event-details"><p>Input details are unavailable for this older event.</p></div>';
  }
  return `<div class="auto-event-details">${entries.map(([key,value])=>
    `<p><b>${detailLabels[key]}:</b> ${esc(value)}</p>`
  ).join('')}</div>`;
}

function renderFeed(items,total,flaggedTotal){
  $('event-total').textContent=total;
  $('threat-total').textContent=flaggedTotal;
  if(!items.length){
    $('auto-event-feed').innerHTML='<p class="empty">No simulation events recorded yet.</p>';
    $('latest-score').textContent='—';
    $('latest-level').textContent='No event received';
    $('latest-time').textContent='—';
    $('latest-scenario').textContent='Waiting for events';
    return;
  }
  $('auto-event-feed').innerHTML=items.map(item=>`
    <article class="auto-event-card">
      <div class="auto-event-card-head"><div><div class="eyebrow">${esc(item.scenario.replaceAll('_',' '))} · ${esc(item.event_type)}</div><h3>${esc(item.classification)}</h3></div><span class="risk ${riskClass(item.threat_level)}">${esc(item.threat_level)}</span></div>
      <div class="auto-event-meta"><span>Risk score: <b>${item.risk_score==null?'—':esc(item.risk_score)}/100</b></span><span>Received: ${esc(date(item.received_at))}</span><span>Status: ${esc(item.processing_status)}</span><span>Event: ${esc(item.event_uuid)}</span></div>
      ${renderEventDetails(item)}
      <p class="auto-event-analysis"><b>AI analysis:</b> ${esc(item.analysis||'No additional analysis supplied.')}</p>
      <p class="auto-event-action"><b>Recommended action:</b> ${esc(item.recommended_action)}</p>
    </article>`).join('');
  const latest=items[0];
  $('latest-score').textContent=latest.risk_score==null?'—':`${latest.risk_score}/100`;
  $('latest-level').textContent=`${latest.threat_level} · ${latest.classification}`;
  $('latest-time').textContent=date(latest.received_at);
  $('latest-scenario').textContent=latest.scenario.replaceAll('_',' ');
}

function renderHistory(items,total){
  $('history-count').textContent=`${total} RECORDS`;
  $('auto-history-rows').innerHTML=items.length?items.map(item=>`<tr>
    <td>${esc(date(item.received_at))}</td><td>${esc(item.scenario.replaceAll('_',' '))}</td><td>${esc(item.event_type)}</td>
    <td class="score">${item.risk_score==null?'—':esc(item.risk_score)}</td>
    <td><span class="risk ${riskClass(item.threat_level)}">${esc(item.threat_level)}</span></td>
    <td class="auto-history-details">${renderEventDetails(item)}</td>
    <td class="auto-history-classification">${esc(item.classification)}<small>${esc(item.processing_status)}</small></td>
    </tr>`).join(''):'<tr><td colspan="7" class="empty">No records on this page.</td></tr>';
  const currentPage=Math.floor(historyOffset/HISTORY_PAGE_SIZE)+1;
  const pageCount=Math.max(1,Math.ceil(total/HISTORY_PAGE_SIZE));
  $('history-page-label').textContent=`Page ${currentPage} of ${pageCount}`;
  $('history-prev').disabled=historyOffset===0;
  $('history-next').disabled=historyOffset+HISTORY_PAGE_SIZE>=total;
}

async function refresh(){
  if(refreshInProgress)return;
  refreshInProgress=true;
  const refreshButton=$('refresh-events');
  refreshButton.disabled=true;
  refreshButton.textContent='Refreshing…';
  try{
    const [data,history]=await Promise.all([
      api('/api/auto-protection/events'),
      api(`/api/auto-protection/history?limit=${HISTORY_PAGE_SIZE}&offset=${historyOffset}`)
    ]);
    showConnection(true,new Date().toISOString());
    showProtection(data.status);
    renderFeed(data.items||[],data.total||0,data.flagged_total||0);
    renderHistory(history.items||[],history.total||0);
    $('feed-status').textContent=`${data.total||0} saved event${data.total===1?'':'s'} · Updated ${new Date().toLocaleTimeString()}`;
  }catch(error){
    showConnection(false);
    $('feed-status').textContent=error.message;
    $('protection-message').textContent=error.message;
  }finally{
    refreshInProgress=false;
    refreshButton.disabled=false;
    refreshButton.textContent='Refresh now';
  }
}

async function updateProtection(enabled){
  const features={sms:$('feature-sms').checked,urls:$('feature-urls').checked,calls:$('feature-calls').checked};
  $('protection-message').textContent='Updating Auto Detection…';
  try{
    const status=await api('/api/auto-protection/toggle',{method:'POST',body:JSON.stringify({enabled,features})});
    showProtection({...status,event_limit_per_minute:currentStatus?.event_limit_per_minute||30});
  }catch(error){
    $('protection-message').textContent=error.message;
    await refresh();
  }
}

document.addEventListener('DOMContentLoaded',()=>{
  $('api-key').value=localStorage.getItem('sentinelApiKey')||'';
  $('save-api-key').addEventListener('click',()=>{
    localStorage.setItem('sentinelApiKey',$('api-key').value.trim());
    $('protection-message').textContent='API key saved in this browser for localhost requests.';
    refresh();
  });
  $('auto-toggle').addEventListener('change',event=>updateProtection(event.target.checked));
  $('refresh-events').addEventListener('click',refresh);
  ['sms','urls','calls'].forEach(feature=>$(`feature-${feature}`).addEventListener('change',()=>updateProtection(Boolean(currentStatus?.enabled))));
  $('history-prev').addEventListener('click',()=>{historyOffset=Math.max(0,historyOffset-HISTORY_PAGE_SIZE);refresh()});
  $('history-next').addEventListener('click',()=>{historyOffset+=HISTORY_PAGE_SIZE;refresh()});
  refresh();
  window.setInterval(refresh,3000);
});
