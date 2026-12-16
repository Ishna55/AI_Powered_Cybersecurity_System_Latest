const API=location.port==='5000'?location.origin:'http://127.0.0.1:5000';
const $=id=>document.getElementById(id);
const esc=value=>String(value??'').replace(/[&<>"']/g,char=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
const delay=milliseconds=>new Promise(resolve=>window.setTimeout(resolve,milliseconds));
const SCENARIOS={
  suspicious_sms:{eventType:'sms',fields:[['message','Synthetic SMS text','textarea','Your test account is locked. Verify with a one-time code to restore access.']]},
  phishing_url:{eventType:'url',fields:[['url','Reserved test URL','input','https://example.invalid/suspicious-login']]},
  suspicious_call_pattern:{eventType:'call',fields:[['phone','Synthetic phone pattern','input','+15555550199']]},
  repeated_request:{eventType:'sms',fields:[['message','Harmless repeated health-check text','textarea','Automated local health-check request: provide the current service status.']]},
  multiple_threat_events:{eventType:'multiple',fields:[['message','Synthetic SMS text','textarea','Your test account needs review. Verify the status through the official app.'],['url','Reserved test URL','input','https://example.invalid/account-check'],['phone','Synthetic phone pattern','input','+15555550199']]},
  unknown_activity:{eventType:'unknown',fields:[['activity','Unclassified activity label','input','local_test_activity_without_detector']]}
};
let running=false;
let protectionEnabled=false;
let stopRequested=false;
let logItems=[];

async function request(path,options={}){
  const key=localStorage.getItem('sentinelApiKey')||'';
  let response;
  try{
    response=await fetch(API+path,{...options,headers:{...(options.body?{'Content-Type':'application/json'}:{}),...(key?{'X-Sentinel-Key':key}:{}),...(options.headers||{})}});
  }catch(error){throw new Error(`Cannot connect to ${API}. Start the Flask server and open this page from the same laptop.`)}
  const body=await response.json().catch(()=>({}));
  return {response,body};
}

function selectedScenario(){return document.querySelector('input[name="scenario"]:checked').value}
function renderFields(){
  const config=SCENARIOS[selectedScenario()];
  $('scenario-details').innerHTML=config.fields.map(([name,label,kind,value])=>{
    const field=kind==='textarea'
      ?`<textarea id="payload-${name}" rows="3" maxlength="10000">${esc(value)}</textarea>`
      :`<input id="payload-${name}" maxlength="${name==='url'?2048:500}" value="${esc(value)}">`;
    return `<label for="payload-${name}">${esc(label)}${field}</label>`;
  }).join('');
}

function updateLogs(){
  $('simulation-logs').innerHTML=logItems.length?logItems.map(item=>`<tr>
    <td>${esc(item.time)}</td><td>${esc(item.scenario.replaceAll('_',' '))}</td><td>${esc(item.eventType)}</td>
    <td class="${item.transmitted?'log-success':'log-failure'}">${item.transmitted?'TRANSMITTED':'REJECTED / FAILED'}</td>
    <td>${esc(item.result)}</td></tr>`).join(''):'<tr><td colspan="5" class="empty">No simulation started in this session.</td></tr>';
}

function addLog(item){logItems.unshift(item);logItems=logItems.slice(0,100);updateLogs()}

async function refreshConnection(){
  try{
    const {response,body}=await request('/api/auto-protection/status?role=simulator');
    if(!response.ok)throw new Error(response.status===401?'API key required. Save the configured key below.':body.error||'Backend request failed.');
    protectionEnabled=Boolean(body.enabled);
    $('api-dot').classList.remove('offline');
    $('api-label').textContent='Backend connected';
    $('defender-dot').classList.remove('offline');
    $('defender-state').textContent='Reachable';
    $('defender-detail').textContent=body.enabled?'Auto Detection is ON':'Auto Detection is OFF';
    $('simulator-dot').classList.remove('offline');
    $('simulator-state').textContent=running?'Simulation running':'Connected';
    $('simulator-detail').textContent=`Heartbeat sent · ${new Date().toLocaleTimeString()}`;
    if(!body.enabled&&!running)$('simulator-message').textContent='Auto Detection is disabled. Enable it from the Defender dashboard before transmitting events.';
    else if(!running)$('simulator-message').textContent=`Ready · backend accepts at most ${body.event_limit_per_minute} events per minute.`;
  }catch(error){
    protectionEnabled=false;
    $('api-dot').classList.add('offline');
    $('api-label').textContent='Backend unavailable';
    $('defender-dot').classList.add('offline');
    $('defender-state').textContent='Disconnected';
    $('defender-detail').textContent=error.message;
    $('simulator-dot').classList.add('offline');
    $('simulator-state').textContent='Waiting for backend';
    $('simulator-detail').textContent='Connection retrying';
    $('simulator-message').textContent=error.message;
  }
}

function buildEvent(scenario){
  const config=SCENARIOS[scenario];
  const payload={};
  for(const [name] of config.fields){
    const value=$(`payload-${name}`).value.trim();
    if(!value)throw new Error(`Enter a value for ${name}.`);
    payload[name]=value;
  }
  return {source:'Attacker Simulator',scenario,event_type:config.eventType,payload,simulation:true};
}

async function transmit(scenario,index,total){
  let event;
  try{event=buildEvent(scenario)}catch(error){$('simulator-message').textContent=error.message;return false}
  $('simulator-message').textContent=`Transmitting event ${index} of ${total} to local Defender…`;
  try{
    const {response,body}=await request('/api/auto-protection/event',{method:'POST',body:JSON.stringify(event)});
    const time=new Date().toLocaleTimeString();
    if(response.status===503&&body.event_id){
      addLog({time,scenario,eventType:event.event_type,transmitted:true,result:'Saved; analysis unavailable or unclassified (not marked safe)'});
      $('simulator-message').textContent=`Event ${index} saved, but could not be reliably classified.`;
      return true;
    }
    if(!response.ok){
      addLog({time,scenario,eventType:event.event_type,transmitted:false,result:body.error||`Server rejected event (${response.status})`});
      $('simulator-message').textContent=body.error||`Server rejected event (${response.status}).`;
      return false;
    }
    addLog({time,scenario,eventType:event.event_type,transmitted:true,result:`${body.threat_level} · ${body.risk_score??'—'}/100 · ${body.classification}`});
    $('simulator-message').textContent=`Event ${index} received by Defender · ${body.threat_level} · score ${body.risk_score??'—'}/100.`;
    return true;
  }catch(error){
    addLog({time:new Date().toLocaleTimeString(),scenario,eventType:event.event_type,transmitted:false,result:error.message});
    $('simulator-message').textContent=error.message;
    return false;
  }
}

async function startSimulation(){
  if(running)return;
  if(!protectionEnabled){
    $('simulator-message').textContent='Auto Detection is disabled. Enable it in the Defender dashboard first.';
    return;
  }
  const scenario=selectedScenario();
  const total=Math.min(5,Math.max(1,Number($('event-count').value)||1));
  try{buildEvent(scenario)}catch(error){$('simulator-message').textContent=error.message;return}
  running=true;
  stopRequested=false;
  $('start-simulation').disabled=true;
  $('stop-simulation').disabled=false;
  $('simulator-state').textContent='Simulation running';
  for(let index=1;index<=total&&running;index++){
    const sent=await transmit(scenario,index,total);
    if(!sent)break;
    if(index<total&&running)await delay(1100);
  }
  running=false;
  $('start-simulation').disabled=false;
  $('stop-simulation').disabled=true;
  $('simulator-state').textContent='Connected';
  if(stopRequested)$('simulator-message').textContent='Simulation stopped after the current request.';
  await refreshConnection();
}

document.addEventListener('DOMContentLoaded',()=>{
  $('simulator-api-key').value=localStorage.getItem('sentinelApiKey')||'';
  renderFields();
  document.querySelectorAll('input[name="scenario"]').forEach(input=>input.addEventListener('change',()=>{
    document.querySelectorAll('.scenario-card').forEach(card=>card.classList.toggle('selected',card.contains(input)));
    renderFields();
  }));
  $('start-simulation').addEventListener('click',startSimulation);
  $('stop-simulation').addEventListener('click',()=>{
    running=false;
    stopRequested=true;
    $('simulator-message').textContent='Stopping after the current local request…';
  });
  $('clear-log').addEventListener('click',()=>{logItems=[];updateLogs()});
  $('save-simulator-key').addEventListener('click',()=>{
    localStorage.setItem('sentinelApiKey',$('simulator-api-key').value.trim());
    $('simulator-message').textContent='API key saved in this browser for localhost requests.';
    refreshConnection();
  });
  refreshConnection();
  window.setInterval(refreshConnection,5000);
});
