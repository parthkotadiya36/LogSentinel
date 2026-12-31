'use strict';
const $ = id => document.getElementById(id);
const titles = {dashboard:'Activity overview',alerts:'Security alerts',events:'Event explorer'};
const limit = 25;
let active, revision=0, pageRevision=0, offset=0, stats, windowFilter, timer;
const value = id => $(id).value;
function node(tag,content,style='') {
  const el=document.createElement(tag);
  el.textContent=content??'—';
  if(style) el.className=style;
  return el;
}
function button(text,action,style) {
  const el=node('button',text,style);
  el.onclick=action;
  return el;
}
function select(id,options,preferred='') {
  const el=$(id);
  el.replaceChildren(...options.map(([key,title])=>new Option(title,key)));
  if(options.some(([key])=>key===preferred)) el.value=preferred;
}
async function api(path,params={},options={}) {
  const query=new URLSearchParams(Object.entries(params).filter(([,v])=>v!=='' && v!=null));
  const response=await fetch('/api/'+path+'?'+query,options);
  const data=await response.json();
  if(!response.ok || data.status!=='success') throw Error(data.message||'Unable to load data.');
  return data;
}
function error(e) { $('notice').textContent=e.message; }
function badge(level) {return node('span',level,'badge '+level);}
function table(id,headers,rows,empty) {
  const wrap=node('div','','scroll');
  if(!rows.length) return $(id).replaceChildren(node('p',empty));
  const tab=document.createElement('table');
  const heading=tab.createTHead().insertRow();
  for(const title of headers) heading.append(node('th',title));
  const body=tab.createTBody();
  for(const row of rows) {
    const tr=body.insertRow();
    row.forEach((v,i)=>{
      const td=tr.insertCell();
      td.dataset.label=headers[i];
      td.append(v instanceof Node?v:node('span',v||'—'));
    });
  }
  wrap.append(tab);
  $(id).replaceChildren(wrap);
}
function inspect(a) {
  $('rule-title').textContent=a.rule_name;
  const detail=$('detail');
  detail.replaceChildren(badge(a.severity),node('p',a.description),
    node('p','Recommended review'),node('strong',a.recommendation||'Review the underlying events.'),
    node('p',a.rule_id+' · '+a.timestamp+' · '+a.event_count+' events'),
    node('pre',JSON.stringify(a.evidence||{},null,2)));
  if(a.source_ip) detail.append(button('Events from this source →',()=>{
    $('inspector').close();
    filterEvents(null,a.source_ip);
  },'primary'));
  $('inspector').showModal();
}
function alertRows(id,items) {
  table(id,['Time','Severity','Detection','Source','Account','Evidence'],items.map(a=>[
    a.timestamp,badge(a.severity),a.rule_name,a.source_ip,a.target_user,button('Inspect',()=>inspect(a))
  ]),'No alerts match this selection.');
}
function bars(id,pairs,denominator,colors=false) {
  const box=$(id);
  box.replaceChildren();
  for(const [name,n] of pairs) {
    const row=node('div','','line');
    const track=node('div','','track');
    const fill=node('i','',colors?name:'');
    fill.style.width=100*n/Math.max(denominator,1)+'%';
    track.append(fill);
    row.append(node('span',colors || id==='mix' ? String(name).toLowerCase().replaceAll('_',' ') : name),track,node('b',n));
    box.append(row);
  }
  if(!pairs.length) box.append(node('p','No matching events.'));
}
function filterEvents(w,ip='') {
  windowFilter=w;
  $('query').value=ip;
  $('type').value=$('origin').value='';
  location.hash='events';
}
function overview(s,alerts) {
  const ml=s.ml;
  const ready=ml.state==='ready';
  const high=['CRITICAL','HIGH'].reduce((n,k)=>n+(s.severity_counts[k]||0),0);
  $('cards').replaceChildren();
  for(const [label,n,caption] of [
    ['Parsed events',s.total_events,(s.total_lines_read??s.total_events)+' log lines'],
    ['Rule alerts',s.total_alerts,high+' high or critical'],
    ['Unusual windows',ready?ml.unusual:'—',ml.windows+' windows evaluated'],
    ['Parser coverage',Number(s.coverage_pct).toFixed(1)+'%',s.unparsed_lines+' unparsed lines']
  ]) {
    const card=node('div','');
    card.append(node('span',label),node('strong',n),node('span',caption));
    const glyph=node('span','','metric-icon');
    const path=[
      'M3 4h18v6H3z M3 14h18v6H3z M7 7h1 M7 17h1',
      'M3 18h18l-2-4V9a7 7 0 0 0-14 0v5z M10 21h4',
      'M2 12h5l3-9 4 18 3-9h5',
      'M5 12l5 5 9-10 M22 12a10 10 0 1 1-5-8'
    ][$('cards').childElementCount];
    const ns='http://www.w3.org/2000/svg';
    const icon=document.createElementNS(ns,'svg'), line=document.createElementNS(ns,'path');
    icon.setAttribute('viewBox','0 0 24 24');
    line.setAttribute('d',path);
    icon.append(line);glyph.append(icon);card.append(glyph);
    $('cards').append(card);
  }
  let edge=0;
  const segments=['CRITICAL','HIGH','MEDIUM','LOW'].map((key,i)=>{
    const previous=edge;
    edge+=360*(s.severity_counts[key]||0)/Math.max(1,s.total_alerts);
    return ['#ff7777','#ffbc68','#b49cff','#74cee9'][i]+' '+previous+'deg '+edge+'deg';
  });
  $('ring').style.background=s.total_alerts?'conic-gradient('+segments.join(',')+')':'var(--line)';
  $('ring-count').textContent=s.total_alerts;
  $('signal').textContent=!ready?'No comparison available':ml.unusual?
    ml.unusual+' unusual '+(ml.unusual===1?'window':'windows')+' to review':'Activity near the baseline';
  $('context').textContent=ready?
    'Ranked by distance from '+ml.baseline_windows+' reference windows. Review threshold '+ml.threshold+'.':
    ml.state==='invalid_baseline'?'Choose a different run with authentication activity.':'No supported authentication windows in this run.';
  if (!value('baseline') && ready) $('context').textContent+=' Demo baseline only. Use a trusted run for real logs.';
  $('windows').replaceChildren();
  for(const w of ml.top) {
    const row=button('',()=>filterEvents(w),'window');
    row.dataset.unusual=String(w.unusual);
    const score=node('b',w.distance.toFixed(2));
    score.title='Distance from the nearest reference pattern';
    row.append(score,node('strong',w.source+' · '+w.host),
      node('span',w.start.replace('T',' ')+' · '+w.events+' events'),node('span',w.reasons.join(' • ')));
    $('windows').append(row);
  }
  if(!s.is_supported_format) $('notice').textContent='Partial parser coverage. Review unparsed lines before relying on the result.';
  const types=Object.entries(s.event_type_counts||{}).sort((a,b)=>b[1]-a[1]);
  select('type',[['','All events'],...types.map(([t])=>[t,t])],value('type'));
  bars('severity',['CRITICAL','HIGH','MEDIUM','LOW'].map(k=>[k,s.severity_counts[k]||0]),s.total_alerts,true);
  bars('mix',types.slice(0,6),s.total_events);
  for(const [id,values,key] of [['accounts',s.top_targeted_users,'username'],['sources',s.top_attacking_ips,'src_ip']]) {
    const rows=(values||[]).slice(0,5);
    bars(id,rows.map(r=>[r[key],r.count]),rows[0]?.count);
  }
  alertRows('recent',alerts);
}
async function refresh() {
  const token=++revision;
  ++pageRevision;
  clearTimeout(timer);
  $('export').disabled=true;
  $('overview').hidden=true;
  $('empty').hidden=true;
  $('alert-list').replaceChildren();
  $('event-list').replaceChildren();
  const runs=(await api('runs')).runs;
  if(token!==revision) return;
  const choices=runs.map(r=>[r.run_id,r.source_name+' · '+r.run_timestamp]);
  select('run',choices.length?choices:[['','No saved runs']],value('run'));
  const id=value('run');
  select('baseline',[['','Built-in normal activity'],...choices.filter(([key])=>key!==id)],value('baseline'));
  const params={run_id:id};
  const [summary,recent]=await Promise.all([
    api('stats',{...params,baseline_run_id:value('baseline')}),api('alerts',{...params,limit:5})
  ]);
  if(token!==revision)return;
  stats=summary.data;
  const empty=!stats.last_run&&!stats.total_events&&!stats.total_alerts;
  $('notice').textContent='';
  $('empty').hidden=!empty;
  $('overview').hidden=$('export').disabled=empty;
  if(!empty)overview(stats,recent.alerts);
  await list();
}
async function list() {
  if(active==='dashboard')return;
  const token=++pageRevision;
  const events=active==='events';
  const params=events?{search:value('query'),source_type:value('origin'),event_type:value('type')}:
    {severity:value('level'),rule_id:value('rule'),src_ip:value('ip')};
  if(events && windowFilter)Object.assign(params,{
    window_host:windowFilter.host,window_source:windowFilter.source,window_start:windowFilter.start
  });
  const id=events?'event-list':'alert-list';
  $(id).replaceChildren(node('p','Loading…'));
  const payload=await api(active,{...params,run_id:value('run'),offset,limit:limit+1});
  if(token!==pageRevision)return;
  const rows=payload[active].slice(0,limit);
  if(events) {
    table(id,['Time','Event','Account','Source','Raw log'],rows.map(e=>[
      e.timestamp,badge(e.event_type),e.username,e.src_ip,node('code',e.raw_line)
    ]),'No events match this selection.');
    if(windowFilter) $(id).prepend(button(windowFilter.start+' · '+windowFilter.source+' · Clear window ×',()=>{
      windowFilter=null;offset=0;list().catch(error);
    }));
  } else alertRows(id,rows);
  const controls=node('div','','row');
  const previous=button('← Previous',()=>{offset-=limit;list().catch(error);});
  const next=button('Next →',()=>{offset+=limit;list().catch(error);});
  previous.disabled=!offset;
  next.disabled=payload[active].length<=limit;
  controls.append(previous,node('p',rows.length?(offset+1)+'–'+(offset+rows.length):'0 results'),next);
  $(id).append(controls);
}
function navigate() {
  const name=location.hash.slice(1)||location.pathname.slice(1);
  active=Object.hasOwn(titles,name)?name:'dashboard';
  offset=0;
  if(active!=='events')windowFilter=null;
  for(const id in titles)$(id).hidden=id!==active;
  for(const a of document.querySelectorAll('nav a')) {
    if(a.hash==='#'+active)a.setAttribute('aria-current','page');
    else a.removeAttribute('aria-current');
  }
  $('title').textContent=titles[active];
  $('subtitle').textContent={
    dashboard:'Review authentication patterns and rule alerts for this run.',
    alerts:'Filter detections and inspect the evidence behind each rule.',
    events:'Search the original log lines for the selected analysis.'
  }[active];
  window.scrollTo(0,0);
}
async function analyze() {
  const source=value('scenario');
  const upload=source==='upload';
  const payload=source==='public'?{source_type:'PUBLIC_DATASET',public_dataset:'openssh_sample.log'}:
    {source_type:'SAMPLE_LOG',sample:source};
  $('submit').disabled=$('try').disabled=true;
  $('problem').textContent='';
  try {
    const res=await api(upload?'analyze-upload':'scan',{},upload?
      {method:'POST',body:new FormData($('analyze'))}:
      {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
    $('input').close();
    $('analyze').reset();
    $('scenario').onchange();
    select('run',[[res.metrics.run_id,res.metrics.log_source]]);
    $('baseline').value='';
    clearFilters();
    history.replaceState(null,'','#dashboard');
    navigate();
    await refresh();
  } catch(e) {
    if($('input').open)$('problem').textContent=e.message;
    else error(e);
  } finally { $('submit').disabled=$('try').disabled=false; }
}
function clearFilters() {
  offset=0;windowFilter=null;
  for(const el of document.querySelectorAll('.filters input,.filters select')) el.value='';
}
$('new').onclick=()=>{$('problem').textContent='';$('input').showModal();};
$('try').onclick=()=>{$('scenario').value='mixed';analyze();};
for(const el of document.querySelectorAll('[data-close]'))el.onclick=()=>el.closest('dialog').close();
$('scenario').onchange=()=>{
  $('upload').hidden=value('scenario')!=='upload';
  $('analyze').elements.file.required=!$('upload').hidden;
};
$('analyze').onsubmit=e=>{e.preventDefault();analyze();};
$('reset').onclick=async()=>{
  if(!confirm('Delete all stored runs, events and alerts from this database?'))return;
  try {await api('reset',{},{method:'POST'});clearFilters();await refresh();}catch(e){error(e);}
};
$('refresh').onclick=()=>refresh().catch(error);
$('run').onchange=()=>{clearFilters();refresh().catch(error);};
$('baseline').onchange=()=>refresh().catch(error);
$('export').onclick=()=>{
  const {total_events,total_alerts,severity_counts,event_type_counts,coverage_pct,ml}=stats;
  const {model,windows,unusual,baseline_windows,threshold,state}=ml;
  const payload={total_events,total_alerts,severity_counts,event_type_counts,coverage_pct,
    behavior:{model,windows,unusual,baseline_windows,threshold,state}};
  const a=node('a','');
  a.href=URL.createObjectURL(new Blob([JSON.stringify(payload,null,2)],{type:'application/json'}));
  a.download='logsentinel-summary.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
};
for(const el of document.querySelectorAll('.filters input,.filters select'))el.oninput=()=>{
  clearTimeout(timer);offset=0;timer=setTimeout(()=>list().catch(error),160);
};
document.querySelector('.skip').onclick=e=>{
  e.preventDefault();$('content').tabIndex=-1;$('content').focus();
};
window.onhashchange=()=>{navigate();refresh().catch(error);};
navigate();
refresh().catch(error);
