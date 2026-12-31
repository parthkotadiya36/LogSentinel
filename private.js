'use strict';
// Build inserts only the normal sample's count vectors and model settings.
const model = /*MODEL*/null;
const months = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(' ');
const pad = n => String(n).padStart(2, '0');

function bucket(stamp) {
  if (!/^\d/.test(stamp)) {
    const [month, day, clock] = stamp.split(/\s+/);
    stamp = new Date().getUTCFullYear()+'-'+pad(months.indexOf(month)+1)+'-'+pad(day)+'T'+clock;
  }
  const date = new Date(stamp.slice(0,10)+'T00:00:00Z');
  if (!Number.isFinite(+date) || date.toISOString().slice(0,10)!==stamp.slice(0,10) ||
      Number(stamp.slice(11,13))>23) return null;
  const ms = Date.parse(/[Z+-]/.test(stamp.slice(19)) ? stamp : stamp+'Z');
  if (!Number.isFinite(ms)) return null;
  return new Date(Math.floor(ms/300000)*300000).toISOString().slice(0,19);
}

function parse(line) {
  const match = /^(\w{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?)\s+(\S+)\s+([^:\s]+):\s+(.+)$/.exec(line);
  if (!match) return;
  const [,stamp,host,service,msg] = match;
  const start = bucket(stamp);
  if (!start) return;
  const event = (kind,user,source) => ({start,host,kind,user,source:source || 'local'});
  let m;
  if (/^sshd(?:-session)?(?:\[|$)/i.test(service)) {
    m = /^Failed password for (invalid user )?(\S+) from (\S+)/.exec(msg);
    if (m) return event(m[1]?1:0,m[2],m[3]);
    m = /^Invalid user (\S+) from (\S+)/.exec(msg);
    if (m) return event(1,m[1],m[2]);
    m = /^Accepted \S+ for (\S+) from (\S+)/.exec(msg);
    if (m) return event(2,m[1],m[2]);
  }
  if (/^sudo(?:\[|$)/i.test(service)) {
    m = /^(\S+)\s*:\s*(.+)$/.exec(msg);
    if (m && /^(?:\d+ incorrect password attempts?|user NOT in sudoers|pam_unix\(sudo:auth\): authentication failure)/.test(m[2]))
      return event(3,m[1]);
    if (m && m[2].startsWith('TTY=') && m[2].includes('COMMAND=')) return event(4,m[1]);
  }
  if (msg.includes('pam_unix') && msg.includes('authentication failure;'))
    return event(0,/\buser=(\S+)/.exec(msg)?.[1],/\brhost=(\S+)/.exec(msg)?.[1]);
  if (msg.includes('check pass; user unknown')) return event(1);
}

function group(text) {
  if (text.includes('\0')) throw Error('Binary file detected. Choose a UTF-8 text log.');
  const lines = text.split(/\r\n?|\n/);
  if (!lines.at(-1)) lines.pop();
  if (lines.length>50000) throw Error('Choose a shorter log with up to 50,000 lines.');
  const groups = new Map();
  let used = 0;
  for (let i=0;i<lines.length;i++) {
    if (lines[i].length>8192) throw Error('A line exceeds 8,192 characters. Choose a shorter excerpt.');
    const e = parse(lines[i].trim());
    if (!e) continue;
    used++;
    const {start,host,source} = e;
    const key = JSON.stringify([start,host,source]);
    if (!groups.has(key)) groups.set(key,{start,host,source,counts:[0,0,0,0,0,0],users:new Set(),lines:[]});
    const w = groups.get(key);
    w.counts[e.kind]++;
    if (e.user) w.users.add(e.user);
    w.counts[5] = w.users.size;
    w.lines.push(i+1);
  }
  const windows = [...groups.values()];
  for (const w of windows) delete w.users;
  return {windows,used,ignored:lines.length-used};
}

const transform = counts => counts.map(n=>Math.log2(1+n));
function compare(a,b) {
  for (let i=0;i<a.length;i++) if (a[i]!==b[i]) return a[i]<b[i]?-1:1;
  return 0;
}

function predict(windows, baseline) {
  const freq = new Map();
  for (const counts of baseline) {
    const key = counts.join(',');
    if (!freq.has(key)) freq.set(key,{counts,n:0,vector:transform(counts)});
    freq.get(key).n++;
  }
  const patterns = [...freq.values()].sort((a,b)=>b.n-a.n || compare(a.counts,b.counts)).slice(0,model.maximum);
  if (!patterns.length) throw Error('No supported events in the baseline.');
  const cache = new Map();
  for (const w of windows) {
    const key = w.counts.join(',');
    if (!cache.has(key)) {
      const vector = transform(w.counts);
      let best = Infinity, nearest;
      for (const pattern of patterns) {
        let squared = 0;
        for (let i=0;i<6;i++) squared += (vector[i]-pattern.vector[i])**2;
        if (squared<best) { best=squared; nearest=pattern; }
      }
      const distance = Math.sqrt(best);
      cache.set(key,{distance:Number(distance.toFixed(3)),unusual:distance>=model.threshold,reference:nearest.counts});
    }
    Object.assign(w,cache.get(key));
  }
  return windows.sort((a,b)=>b.distance-a.distance || compare([a.start,a.host,a.source],[b.start,b.host,b.source]));
}

const el = id => document.getElementById(id);
const node = (tag,text) => {
  const item = document.createElement(tag);
  item.textContent = text;
  return item;
};
let results=[], page=0, version=0;
const pageSize=8;
function render() {
  const list=el('ranked');
  list.replaceChildren();
  for (const row of results.slice(page*pageSize,(page+1)*pageSize)) {
    const panel=node('article','');
    panel.className='result'+(row.unusual?' flag':'');
    const head=node('div','');
    head.className='score';
    head.append(node('strong',row.source+' · '+row.host),
      node('b',(row.unusual?'Review':'Near baseline')+' · '+row.distance.toFixed(3)));
    const deltas=model.features.map((name,i)=>({i,name,delta:Math.abs(Math.log2(1+row.counts[i])-Math.log2(1+row.reference[i]))}));
    const reason=deltas.filter(d=>d.delta).sort((a,b)=>b.delta-a.delta).slice(0,3)
      .map(({i,name})=>name+' '+row.counts[i]+' vs '+row.reference[i]).join(' · ');
    const details=node('details','');
    details.append(node('summary','Inspect counts and line numbers'));
    for (const [i,name] of model.features.entries()) details.append(node('p',name+' · '+row.counts[i]+' observed / '+row.reference[i]+' reference'));
    details.append(node('p','Source lines · '+row.lines.join(', ')));
    panel.append(head,node('p',row.start.replace('T',' ')+' UTC · '+row.lines.length+' events'),
      node('p',reason || 'Matches a baseline pattern'),details);
    list.append(panel);
  }
  el('page').textContent=(page+1)+' / '+Math.ceil(results.length/pageSize);
  el('prev').disabled=!page;
  el('next').disabled=(page+1)*pageSize>=results.length;
}

async function read(file,role) {
  if (file.size>5*1024*1024) throw Error(role+' exceeds 5 MiB.');
  let text;
  try { text=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer()); }
  catch { throw Error('Cannot read '+role+'. Choose a UTF-8 text file.'); }
  const parsed=group(text);
  if (!parsed.used) throw Error('No supported SSH or sudo events found in '+role+'. Check the log format below.');
  return parsed;
}

function reset(clearFiles=true) {
  version++;
  results=[];
  page=0;
  for (const id of ['ranked','numbers','headline','caption','page','status']) el(id).replaceChildren();
  el('report').hidden=true;
  el('analyze').disabled=false;
  if (clearFiles) for (const id of ['target','reference']) el(id).value='';
}
el('target').onchange=el('reference').onchange=()=>reset(false);
el('clear').onclick=()=>{reset();el('status').textContent='Files and results cleared.';};
window.addEventListener('pagehide',()=>reset());
el('prev').onclick=()=>{page--;render();el('headline').scrollIntoView();};
el('next').onclick=()=>{page++;render();el('headline').scrollIntoView();};
el('analyze').onclick=async()=>{
  reset(false);
  const token=version;
  const target=el('target').files[0], ref=el('reference').files[0];
  if (!target) {el('status').textContent='Choose an activity log first.';return;}
  el('analyze').disabled=true;
  el('status').textContent='Reading on this device…';
  try {
    const activity=await read(target,'activity log');
    if (token!==version) return;
    const trusted=ref ? await read(ref,'baseline') : null;
    if (token!==version) return;
    const baseline=trusted ? trusted.windows.map(w=>w.counts) : model.normal;
    if (trusted && target.size===ref.size) {
      const [a,b]=await Promise.all([target.text(),ref.text()]);
      if (token!==version) return;
      if (a===b) throw Error('Use a different trusted log as the baseline.');
    }
    results=predict(activity.windows,baseline);
    const flagged=results.filter(w=>w.unusual).length;
    for (const [label,n] of [['Events used',activity.used],['Windows',results.length],['Unusual',flagged]]) {
      const tile=node('div',label);
      tile.append(node('b',n));
      el('numbers').append(tile);
    }
    el('headline').textContent=flagged?'Review unusual activity':'Activity near the baseline';
    el('caption').textContent=(trusted?'Your baseline':'Small demo baseline')+' · '+baseline.length+
      ' reference windows · Review threshold '+model.threshold+'. Excluded activity lines · '+activity.ignored+'. '+
      (trusted?'Excluded baseline lines · '+trusted.ignored+'.':'Choose a trusted baseline for meaningful results.');
    render();
    el('status').textContent='Analysis complete. No raw log lines are displayed.';
    el('report').hidden=false;
  } catch (err) {
    if (token===version) el('status').textContent=err.message;
  } finally { if (token===version) el('analyze').disabled=false; }
};
