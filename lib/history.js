"use strict";
const $ = id => document.getElementById(id);
const {fleet: data, catalog, labels, reasons} = JSON.parse($("payload").textContent);
const cycles = data.cycles, platforms = data.platforms, nodes = Object.keys(platforms);
const controls = Object.keys(catalog).filter(k => k !== "report");
const names = {ok:"In policy",drift:"Drift",missing:"Missing",stale:"Stale",unknown:"Unknown",skip:"Unmanaged",platform:"OS mismatch",policy:"Policy mismatch",reused:"Repeated"};
const active = ["first","new","ongoing","reopened"];
const icons = {
  print:"M6 9V3h12v6M6 17H3V9h18v8h-3M6 14h12v7H6z",
  export:"M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5",
  next:"m9 5 7 7-7 7",prev:"m15 5-7 7 7 7",close:"M5 5l14 14M5 19 19 5",
  search:"M20 20l-5-5M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0",
  open:"M12 3 2 21h20L12 3zm0 6v5m0 3v.1",
  gap:"M12 7v5l3 2M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0",
  unverified:"M8 8a4 4 0 1 1 6 3.5c-1.5.8-2 1.7-2 3M12 18v.2M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0",
  resolved:"m7 12 3 3 7-7M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0",
  server:"M4 3h16v7H4zM4 14h16v7H4zM8 6.5h.1M8 17.5h.1"
};
const pageSize=20;
let index=cycles.length-1, mode="findings", filtered=[], page=0;
const current=()=>cycles[index];
const system=n=>platforms[n]==="ubuntu"?"Ubuntu":"Windows";
const el=(tag,cls="",text="")=>{
  const e=document.createElement(tag);
  e.className=cls;e.textContent=text;return e;
};
function icon(key,size=17) {
  const ns="http://www.w3.org/2000/svg";
  const svg=document.createElementNS(ns,"svg"),path=document.createElementNS(ns,"path");
  for(const [k,v] of Object.entries({viewBox:"0 0 24 24",width:size,height:size,stroke:"currentColor",fill:"none","stroke-width":1.7,"stroke-linecap":"round","stroke-linejoin":"round","aria-hidden":"true"})) svg.setAttribute(k,v);
  path.setAttribute("d",icons[key]);svg.append(path);return svg;
}
function date(t,full=false) {
  if(!t)return "—";
  const d=new Date(t);
  const day=d.toLocaleDateString("en-GB",{day:"2-digit",month:"short",timeZone:"UTC"});
  return full?day+" "+t.slice(0,4)+" · "+t.slice(11,19)+" UTC":day;
}
function options(id,items) {
  const field=$(id);
  field.replaceChildren();
  for(const [key,label] of items)field.add(new Option(label,key));
}
function pill(state) {
  const p=el("span","pill "+state);
  p.append(el("i","dot"),labels[state]||names[state]);return p;
}
function verdict(i,node,check) {
  const row=cycles[i].hosts[node];
  if(row.flags.length)return row.flags[0];
  return check==="report" ? row.status : row.checks[check]||"missing";
}
function tone(value) {
  return ["ok","drift","skip"].includes(value)?value:"unknown";
}
function strip(node,key) {
  const bar=el("div","strip");
  const start=Math.max(0,index-29);
  const descriptions=[];
  for(let i=start;i<=index;i++) {
    const state=verdict(i,node,key),b=el("span","block "+tone(state));
    b.title=date(cycles[i].at,true)+" · "+names[state];
    descriptions.push(b.title);bar.append(b);
  }
  bar.setAttribute("aria-label",descriptions.join(". "));bar.setAttribute("role","img");
  return bar;
}
function summary(i) {
  const s=cycles[i].servers;
  return date(cycles[i].at,true)+"   ·   "+s.ok+" in policy, "+s.drift+" drift, "+(nodes.length-s.ok-s.drift)+" incomplete";
}
function chart() {
  const bars=$("bars");
  bars.replaceChildren();
  const count=cycles.length, total=nodes.length;
  const width=bars.getBoundingClientRect().width;
  const ticks=Math.max(2,Math.floor(width/53));
  const sameDay=cycles[0].at.slice(0,10)===cycles[count-1].at.slice(0,10);
  const dense=width/count<10;
  bars.style.gap=dense?"0":"2px";
  $("max").textContent=total;
  $("half").textContent=total>2?total/2:"";
  cycles.forEach((c,i)=>{
    const b=el("button","bar"),stack=el("div","stack");
    b.setAttribute("aria-label",summary(i));b.setAttribute("aria-pressed",i===index);
    b.title=summary(i);
    const sizes=[[total-c.servers.ok-c.servers.drift,"amber"],[c.servers.drift,"red"],[c.servers.ok,"mint"]];
    for(const [n,color] of sizes) {
      if(!n)continue;
      const seg=el("span");seg.style.height=(n/total*100)+"%";seg.style.background="var(--"+color+")";
      stack.append(seg);
    }
    const stride=Math.ceil((count-1)/(ticks-1));
    const show=i===count-1 || (i%stride===0 && count-1-i>=stride);
    const tick=el("small","",show?(sameDay?c.at.slice(11,16):date(c.at)):"");
    if(i===0)tick.style.alignSelf="flex-start";
    if(i===count-1)tick.style.alignSelf="flex-end";
    if(dense)stack.style.width="78%";
    b.append(stack,tick);
    b.onpointerenter=b.onfocus=()=>{$("hint").textContent=summary(i)};
    b.onpointerleave=b.onblur=()=>{$("hint").textContent=summary(index)};
    b.onclick=()=>{selectCycle(i);bars.children[i].focus({preventScroll:true})};
    bars.append(b);
  });
  $("hint").textContent=summary(index);
}
function selectCycle(i) {
  index=i;page=0;$("cycle").value=String(i);
  const c=current(),n=c.counts,s=c.servers;
  const portion=s.ok/nodes.length;
  $("score").textContent=portion<1&&portion>=.995?"<100%":Math.round(portion*100)+"%";
  $("scoreNote").textContent=s.ok+" of "+nodes.length+" servers in policy";
  $("range").textContent="Selected audit   ·   "+date(c.at,true);
  $("printStamp").textContent=$("trust").textContent+" · "+date(c.at,true);
  $("findingTotal").textContent=c.findings.length;
  $("serverTotal").textContent=nodes.length;
  $("metrics").replaceChildren();
  const stats=[
    ["open",n.open,"Open drift",n.new+" new, "+n.reopened+" reopened, "+n.ongoing+" ongoing"+(n.first?", "+n.first+" first observed":"")],
    ["resolved",n.resolved,"Resolved","Confirmed by a later passing check"],
    ["unverified",n.unverified,"Unverified","Earlier drift awaiting a fresh result"],
    ["gap",n.gap,"Evidence gaps","Incomplete or mismatched evidence"]
  ];
  for(const [key,value,title,desc] of stats){
    const b=el("button","metric"),m=el("span","mark "+key),body=el("span");
    b.dataset.filter=key;
    m.append(icon(key,19));body.append(el("strong","",title),el("small","",desc));
    b.append(m,body,el("b","",value),icon("next",15));
    b.onclick=()=>setMode("findings",key,true);
    $("metrics").append(b);
  }
  chart();render();
}
function setMode(next,status="all",jump=false) {
  mode=next;
  for(const m of ["findings","servers"])$(m).setAttribute("aria-pressed",m===mode);
  const statuses=mode==="findings"?[["open","Open drift"],...Object.entries(labels)]:Object.entries(names).slice(0,5);
  options("filter",[["all","All statuses"],...statuses]);
  $("filter").value=status;$("search").value="";$("platform").value="all";
  $("search").placeholder=mode==="findings"?"Server or control":"Find server";
  page=0;render();
  if(jump){$("filter").focus({preventScroll:true});$("workspace").scrollIntoView({block:"nearest"})}
}
function rows() {
  const c=current(),query=$("search").value.trim().toLowerCase(),status=$("filter").value,os=$("platform").value;
  const source=mode==="findings"?c.findings:nodes.map(node=>({node,check:"report",kind:c.hosts[node].status}));
  return source.filter(r=>{
    if(os!=="all"&&platforms[r.node]!==os)return false;
    if(!(status==="all"||status===r.kind||(status==="open"&&active.includes(r.kind))))return false;
    return [r.node,system(r.node),...(mode==="findings"?catalog[r.check].slice(0,2):[])].join(" ").toLowerCase().includes(query);
  });
}
function render(printing=false) {
  filtered=rows();
  const isLog=mode==="findings",length=filtered.length;
  const title=(isLog?"findings":"servers");
  $("viewTitle").textContent=length+" "+(length===1?title.slice(0,-1):title);
  if(printing){
    const filters=[$("filter").selectedOptions[0].text,$("platform").selectedOptions[0].text,$("search").value.trim()].filter(Boolean);
    $("viewTitle").textContent+=" · "+filters.join(" · ");
  }
  $("empty").hidden=length>0;
  $("export").disabled=length===0;
  const pages=Math.max(Math.ceil(length/pageSize),1);page=Math.min(pages-1,page);
  $("page").textContent=(page+1)+" / "+pages;
  $("prev").disabled=page===0;$("next").disabled=page>=pages-1;
  $("head").replaceChildren();$("list").replaceChildren();
  const columns=[["Server",""],[isLog?"Control":"Platform","control"],["Status","tag"],
                 [isLog?"First drift":"Collected","mobile-hide"],[isLog?"Seen":"Findings","extra"],
                 ["Last "+Math.min(30,index+1)+" audits","table-history"],["",""]];
  for(const [name,cls] of columns){
    const th=el("th",cls,name);th.scope="col";$("head").append(th);
  }
  const fragment=document.createDocumentFragment();
  const counts={};
  for(const r of current().findings)if(r.kind!=="resolved")counts[r.node]=(counts[r.node]||0)+1;
  for(const r of printing?filtered:filtered.slice(page*pageSize,(page+1)*pageSize)) {
    const tr=el("tr"),server=el("td"),b=el("button","host"),os=el("span","os");
    const host=current().hosts[r.node];
    os.title=system(r.node);os.append(icon("server",16));b.append(os,r.node);
    b.setAttribute("aria-label",r.node+" · "+(isLog?catalog[r.check][1]:system(r.node)));
    server.append(b);
    const tag=el("td","tag");tag.append(pill(r.kind));
    const dateCell=el("td","mobile-hide stamp"),t=isLog?r.first:host.time;
    dateCell.textContent=date(t);dateCell.title=date(t,true);
    const number=el("td","extra stamp",isLog?(r.observations?r.observations+"×":"—"):counts[r.node]||"0");
    const timeline=el("td","table-history");timeline.append(strip(r.node,r.check));
    const last=el("td","chev");last.append(icon("next",15));
    tr.append(server,el("td","control",isLog?catalog[r.check][1]:system(r.node)),tag,dateCell,number,timeline,last);
    tr.onclick=()=>inspect(r.node,r.check,b);
    fragment.append(tr);
  }
  $("list").append(fragment);
}
function advice(item) {
  if(item.kind==="resolved")return "A later check passed. Retain the evidence.";
  if(item.signal==="unknown"&&item.check==="ingress")return "Run the opt-in remote check and verify permission to read tunnel settings.";
  if(reasons[item.signal])return reasons[item.signal];
  return catalog[item.check][2];
}
function inspect(node,check,trigger) {
  const row=current().hosts[node];
  $("title").textContent=node;
  $("machine").textContent=system(node)+"  ·  "+date(current().at,true);
  $("drawerNote").textContent="Snapshot collected   ·   "+(row.time?date(row.time,true):"No current report");
  function focus(key) {
    const f=current().findings.find(r=>r.node===node&&r.check===key);
    const state=verdict(index,node,key);
    const summary=$("feature"),head=el("div","between"),period=el("div","between tiny");
    head.append(el("strong","",catalog[key][1]),pill(f?f.kind:state));
    period.append(el("span","",date(cycles[Math.max(0,index-29)].at)),el("span","",date(current().at)));
    summary.replaceChildren(head,strip(node,key),period);
    if(f&&f.first){
      summary.append(el("p","observation","First drift   ·   "+date(f.first,true)),
                     el("p","","Last drift   ·   "+date(f.last,true)),
                     el("p","",f.observations+" confirmed "+(f.observations===1?"failure":"failures")+" in this episode"));
    }
    const guidance=f?advice(f):reasons[state]||(state==="skip"?"Outside this policy.":state==="ok"?"Matches the approved policy.":"Select a control below to review the evidence.");
    summary.append(el("p","",guidance));
    $("checks").replaceChildren();
    for(const id of ["report",...controls]){
      const b=el("button","check"+(id===key?" selected":"")),v=verdict(index,node,id);
      b.setAttribute("aria-pressed",id===key);b.dataset.id=id;
      b.append(el("span","",catalog[id][1]),pill(v),icon("next",14));
      b.onclick=()=>{focus(id);$("checks").querySelector('[data-id="'+id+'"]').focus({preventScroll:true})};
      $("checks").append(b);
    }
  }
  focus(check);
  $("detail").onclose=()=>trigger.focus({preventScroll:true});
  $("detail").showModal();$("detail").scrollTop=0;
}
function exportCSV(){
  const c=current(),log=mode==="findings";
  const fields=log?["check","change","signal","first_drift_utc","last_drift_utc","observations","next_step"]:["status","collected_utc","flags",...controls];
  const lines=[["cycle_utc","node","platform",...fields]];
  for(const r of filtered){
    const h=c.hosts[r.node];
    const tail=log?[r.check,r.kind,r.signal,r.first,r.last,r.observations,advice(r)]:[r.kind,h.time,h.flags.join("|"),...controls.map(k=>verdict(index,r.node,k))];
    lines.push([c.at,r.node,platforms[r.node],...tail]);
  }
  const quote=v=>'"'+String(v??"").replaceAll('"','""')+'"';
  const csv=lines.map(line=>line.map(quote).join(",")).join("\r\n")+"\r\n";
  const url=URL.createObjectURL(new Blob([csv],{type:"text/csv;charset=utf-8"}));
  const link=el("a");link.href=url;link.download="edge-"+mode+"-"+c.at.replace(/\D/g,"")+".csv";
  link.click();setTimeout(()=>URL.revokeObjectURL(url),1500);
}
$("trust").textContent={demo:"Synthetic demo",verified:"HMAC required",unsigned:"Unsigned reports"}[data.trust];
$("subtitle").textContent=nodes.length+" servers   ·   "+cycles.length+" audits   ·   "+data.max_hours+" hr freshness limit";
$("foot").textContent="Select a bar to review an earlier audit. Select a row for its evidence and next steps. All times are UTC. The latest audit was assessed at "+date(data.time,true)+".";
for(const key of ["print","export","prev","next","close","search"])$(key==="search"?"searchbox":key).prepend(icon(key));
$("export").onclick=exportCSV;
$("close").onclick=()=>$("detail").close();
$("detail").onclick=e=>{if(e.target===$("detail")&&e.clientX<$("detail").getBoundingClientRect().left)$("detail").close()};
$("print").onclick=()=>window.print();
window.addEventListener("beforeprint",()=>render(true));
window.addEventListener("afterprint",()=>render());
$("prev").onclick=()=>{page--;render()};$("next").onclick=()=>{page++;render()};
$("reset").onclick=()=>setMode(mode);
$("all").onclick=()=>setMode("findings","all",true);
for(const v of ["findings","servers"])$(v).onclick=()=>setMode(v);
for(const key of ["filter","platform","search"])$(key).addEventListener(key==="search"?"input":"change",()=>{page=0;render()});
options("cycle",cycles.map((c,i)=>[i,date(c.at,true)]).reverse());
$("cycle").onchange=()=>selectCycle(Number($("cycle").value));
window.addEventListener("resize",chart);
setMode("findings");selectCycle(index);
