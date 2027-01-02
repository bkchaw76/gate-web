const assert=require('node:assert/strict');
const vm=require('node:vm');
const fs=require('node:fs');
const ids=['haQuality','haText','haDot','gateName','gateLocation','profile','btnOpen','btnPedestrian','btnClose','btnStop','statusBadge','hingeLeft','hingeRight','gateLeft','gateRight','lastOpenedLabel','connDot','connText','feedback','logout'];
const elems=Object.fromEntries(ids.map(id=>[id,{disabled:true,style:{},dataset:{},classList:{add(){},remove(){}},getBoundingClientRect(){},addEventListener(){}}]));
let state={allowed:['open_full','open_pedestrian','close'],state:'closed',gate_mode:'full',cooldown:false,csrf:'test',simulation:true}, requests=[], error=false;
const context=vm.createContext({document:{body:{classList:{add(){},remove(){},contains(){return false}}},getElementById:id=>elems[id]},window:{addEventListener(){}},navigator:{},location:{replace(){}},performance,AbortSignal,AbortController,setTimeout,clearTimeout,setInterval,clearInterval,console,
  fetch:async(path,options)=>{requests.push([path,options]);if(error)throw new Error('offline');let data=options.body?JSON.parse(options.body):null;
    if(path==='/api/finish'){state={...state,state:data.action==='close'?'closing':'opening',gate_mode:data.action==='open_pedestrian'?'pedestrian':data.action==='open_full'?'full':state.gate_mode};}
    return {ok:true,json:async()=>state};}});
context.verifyAccess=async(data,csrf)=>context.fetch('/api/finish',{headers:{'X-CSRF-Token':csrf},body:JSON.stringify({action:data.op})}).then(r=>r.json());
vm.runInContext(fs.readFileSync('static/gate.js','utf8'),context);
const run=(s)=>vm.runInContext(s,context);
for (const [state,mode,label] of [['closed','full','Closed'],['open','full','Fully open'],['open','pedestrian','Pedestrian open'],['opening','full','Opening…'],['opening','pedestrian','Opening…'],['closing','full','Closing…'],['unknown','full','Unavailable']]) {
 assert.equal(run('gateSummary('+JSON.stringify({state,gate_mode:mode})+')'),label);
}
(async()=>{
 await run('poll()');assert.equal(elems.btnOpen.disabled,false);assert.equal(elems.btnClose.disabled,true);
 for(let i=0;i<3;i++){
   run("document.hidden=true;suspend()");assert.equal(elems.btnOpen.disabled,false);
   run("document.hidden=false;resume()");assert.equal(elems.btnOpen.disabled,false);
   const before=requests.filter(x=>x[0]==="/api/finish").length;await run('command("open_full")');assert.equal(requests.filter(x=>x[0]==="/api/finish").length,before);
   await new Promise(resolve=>setImmediate(resolve));run("clearInterval(timer)");assert.equal(elems.btnOpen.disabled,false);
 }
 run('document.hidden=true;suspend();verifiedAt=Date.now()-5000;document.hidden=false;resume()');assert.equal(elems.btnOpen.disabled,true);await new Promise(resolve=>setImmediate(resolve));run('clearInterval(timer)');assert.equal(elems.btnOpen.disabled,false);
 await run('command("open_full")');assert.equal(elems.statusBadge.textContent,'OPENING');assert.equal(elems.hingeLeft.style.transform,'rotateY(85deg)');assert.equal(elems.hingeRight.style.transform,'rotateY(-85deg)');assert.equal(elems.btnOpen.disabled,true);
 assert.equal(requests.find(x=>x[0]==='/api/finish')[1].headers['X-CSRF-Token'],'test');
 state={...state,state:'open',last_opened:1798848000,last_operator:'Owner'};await run('poll()');assert.equal(elems.btnClose.disabled,false); run('document.hidden=true;suspend();document.hidden=false;resume()');assert.equal(elems.btnClose.disabled,false);await new Promise(resolve=>setImmediate(resolve));run('clearInterval(timer)'); const openingLabel=elems.lastOpenedLabel.textContent;assert.match(openingLabel,/^Last opened by Owner\non \d{1,2}\/\d{1,2}\/\d{4} at \d{2}:\d{2}:\d{2}$/);
 await run('command("close")');assert.equal(elems.statusBadge.textContent,'CLOSING');
 state={...state,state:'closed'};await run('poll()');assert.equal(elems.lastOpenedLabel.textContent,openingLabel);
 await run('command("open_pedestrian")');assert.equal(elems.hingeLeft.style.transform,'rotateY(0deg)');assert.equal(elems.hingeRight.style.transform,'rotateY(-85deg)');
 assert.equal(elems.gateLeft.style.color,'#2e4a3f');
 state={...state,simulation:false,live_mode:true,gate_control:true,gate_revision:'a',ha_connection:{state:'connected',latency_ms:18},state:'open'};
 await run('poll()');assert.equal(elems.btnClose.disabled,false);assert.equal(elems.gateLeft.style.color,'#2e4a3f');assert.equal(elems.gateRight.style.color,'#ef4444');
 state.cooldown=true;state.command_status='waiting';await run('poll()');assert.equal(elems.btnClose.disabled,true);assert.match(elems.feedback.textContent,/Waiting/);
 state.cooldown=false;state.gate_control=false;await run('poll()');assert.equal(elems.btnClose.disabled,true);
 state.gate_control=true;state.ha_connection.state='disconnected';await run('poll()');assert.equal(elems.btnClose.disabled,true);
 error=true;await run('poll()');assert.equal(elems.statusBadge.textContent,'UNKNOWN');assert.ok(['btnOpen','btnPedestrian','btnClose'].every(id=>elems[id].disabled));
 assert.ok(requests.every(([path])=>path.startsWith('/api/')));
 console.log('Frontend state, explicit actions, CSRF, animation transforms, offline rejection: PASS');
})().catch(e=>{console.error(e);process.exitCode=1;});
