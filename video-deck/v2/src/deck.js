import * as THREE from 'three';
/* NetGuardian.
   The whole talk is one camera flight through a paper model of our network.
   Every object stands for one thing in the code: pawns for hosts, a tower for the server h7,
   three switches in a line, a flow table standing behind each switch with one row per rule
   (higher row = higher priority), one controller c0 with a ring for the 2 s monitoring round,
   clay pipes for the OpenFlow channels, and a glass gauge for the IDS flow rate.
   Each step only changes the model; whatever a step produced stays in place for the whole step. */

const W=1920,H=1080;
/* colour means who: clay = the controller and its messages, cobalt = authorised hosts h1-h5,
   honey = the guest h6, navy = the server h7, ink = the test host h8,
   green = a check passed, red = dropped or alerted. Everything else is ink on warm paper. */
const C={bg:'#F0EEE6',ink:'#1F1E1C',ink2:'#3D3A35',navy:'#33465C',line:'#C9C0B2',dim:'#DDD5C8',mute:'#8A8174',
  sun:'#D9A05B',sunF:'#F5E6CF',cob:'#5B6FC9',cobF:'#E2E6F7',clay:'#D97757',clayF:'#F5E0D6',
  green:'#5A9C7A',red:'#CC5A5A',redF:'#F6DEDC',greenF:'#DDEDE3',h8:'#55504A'};
const SERIF='"Newsreader","Times New Roman",serif',MONO='"IBM Plex Mono",Menlo,Consolas,monospace',SANS='"IBM Plex Sans",Arial,sans-serif';
const reduce=matchMedia('(prefers-reduced-motion: reduce)').matches;
const cl=(v,a=0,b=1)=>Math.max(a,Math.min(b,v)),lerp=(a,b,t)=>a+(b-a)*t,seg=(p,a,b)=>cl((p-a)/(b-a));
const io=t=>t<.5?4*t*t*t:1-Math.pow(-2*t+2,3)/2,eo=t=>1-Math.pow(1-t,3),eo5=t=>1-Math.pow(1-t,5);
const back=t=>{const c=1.7;return 1+(c+1)*Math.pow(t-1,3)+c*Math.pow(t-1,2)};

/* ================= three.js scene ================= */
const gl=document.getElementById('gl');
const R=new THREE.WebGLRenderer({canvas:gl,antialias:true,preserveDrawingBuffer:true});
R.shadowMap.enabled=true;R.shadowMap.type=THREE.PCFSoftShadowMap;
const scene=new THREE.Scene();scene.background=new THREE.Color(C.bg);scene.fog=new THREE.Fog(C.bg,3200,7000);
const cam=new THREE.PerspectiveCamera(30,16/9,2,9000);
scene.add(new THREE.HemisphereLight(0xffffff,0xdcd6ce,1.6));
const fill=new THREE.DirectionalLight(0xe8eeff,.7);fill.position.set(700,500,-700);scene.add(fill);
const sun=new THREE.DirectionalLight(0xfffaf4,3.0);sun.position.set(-520,980,760);sun.target.position.set(0,0,-100);sun.castShadow=true;
sun.shadow.mapSize.set(4096,4096);Object.assign(sun.shadow.camera,{left:-1100,right:1100,top:900,bottom:-900,near:100,far:3000});sun.shadow.bias=-.0004;sun.shadow.radius=2.5;
scene.add(sun,sun.target);

const M=(c,o={})=>new THREE.MeshStandardMaterial({color:c,roughness:o.r??.9,metalness:0,transparent:o.op!==undefined,opacity:o.op??1,depthWrite:o.op===undefined,emissive:o.em||'#000000'});
// every solid piece gets a fine ink outline, like an architect's white model drawn over
const OL=new THREE.LineBasicMaterial({color:'#3A3630',transparent:true,opacity:.3});
const NO_OL=new Set(['PlaneGeometry','SphereGeometry','TubeGeometry','RingGeometry','TorusGeometry','LatheGeometry']);
function mesh(geo,m,x,y,z,parent=scene,cast=true){const me=new THREE.Mesh(geo,m);me.position.set(x,y,z);me.castShadow=cast;me.receiveShadow=true;parent.add(me);
  if(!m.transparent&&!NO_OL.has(geo.type))me.add(new THREE.LineSegments(new THREE.EdgesGeometry(geo,25),OL));return me}
const setA=(m,a)=>{m.opacity=a;m.visible=a>.004};
const col=new THREE.Color();
function tint(m,c1,c2,t){m.color.set(c1).lerp(col.set(c2),cl(t))}
const V3=(x,y,z)=>new THREE.Vector3(x,y,z);
const Box=(a,b,c)=>new THREE.BoxGeometry(a,b,c);

// ground
const ground=mesh(new THREE.PlaneGeometry(9000,9000),M('#EBE8E2'),0,0,0,scene,false);ground.rotation.x=-Math.PI/2;
const grid=new THREE.GridHelper(5000,100,'#DCD7CF','#E1DDD6');grid.position.set(0,.4,0);grid.material.transparent=true;grid.material.opacity=.8;scene.add(grid);

/* ---- hosts (Table 1) and switches (Fig. 1) ---- */
const SX=[-380,0,380],HZ=190;
const HS=[// name, x, switch, colour, role, ip, port on its switch
 ['h1',-490,0,C.cob,'admin','10.0.1.11',1],['h2',-270,0,C.cob,'admin','10.0.1.12',2],
 ['h3',-110,1,C.cob,'staff','10.0.2.21',1],['h4',0,1,C.cob,'staff','10.0.2.22',2],['h5',110,1,C.cob,'engineering','10.0.2.23',3],
 ['h6',270,2,C.sun,'guest','10.0.3.31',1],['h7',380,2,C.navy,'server','10.0.3.40',2],['h8',490,2,C.h8,'test host','10.0.3.99',3]];
const HI={};HS.forEach((h,i)=>HI[h[0]]=i);
const portX=i=>{const h=HS[i];const mates=HS.filter(q=>q[2]===h[2]);const j=mates.indexOf(h);return SX[h[2]]+(j-(mates.length-1)/2)*30};

// switches: plinth, white body, a row of ports on the front
const swG=SX.map((sx,s)=>{const g=new THREE.Group();g.position.set(sx,0,0);scene.add(g);
  mesh(Box(156,4,100),M('#D6D0C6'),0,2,0,g);mesh(Box(140,26,84),M('#FFFFFF'),0,17,0,g);
  mesh(Box(128,2,72),M('#F4F1EB'),0,31,0,g,false);
  HS.forEach((h,i)=>{if(h[2]===s)mesh(Box(12,8,2),M(C.ink2),portX(i)-sx,15,42.4,g,false)});
  if(s<2)mesh(Box(2,8,12),M(C.ink2),70.6,15,0,g,false);if(s>0)mesh(Box(2,8,12),M(C.ink2),-70.6,15,0,g,false);
  return g});

// the flow table standing behind each switch: a white board, one row per rule, higher row = higher priority
const ROW_Y={miss:42,fwd:i=>55+i*9.5,pol:146,mit:161};const NFWD=9;
const panels=[],rows=[];
SX.forEach((sx,s)=>{const pg=new THREE.Group();pg.position.set(sx,30,-37);scene.add(pg);
  mesh(Box(122,142,4),M('#F7F4EE'),0,71,0,pg);mesh(Box(126,4,10),M('#FFFFFF'),0,144,0,pg);panels.push(pg);
  const list=[];const mk=(y)=>{const g=new THREE.Group();g.position.set(sx,y,-32);scene.add(g);
    const bm=M('#FFFFFF');const body=mesh(Box(104,7.4,5),bm,0,0,0,g);const tm=M(C.cob);const tab=mesh(Box(13,8,5.6),tm,-45.5,0,0,g,false);
    const fm=M(C.navy);const fuse=mesh(Box(1,2,1.2),fm,0,-1.4,3.1,g,false);g.visible=false;return {g,bm,tm,tab,fm,fuse,y0:y}};
  list.push(mk(ROW_Y.miss));for(let i=0;i<NFWD;i++)list.push(mk(ROW_Y.fwd(i)));list.push(mk(ROW_Y.pol));list.push(mk(ROW_Y.mit));rows.push(list)});
// dashed outline of the empty priority-200 slot (shown when the table is explained)
const slotM=new THREE.LineDashedMaterial({color:C.red,dashSize:4,gapSize:4,transparent:true,opacity:0});
const slot=new THREE.LineSegments(new THREE.EdgesGeometry(Box(104,7.4,5)),slotM);slot.position.set(SX[2],ROW_Y.mit,-32);slot.computeLineDistances();scene.add(slot);

// links: thin cables host -> port, a heavier backbone s1 - s2 - s3
const cableM=M('#B9B0A2',{r:.6});
function tubeOf(pts,r,m){const c=new THREE.CatmullRomCurve3(pts);const g=new THREE.TubeGeometry(c,64,r,8,false);const me=mesh(g,m,0,0,0,scene,false);return {c,g,me,n:g.index.count}}
function grow(p,f){p.g.setDrawRange(0,Math.floor(p.n*cl(f)/48)*48);p.me.visible=f>0}
const cables=HS.map((h,i)=>{const px=portX(i);return tubeOf([V3(h[1],3,HZ-18),V3(lerp(h[1],px,.55),3,lerp(HZ,46,.5)),V3(px,12,48)],1.7,cableM)});
const bbM=M('#9C9384',{r:.6});const backbone=[tubeOf([V3(SX[0]+72,15,0),V3((SX[0]+SX[1])/2,15,0),V3(SX[1]-72,15,0)],2.8,bbM),tubeOf([V3(SX[1]+72,15,0),V3((SX[1]+SX[2])/2,15,0),V3(SX[2]-72,15,0)],2.8,bbM)];

// hosts: lathe-turned pawns on round desks; h7 is a server tower
const PAWN_PROFILE=[[0,0],[10.5,0],[10.8,1.2],[10.5,2.4],[8.6,3.2],[7,5.6],[5.7,10.5],[4.9,15],[7.4,16.8],[7.6,18.4],[4.6,19.6],[0,19.8]].map(([r,y])=>new THREE.Vector2(r,y));
const PAWN_GEO=new THREE.LatheGeometry(PAWN_PROFILE,48);
const hostG=HS.map((h,i)=>{const g=new THREE.Group();g.position.set(h[1],0,HZ);scene.add(g);
  mesh(new THREE.CylinderGeometry(24,26,5,40),M('#FFFFFF'),0,2.5,0,g);
  if(h[0]==='h7'){mesh(Box(50,86,50),M('#FFFFFF'),0,48,0,g);const nm=M(C.navy);for(let k=0;k<3;k++)mesh(Box(36,4,1.6),nm,0,26+k*18,25.4,g,false);mesh(Box(54,6,54),nm,0,94,0,g);g.userData.hm=nm}
  else{const p=new THREE.Group();p.position.y=5;p.scale.setScalar(1.85);g.add(p);mesh(PAWN_GEO,M('#FFFFFF',{r:.55}),0,0,0,p);const hm=M(h[3],{r:.45});mesh(new THREE.SphereGeometry(6.8,32,20),hm,0,25.6,0,p);g.userData.hm=hm}
  g.visible=false;return g});

/* ---- the controller c0 (Ryu) with its 2 s monitoring ring, and the IDS gauge ---- */
const CZ=-380;const ctrlG=new THREE.Group();scene.add(ctrlG);
mesh(Box(300,4,150),M('#D6D0C6'),0,2,CZ,ctrlG);mesh(Box(250,86,120),M('#FFFFFF'),0,47,CZ,ctrlG);
mesh(Box(258,10,128),M(C.clay),0,95,CZ,ctrlG);
const ringBase=mesh(new THREE.RingGeometry(20,29,96),M(C.clayF),0,100.6,CZ-12,ctrlG,false);ringBase.rotation.x=-Math.PI/2;
const ringM=M(C.ink2);const ring=mesh(new THREE.RingGeometry(20,29,96),ringM,0,100.9,CZ-12,ctrlG,false);ring.rotation.x=-Math.PI/2;let ringKey=-1;
function setRing(f,a){const key=Math.round(cl(f)*300);if(key!==ringKey){ring.geometry.dispose();ring.geometry=new THREE.RingGeometry(20,29,96,1,Math.PI/2-cl(f)*Math.PI*2,Math.max(.0001,cl(f)*Math.PI*2));ringKey=key}setA(ringM,a*(f>0?1:0))}
const GX=230;const gaugeG=new THREE.Group();gaugeG.position.set(GX,0,CZ+10);scene.add(gaugeG);
mesh(new THREE.CylinderGeometry(38,40,6,48),M('#FFFFFF'),0,3,0,gaugeG);
const glassM=M('#E9EDF6',{op:.28,r:.2});mesh(new THREE.CylinderGeometry(30,30,236,48,1,true),glassM,0,124,0,gaugeG,false);
mesh(new THREE.TorusGeometry(30,1.3,8,64),M(C.line),0,242,0,gaugeG,false).rotation.x=Math.PI/2;
const UNIT=9,GH=225;// 9 model units per new flow per second; the glass holds 25 /s
const levM=M(C.green,{r:.5});const lev=mesh(new THREE.CylinderGeometry(24,24,1,40),levM,0,6.5,0,gaugeG,false);
const thrM=M(C.red);const thr=mesh(new THREE.TorusGeometry(32,2.2,10,64),thrM,0,6+10*UNIT,0,gaugeG,false);thr.rotation.x=Math.PI/2;
gaugeG.scale.setScalar(.001);gaugeG.visible=false;

// OpenFlow channels: one clay pipe from each switch, over its flow table, to c0
const chanM=M(C.clay,{op:.7,r:.4});
const chans=SX.map((sx,s)=>tubeOf([V3(sx+60,26,-24),V3(sx+66,110,-44),V3(sx+54,190,-64),V3(sx*.62,228,-170),V3(sx*.3,160,CZ+30),V3(sx*.3,100,CZ+44)],2.2,chanM));

/* ---- moving things: packets (spheres) and OpenFlow messages (cubes) ---- */
const NP=140,NQ=60;
const pk=new THREE.InstancedMesh(new THREE.SphereGeometry(7.5,18,12),new THREE.MeshStandardMaterial({roughness:.5}),NP);pk.castShadow=true;scene.add(pk);
const mq=new THREE.InstancedMesh(Box(11,11,11),new THREE.MeshStandardMaterial({roughness:.6}),NQ);mq.castShadow=true;scene.add(mq);
const dummy=new THREE.Object3D();let np=0,nq=0;
function putP(v,c,s=1){if(np>=NP)return;dummy.position.copy(v);dummy.rotation.set(0,0,0);dummy.scale.setScalar(Math.max(.001,s));dummy.updateMatrix();pk.setMatrixAt(np,dummy.matrix);pk.setColorAt(np,col.set(c));np++}
function putQ(v,c,s=1,rot=0){if(nq>=NQ)return;dummy.position.copy(v);dummy.rotation.set(rot,rot*.7,0);dummy.scale.setScalar(Math.max(.001,s));dummy.updateMatrix();mq.setMatrixAt(nq,dummy.matrix);mq.setColorAt(nq,col.set(c));nq++}
// flying flow-table rows (FlowMod / DROP rule going down a channel)
const flyM=[0,1,2].map(()=>M('#FFFFFF'));const fly=flyM.map(m=>{const me=mesh(Box(104,7.4,5),m,0,0,0);me.visible=false;return me});

// routes along the cables: host -> port -> switch -> backbone -> switch -> port -> host
function poly(pts){const cum=[0];for(let i=1;i<pts.length;i++)cum.push(cum[i-1]+pts[i].distanceTo(pts[i-1]));const len=cum[cum.length-1];
  return {pts,len,at(f){const d=cl(f)*len;let i=1;while(i<pts.length-1&&cum[i]<d)i++;const k=(d-cum[i-1])/Math.max(1e-6,cum[i]-cum[i-1]);return pts[i-1].clone().lerp(pts[i],cl(k))}}}
const hostP=i=>V3(HS[i][1],13,HZ-22),portP=i=>V3(portX(i),13,50),swP=s=>V3(SX[s],15,0);
const RC={};
function route(a,b,stopAt){const key=a+'>'+b+'>'+stopAt;if(RC[key])return RC[key];const ia=HI[a],ib=HI[b];const sa=HS[ia][2],sb=HS[ib][2];
  const pts=[hostP(ia),portP(ia),swP(sa)];let s=sa;while(s!==sb&&s!==stopAt){s+=sb>s?1:-1;pts.push(swP(s))}
  if(stopAt===undefined||stopAt!==s){pts.push(portP(ib),hostP(ib))}return RC[key]=poly(pts)}
{const r=route('h3','h7');var connM=new THREE.LineBasicMaterial({color:C.cob,transparent:true,opacity:0});const l=new THREE.Line(new THREE.BufferGeometry().setFromPoints(r.pts.map(p=>p.clone().add(V3(0,6,0)))),connM);scene.add(l)}
const toSw=(a,s)=>route(a,a==='h8'||a==='h6'||a==='h7'?'h1':'h8',s);// a's path up to switch s

/* ================= steps ================= */
const CH=[
 {tag:'CSI201 Coursework II',who:'Haoyuan Li',h:['','']},
 {tag:'Task 1 · Deployment',who:'Haoyuan Li',h:['Eight hosts, three switches,','one controller.']},
 {tag:'Task 2 · Forwarding and policy',who:'Yueqi Zhao',h:['Learn where every host is.','Refuse one pair.']},
 {tag:'Task 3 · Traffic and monitoring',who:'Jingxuan Feng',h:['Three kinds of traffic,','counted every two seconds.']},
 {tag:'Task 4 · Detection and mitigation',who:'Yiming Li',h:['Count new flows.','Block only the source.']},
 {tag:'Task 5 · Integration and evaluation',who:'Yuheng Wang',h:['One command runs everything,','five times from scratch.']},
 {tag:'NetGuardian',who:'Yuheng Wang',h:['','']}];
const Vc=(p,t)=>({p,t});
const CAM={
 title:Vc([-735,486,381],[-324,154,-331]),
 over:Vc([-370,896,1570],[40,32,-75]),
 overR:Vc([-139,964,1748],[300,39,-14]),
 poll:Vc([-201,1042,1517],[24,34,-80]),
 rack3:Vc([408,271,550],[305,100,-37]),
 csv:Vc([213,1442,2390],[632,51,17]),
 ids:Vc([81,1107,1679],[-106,75,-98]),
 end:Vc([-370,896,1570],[40,32,-75])};
const ST=[
 {id:'title',ch:0,cam:CAM.title,d:5,cap:'',note:['Open the Codes folder.','Hello everyone. This is NetGuardian, an SDN platform using Python, Mininet, Ryu and OpenFlow 1.3 for forwarding, access control, monitoring and automatic threat mitigation.']},
 {id:'build',ch:1,cam:CAM.over,d:4.4,cap:'Eight hosts on three switches in a line. h7 is the server to protect, h8 the test host.',note:['netguardian_config.py: HOSTS, SWITCH_LINKS, CONTROLLER_PORT; topology.py: build_network.','We deploy eight hosts, three switches in a line and one remote controller. H1 to h5 are authorized users, h6 is the guest, h7 is the protected server and h8 is the security test host. Our shared configuration assigns IP and MAC addresses.']},
 {id:'connect',ch:1,cam:CAM.poll,d:4,cap:'Each switch connects to c0 on port 6633 and speaks OpenFlow 1.3 only.',note:['T1: ryu-manager --ofp-tcp-listen-port 6633 ryu.app.simple_switch_13; T2: sudo python3 topology.py.','All switches use OpenFlow 1.3 on controller port 6633. We use the basic Ryu learning switch before enabling security policies.']},
 {id:'pingall',ch:1,cam:CAM.overR,d:4.4,cap:'With the basic learning switch, every host reaches every other host.',note:['T2: nodes, net, dump, then pingall.','Nodes, net and dump verify devices, links and host configurations. Pingall tests full connectivity.']},
 {id:'evidence',ch:1,cam:CAM.rack3,d:3.4,cap:'All three switches confirm it: OpenFlow 1.3, connected, rules in their tables.',note:['T3: for-loop of ovs-vsctl get bridge protocols / get-controller and ovs-ofctl dump-flows; ovs-vsctl show.','These outputs verify controller connections, OpenFlow 1.3 and forwarding rules on all three switches. Next, we use our own controller.']},
 {id:'packetin',ch:2,cam:CAM.overR,d:5,cap:'No rule matches, so the packet goes up as Packet_In. Each switch learns where h1 is.',note:['Exit Mininet, Ctrl+C Ryu; start controller.py and topology.py. Show switch_features_handler and packet_in_handler.','The table-miss rule sends unmatched packets to the controller through Packet_In. The controller learns source MAC addresses and incoming ports separately for each switch. Unknown destinations are flooded;']},
 {id:'flowmod',ch:2,cam:CAM.overR,d:5.4,cap:'Once the destination is known, a rule goes down. Later packets never visit c0.',note:['controller.py: forwarding_match and add_flow.','known destinations are forwarded using dynamic rules, so later matching packets bypass the controller.']},
 {id:'priority',ch:2,cam:CAM.rack3,d:4.4,cap:'Rules are checked from the top. DROP at 100 wins over forwarding at 10.',note:['netguardian_config.py: POLICY, DENIED_PAIRS, IDLE_TIMEOUT, PRIORITY_*.','Dynamic forwarding rules expire after five idle seconds; table-miss is permanent. Our IPv4 policy blocks guest h6 from h7. The DROP priority of 100 overrides forwarding priority 10.']},
 {id:'tests',ch:2,cam:CAM.overR,d:5,cap:'h1 reaches h7. h6 is dropped at s3, yet h6 still reaches h1.',note:['Mininet: h1 ping -c 3 h7, h6 ping -c 3 h7, h6 ping -c 3 h1.','H1 can reach h7. H6 cannot reach h7 but can still reach h1. This protects the server without disconnecting the guest.']},
 {id:'idle',ch:2,cam:CAM.rack3,d:4.4,cap:'Five idle seconds later the learned rules are gone. Table-miss and the policy stay.',note:['T3: dump-flows s3, wait 6 s, dump-flows s3 again; show the MAC learning log.','The log shows MAC learning. The flow table shows forwarding and policy rules. After five idle seconds, dynamic rules expire, but table-miss and permanent policy rules remain.']},
 {id:'traffic',ch:3,cam:CAM.over,d:4.4,cap:'ICMP from h1, one TCP connection from h3, and many short connections from h8.',note:['traffic_generator.py: run_icmp, run_tcp, run_flood, main. Then the h7 server, icmp and tcp commands.','We support ICMP using ping, normal TCP using one connection, and high-rate TCP using distinct connection attempts. Destination, rate, duration and TCP port are configurable. H7 listens on port 5001. H1 sends five ICMP packets per second to h5; h3 sends twenty TCP messages per second to h7. Both tests last ten seconds. This recorded high-rate test shows h8 creating new connections.']},
 {id:'poll',ch:3,cam:CAM.poll,d:4.4,cap:'Every 2 s the controller asks all three switches for flow and port statistics.',note:['monitoring.py: the request loop and the two stats reply handlers.','Every two seconds, we request flow and port statistics from all three switches.']},
 {id:'csv',ch:3,cam:CAM.csv,d:4,cap:'Each reply becomes a row: time, switch, packets, bytes, durations, active flows.',note:['head flow_stats.csv and port_stats.csv.','CSV records timestamps, switch IDs, packet and byte counts, flow duration and active flow counts.']},
 {id:'compare',ch:3,cam:CAM.rack3,d:4,cap:'One TCP connection keeps one entry. Many connection attempts fill the table.',note:['Show the two graphs from plot_results.','These graphs show active flows and traffic volume over time. Normal TCP reuses one connection; high-rate traffic creates many new flows, supporting intrusion detection.']},
 {id:'tuple',ch:4,cam:CAM.ids,d:4.6,cap:'A new flow is a SYN without ACK, with a new five-tuple. Each one counts once.',note:['controller.py: observe_tcp, freeze_interval, evaluate_interval.','We identify new TCP flows by five-tuple: source and destination IPs, source and destination ports, and protocol. We observe SYN packets without ACK and deduplicate across switches. Packet_In and OpenFlow statistics are combined each monitoring round. New flows divided by interval length gives the flow rate.']},
 {id:'low',ch:4,cam:CAM.ids,d:4,cap:'Low rate: about 2 new flows per second stays under the line at 10. No alert.',note:['Config: MONITOR_INTERVAL, DETECTION_THRESHOLD, MITIGATION_TIMEOUT. Then h8 flood at rate 2.','Our interval is two seconds and threshold is ten new flows per second. Low and high tests target two and fifty connections per second. This separates the test conditions while balancing responsiveness and short bursts. At low rate, we verify successful connections without alerts.']},
 {id:'alert',ch:4,cam:CAM.ids,d:4,cap:'High rate: the count passes 10 per second, and the controller raises an alert.',note:['h8 flood at rate 50; keep the ALERT line in the Ryu terminal; show raise_alert.','At high rate, exceeding the threshold triggers an alert showing timestamp, source host and IP, measured rate and threshold.']},
 {id:'drop',ch:4,cam:CAM.poll,d:4.6,cap:'A priority-200 DROP for h8 → h7 goes to all three switches. Barrier replies confirm it.',note:['dump-flows s1, s2, s3 (priority=200, hard_timeout=30, actions=drop); then mitigate and barrier_reply_handler.','A priority-200 DROP rule on all switches blocks h8 to h7, overriding forwarding. OpenFlow barrier replies confirm installation.']},
 {id:'isolate',ch:4,cam:CAM.overR,d:4,cap:'During mitigation h8 cannot reach h7, but h1 still can.',note:['Mininet: h8 ping h7, then h1 ping h7.','During mitigation, h8 cannot reach h7, but h1 still can. Legitimate communication remains available.']},
 {id:'recover',ch:4,cam:CAM.overR,d:5,cap:'After 30 s the rule expires by itself, and h8 reaches h7 again. All of it is logged.',note:['Wait 30 s; h8 ping h7; cat security_events.csv.','After the thirty-second hard timeout, h8 can reach h7 again. Security_events.csv records detection, mitigation and recovery.']},
 {id:'integrate',ch:5,cam:CAM.overR,d:4.6,cap:'experiment.py starts Ryu and Mininet itself, then checks every function once.',note:['experiment.py: run_demo, run_once, summarise. Start sudo python3 experiment.py --out results/video_full.','Our experiment module integrates all components. Run_demo verifies functionality, run_once performs an independent evaluation, and summarise calculates results. Automatic Ryu and Mininet management improves repeatability. We verify connectivity, MAC learning, policies, monitoring, detection, mitigation and recovery once,']},
 {id:'runs',ch:5,cam:CAM.overR,d:5.6,cap:'Then five independent runs. Each builds the network from nothing and keeps its own evidence.',note:['cat demo/verification.txt; ls the results folder.','then conduct five independent runs. Each run stores its own evidence; verification.txt summarizes the functional checks.']},
 {id:'metrics',ch:5,cam:CAM.ids,d:4.4,cap:'Detection: first SYN to alert. Mitigation: alert to the last barrier reply.',note:['cat performance_results.md.','We measure four metrics: average normal RTT from h1 to h7; peak active non-table-miss flows across complete monitoring rounds; detection time from abnormal traffic start to alert; and mitigation time from alert to confirmed blocking-rule installation on all switches.']},
 {id:'end',ch:6,cam:CAM.end,d:4,cap:'',note:['Keep performance_results.md on screen.','Across five runs, average detection and mitigation times were [actual value] and [actual value] seconds. [One observation about actual variation.] NetGuardian integrates forwarding, access control, monitoring and automatic mitigation. Thank you.']},
];
const K={};ST.forEach((s,i)=>K[s.id]=i);
let si=0,t0=performance.now(),camT0=performance.now();
const camFrom={p:new THREE.Vector3(...CAM.title.p),t:new THREE.Vector3(...CAM.title.t)},camNow={p:camFrom.p.clone(),t:camFrom.t.clone()};
const now=()=>performance.now();
function pr(k){return k<si?1:k>si?0:(reduce?1:cl((now()-t0)/1000/ST[k].d))}
const E=(k,a=0,b=1)=>eo(seg(pr(k),a,b)),I=(k,a=0,b=1)=>io(seg(pr(k),a,b)),L=(k,a=0,b=1)=>seg(pr(k),a,b);
const after=k=>si>=k,at=k=>si===k,between=(a,b)=>si>=a&&si<=b;
// a value that animates in during step k and then simply stays
const IN=(k,a,b,f=E)=>at(k)?f(k,a,b):after(k)?1:0;

/* ================= per-frame model state ================= */
const tmpV=new THREE.Vector3();
const LBL=[];function lab(p,o){LBL.push({p,...o})}
// one flow-table row: kind miss|fwd|pol|mit, owner colour for the tab, fuse = remaining timeout (null = permanent)
function setRow(r,a,o={}){r.g.visible=a>.004;if(!r.g.visible)return;r.g.position.y=r.y0-SINK*240;r.g.scale.set(Math.max(.001,back(cl(a))),1,1);
  const k=o.kind||'fwd';r.bm.color.set(k==='miss'?C.clayF:k==='pol'||k==='mit'?C.red:'#FFFFFF');
  r.tab.visible=k==='fwd'&&!!o.c;if(o.c)r.tm.color.set(o.c);
  r.fuse.visible=o.f!==undefined&&o.f!==null&&o.f>.005;if(r.fuse.visible){const w=88*cl(o.f);r.fuse.scale.x=w;r.fuse.position.x=-37+w/2;r.fm.color.set(k==='mit'?'#FFFFFF':C.navy)}}

let SINK=0;
function update(t){LBL.length=0;np=0;nq=0;fly.forEach(f=>f.visible=false);
  const P=si;
  /* --- the network appears --- */
  // run r of five: everything, Ryu included, sinks below the paper and rises again
  let sink=at(K.runs)?Math.sin(Math.PI*seg(pr(K.runs),.04,.3)):0;// shown once: a run starts from an empty network
  const ctrlA=at(K.title)?E(K.title,.48,.72):1;ctrlG.position.y=-(1-ctrlA)*110-sink*110;ctrlG.visible=ctrlA>.004;
  SINK=sink;const swA=s=>IN(K.build,.04+s*.08,.24+s*.08);
  swG.forEach((g,s)=>{const a=swA(s);g.visible=a>.004;g.position.y=-(1-a)*40-sink*45});
  backbone.forEach((b,i)=>grow(b,IN(K.build,.26+i*.06,.4+i*.06,I)*(1-sink)));
  hostG.forEach((g,i)=>{const a=IN(K.build,.34+i*.045,.52+i*.045);g.visible=a>.004;g.position.y=-(1-back(a))*40-sink*95;g.scale.setScalar(Math.max(.001,a))});
  cables.forEach((c,i)=>grow(c,IN(K.build,.4+i*.045,.6+i*.045,I)*(1-sink)));
  const chA=s=>IN(K.connect,.08+s*.1,.42+s*.1,I)*(1-sink);
  chans.forEach((c,s)=>grow(c,chA(s)));setA(chanM,.7);
  panels.forEach((pg,s)=>{const a=IN(K.connect,.3+s*.1,.5+s*.1);pg.visible=a>.004;pg.scale.set(1,Math.max(.001,a),1);pg.position.y=30-sink*240});
  const nw=at(K.end)?1-E(K.end,.4,.7):1;

  /* labels that belong to the model */
  const labA=after(K.build)?1:0;
  HS.forEach((h,i)=>{const a=IN(K.build,.45+i*.045,.6+i*.045)*(1-sink)*nw;if(a<=0||at(K.title))return;
    lab([h[1],0,HZ+26],{k:'host',t:h[0],sub:h[4],c:h[3]===C.cob?C.cob:h[3]===C.sun?'#B07A30':h[3],a})});
  SX.forEach((sx,s)=>{if(after(K.build)&&!at(K.title))lab([sx,30,44],{k:'sw',t:'s'+(s+1),a:swA(s)*(1-sink)*nw})});
  if((!at(K.title)||pr(K.title)>.6)&&!(at(K.evidence)||at(K.priority)||at(K.idle)||at(K.compare)))lab([0,100,CZ-66],{k:'ctrl',t:'c0',sub:before(K.packetin)?'Ryu · simple_switch_13':'Ryu · controller.py',a:ctrlA*nw*(1-sink)});
  if(at(K.build))lab(null,{k:'legend',X:1430,Y:300,a:E(K.build,.75,.9)});
  if(at(K.build))lab([0,0,HZ+100],{k:'note',t:'all hosts in 10.0.0.0/16',c:C.navy,dy:30,a:E(K.build,.8,.95)});
  if(at(K.connect)){const P2=chans[2].c.getPointAt(.45);lab([P2.x,P2.y,P2.z],{k:'tiny',t:'OpenFlow 1.3',c:C.clay,dx:18,al:'left',a:E(K.connect,.65,.8)})}
  if(at(K.connect))lab([0,100,CZ+60],{k:'chip',t:'port 6633',c:C.clay,dy:-30,a:E(K.connect,.2,.4),pop:L(K.connect,.2,.4)});

  /* --- flow tables --- */
  const T=[[],[],[]];// forwarding rows per switch: {c, f, a}
  let miss=[0,0,0],pol=[0,0,0],mit=[0,0,0],mitF=1;
  for(let s=0;s<3;s++){miss[s]=IN(K.connect,.5+s*.1,.62+s*.1)*(1-sink);
    pol[s]=(after(K.packetin)?(at(K.packetin)?E(K.packetin,.02,.14):1):0)*(1-sink)}
  const fw=(s,c,f,a)=>T[s].push({c,f,a});
  if(between(K.pingall,K.evidence)){[5,7,5].forEach((n,s)=>{for(let i=0;i<n;i++)fw(s,null,null,IN(K.pingall,.18+i*.08+s*.02,.28+i*.08+s*.02))})}
  // Task 2: one learned row per switch as the reply comes back, then both directions
  const hop=s=>.06+(2-s)*.25;// flowmod: reply reaches s3, s2, s1 in turn
  if(at(K.flowmod)){[0,1,2].forEach(s=>fw(s,C.navy,1,E(K.flowmod,hop(s)+.17,hop(s)+.22)))}
  if(between(K.priority,K.idle)){const idle=at(K.idle)?1-L(K.idle,.08,.62):1;const out=at(K.idle)?1-E(K.idle,.62,.78):1;
    [0,1,2].forEach(s=>{fw(s,C.navy,.9*idle,out);fw(s,C.cob,(at(K.priority)?.95:.95)*idle,out);
      if(after(K.tests))fw(s,C.sun,(at(K.tests)?1:1)*idle,(at(K.tests)?E(K.tests,.78,.9):1)*out)})}
  // Task 3: ICMP h1-h5 on s1 s2, TCP h3-h7 on s2 s3, h8's attempts pile up on s3
  const h8n=(n,a)=>{for(let i=0;i<n;i++)fw(2,C.h8,1-((i*.37)%.5),a(i))};
  if(between(K.traffic,K.compare)){const a0=IN(K.traffic,.15,.3);
    [0,1].forEach(s=>{fw(s,C.cob,1,a0);fw(s,C.cob,1,a0)});[1,2].forEach(s=>{fw(s,C.cob,1,IN(K.traffic,.25,.4));fw(s,C.cob,1,IN(K.traffic,.25,.4))});
    h8n(at(K.traffic)?7:7,i=>IN(K.traffic,.35+i*.08,.42+i*.08))}
  if(between(K.tuple,K.alert)){const n=at(K.alert)?9:3;h8n(n,i=>i<3?1:IN(K.alert,.25+(i-3)*.06,.32+(i-3)*.06))}
  if(at(K.drop)){h8n(9,i=>1-E(K.drop,.75,.95))}
  if(at(K.isolate)){[0,1,2].forEach(s=>fw(s,C.cob,1,E(K.isolate,.6,.72)))}
  if(at(K.recover)){[0,1,2].forEach(s=>fw(s,C.cob,1-L(K.recover,0,.7),1-E(K.recover,.7,.8)));fw(2,C.h8,1,E(K.recover,.8,.9));fw(2,C.navy,1,E(K.recover,.84,.94))}
  if(between(K.drop,K.recover)){for(let s=0;s<3;s++)mit[s]=at(K.drop)?E(K.drop,.36+s*.05,.46+s*.05):at(K.recover)?1-E(K.recover,.42,.5):1;
    mitF=at(K.drop)?1:at(K.isolate)?lerp(.92,.7,L(K.isolate,0,1)):lerp(.7,0,L(K.recover,0,.42))}
  if(between(K.integrate,K.metrics))for(let s=0;s<3;s++){fw(s,C.cob,1,(1-sink));}
  for(let s=0;s<3;s++){const r=rows[s];const v=a=>a*nw;
    setRow(r[0],v(miss[s]),{kind:'miss'});
    for(let i=0;i<NFWD;i++){const q=T[s][i];if(q)setRow(r[1+i],v(q.a),{c:q.c||null,f:q.f});else setRow(r[1+i],0)}
    setRow(r[NFWD+1],v(pol[s]),{kind:'pol'});setRow(r[NFWD+2],v(mit[s]),{kind:'mit',f:mitF})}
  setA(slotM,at(K.priority)?E(K.priority,.3,.45)*.9:0);

  /* --- rack close-ups: what each row is --- */
  if(at(K.evidence)){const a=E(K.evidence,.1,.3);
    lab([SX[2]-66,ROW_Y.miss,-32],{k:'rowl',t:'table-miss',sub:'priority 0 · to controller',c:C.clay,a});
    lab([SX[2]-66,ROW_Y.fwd(2),-32],{k:'rowl',t:'learned rules',sub:'from pingall',c:C.ink2,a:E(K.evidence,.25,.45)});
    lab([SX[2],178,-37],{k:'chip',t:'OpenFlow13 · is_connected',c:C.green,dy:-30,a:E(K.evidence,.45,.65),pop:L(K.evidence,.45,.65)});
    lab([SX[2]+80,0,0],{k:'tiny',t:'same on s1 and s2',c:C.navy,al:'left',dx:10,dy:10,a:E(K.evidence,.7,.85)})}
  if(at(K.priority)||at(K.idle)||at(K.compare)){const isP=at(K.priority),isI=at(K.idle);const a=isP?E(K.priority,.05,.25):1;
    const pl=(y,t,sub,c,aa=a)=>lab([SX[2]-66,y,-32],{k:'rowl',t,sub,c,a:aa});
    if(isP||isI){pl(ROW_Y.mit,'200','mitigation · Task 4',C.mute,isP?E(K.priority,.3,.45):0);pl(ROW_Y.pol,'100','DROP h6 → h7 · permanent',C.red);
      pl(ROW_Y.fwd(0)+6,'10',isI?'forwarding · idle 5 s':'forwarding · idle 5 s',C.navy,isI?1-E(K.idle,.62,.78):a);pl(ROW_Y.miss,'0','table-miss · permanent',C.clay)}
    if(isI)lab([SX[2]+70,ROW_Y.fwd(1),-32],{k:'timer',v:5*(1-L(K.idle,.08,.62)),a:1-E(K.idle,.8,.95)});
    if(at(K.compare)){pl(ROW_Y.fwd(0)+6,'h3 → h7','one connection · one entry each way',C.cob);
      lab([SX[2]+66,ROW_Y.fwd(5),-32],{k:'rowl',al:'left',t:'h8 → h7',sub:'a new entry for every attempt',c:C.ink2,a:E(K.compare,.3,.5)})}}
  if(at(K.priority)){// the check walks down from the top and stops at the first match
    const y=lerp(ROW_Y.mit+14,ROW_Y.pol,I(K.priority,.45,.7));lab([SX[2]+62,y,-32],{k:'probe',a:E(K.priority,.42,.5),hit:pr(K.priority)>.7});
    if(pr(K.priority)>.72)lab([SX[2]+62,ROW_Y.pol,-32],{k:'chip',t:'h6 → h7 · first match: drop',c:C.red,al:'left',dx:56,a:E(K.priority,.72,.85),pop:L(K.priority,.72,.85)})}

  /* --- Task 1: pingall --- */
  if(at(K.pingall)){const pairs=[];HS.forEach((a,i)=>HS.forEach((b,j)=>{if(i!==j)pairs.push([i,j])}));
    pairs.forEach(([i,j],n)=>{const s0=.08+n*(.72/56),f=seg(pr(K.pingall),s0,s0+.12);if(f>0&&f<1)putP(route(HS[i][0],HS[j][0]).at(io(f)),HS[i][3],.7)});
    lab(null,{k:'matrix',X:1400,Y:320,p0:pr(K.pingall),a:E(K.pingall,.02,.12)})}
  if(at(K.evidence))lab(null,{k:'matrix',X:1400,Y:320,p0:1,a:1-E(K.evidence,0,.2)});

  /* --- Task 2: Packet_In, MAC learning, flooding, FlowMod --- */
  if(at(K.packetin)){const p=pr(K.packetin);const up=(s,a,b,c)=>{const f=seg(p,a,b);if(f>0&&f<1)putQ(chans[s].c.getPointAt(f),c,1,f*3)};
    const r1=route('h1','h7');// h1's first packet: to s1, wait, then flooded out of every port
    if(p<.3)putP(toSw('h1',0).at(io(seg(p,.04,.28))),C.cob);
    up(0,.26,.46,C.cob);
    const fl=['h2','h3','h4','h5','h6','h7','h8'];
    if(p>.5)fl.forEach(d=>{const r=route('h1',d);const f=io(seg(p,.5,.95));if(f<1)putP(r.at(lerp(.36,1,f)),'#8E9CDB',.85)});
    up(1,.62,.8,C.cob);up(2,.72,.9,C.cob);
    lab(null,{k:'mac',X:1300,Y:610,rows:[0,1,2].map(s=>E(K.packetin,[.44,.78,.88][s],[.54,.86,.96][s])),a:E(K.packetin,.4,.5)})}
  if(at(K.flowmod)){const p=pr(K.flowmod);
    lab(null,{k:'mac',X:1300,Y:610,rows:[1,1,1],h7:[0,1,2].map(s=>E(K.flowmod,hop(2-s)+.08,hop(2-s)+.12)),a:1});
    // the reply h7 -> h1 stops at each switch: Packet_In up, FlowMod down, then on to the next switch
    const r=route('h7','h1');const stops=[.08,.4,.72,.95];// s3, s2, s1, h1 along the route (approx.)
    const segs=[[0,.06,0,stops[0]],[.23,.31,stops[0],stops[1]],[.48,.56,stops[1],stops[2]],[.73,.84,stops[2],1]];
    let pos=null;segs.forEach(([a,b,f0,f1],i)=>{if(p>=a&&p<=b)pos=r.at(lerp(f0,f1,io(seg(p,a,b))));if(i<3&&p>b&&p<segs[i+1][0])pos=r.at(f1)});
    if(pos&&p<.84)putP(pos,C.navy);
    [2,1,0].forEach(s=>{const h=hop(s);const fu=seg(p,h,h+.08);if(fu>0&&fu<1)putQ(chans[s].c.getPointAt(fu),C.navy,1,fu*3);
      const fd=seg(p,h+.09,h+.17);if(fd>0&&fd<1){fly[s].visible=true;flyM[s].color.set('#FFFFFF');const q=chans[s].c.getPointAt(1-fd*.85);
        if(fd<.85)fly[s].position.copy(q);else fly[s].position.copy(q.lerp(V3(SX[s],ROW_Y.fwd(0),-32),seg(fd,.85,1)))}});
    // a later packet of the same flow goes straight through: no Packet_In
    const f2=seg(p,.86,.99);if(f2>0&&f2<1)putP(r.at(io(f2)),C.navy);
    if(p>.9)lab([(SX[1]+SX[2])/2,15,0],{k:'chip',t:'no Packet_In',c:C.green,dy:-40,a:E(K.flowmod,.9,.97),pop:L(K.flowmod,.9,.97)})}
  if(at(K.priority)){const f=seg(pr(K.priority),.05,.4);if(f>0)putP(toSw('h6',2).at(io(f)),C.sun,f<1?1:1-seg(pr(K.priority),.85,.95))}

  /* --- Task 2: the three pings --- */
  const res=(arr,X,Y)=>lab(null,{k:'results',X,Y,rows:arr});
  if(at(K.tests)){const p=pr(K.tests);
    const go=(a,b,s0,s1,stop)=>{const f=seg(p,s0,s1);if(f<=0)return;const r=stop!==undefined?toSw(a,stop):route(a,b);if(f<1||stop!==undefined)putP(r.at(io(f)),HS[HI[a]][3],stop!==undefined&&f>=1?1-seg(p,s1+.02,s1+.1):1)};
    go('h1','h7',.04,.28);go('h6','h7',.34,.46,2);go('h6','h1',.6,.88);
    if(p>.47)lab([SX[2],40,40],{k:'x',a:E(K.tests,.47,.52)});
    if(p>.47)lab(null,{k:'stamp',X:1580,Y:700,t:'dropped',a:E(K.tests,.47,.6),s:L(K.tests,.47,.6)});
    res([['h1 → h7','reply',C.green,E(K.tests,.26,.32)],['h6 → h7','dropped at s3',C.red,E(K.tests,.47,.53)],['h6 → h1','reply',C.green,E(K.tests,.86,.92)]],1380,330)}

  /* --- Task 3: three kinds of traffic. Packets move only in this step; afterwards the flow tables keep the result --- */
  const tr=at(K.traffic)?E(K.traffic,.05,.2):0;
  const conn=between(K.traffic,K.compare)?(at(K.traffic)?E(K.traffic,.2,.35):1):0;setA(connM,.85*conn);
  if(tr>0){const r15=route('h1','h5'),r37=route('h3','h7'),r87=route('h8','h7');
    for(let i=0;i<3;i++){const f=((t*.16+i/3)%1);putP(r15.at(f),C.cob,.8*tr)}// ICMP echo requests
    for(let i=0;i<2;i++){const f=((t*.16+i/2+.25)%1);putP(r37.at(f),'#7E8FDA',.6*tr)}// messages inside the one connection
    if(pr(K.traffic)>.3){for(let i=0;i<4;i++){const f=((t*.22+i/4)%1);putP(r87.at(f),C.h8,.75*tr)}// each attempt is a new connection
      const g=(t*.22)%1;putQ(chans[2].c.getPointAt(g),C.h8,.8,g*4)}}
  if(at(K.traffic)||at(K.poll)){const a=at(K.traffic)?1:1-E(K.poll,0,.2);
    lab([HS[0][1],80,HZ],{k:'gen',t:'ICMP → h5',sub:'5 /s · 10 s',c:C.cob,a:a*E(K.traffic,.1,.25)});
    lab([HS[2][1],80,HZ],{k:'gen',t:'TCP → h7 :5001',sub:'one connection · 20 msg/s',c:C.cob,a:a*E(K.traffic,.2,.35)});
    lab([HS[7][1],80,HZ],{k:'gen',t:'new connections → h7',sub:'many short attempts',c:C.ink2,a:a*E(K.traffic,.3,.45)})}

  /* --- Task 3/4: the 2 s monitoring round --- */
  const mon=between(K.poll,K.recover)?(at(K.poll)?E(K.poll,0,.15):1):0;
  const ph=(t%2)/2;setRing(ph,mon);
  if(mon>0&&between(K.poll,K.csv)){[0,1,2].forEach(s=>{if(ph<.22)putQ(chans[s].c.getPointAt(1-ph/.22),C.clay,.9*mon,ph*8);else if(ph<.48)putQ(chans[s].c.getPointAt((ph-.22)/.26),'#FFFFFF',.9*mon,ph*8)})}
  if(at(K.poll)){lab([0,100,CZ-12],{k:'chip',t:'every 2 s',c:C.clay,dx:150,dy:0,al:'left',a:E(K.poll,.15,.3),pop:L(K.poll,.15,.3)});
    {const q=chans[0].c.getPointAt(.5);lab([q.x,q.y,q.z],{k:'rowl',t:'stats request',sub:'flow + port',c:C.clay,dx:-14,a:E(K.poll,.3,.45)})}
    {const q=chans[2].c.getPointAt(.5);lab([q.x,q.y,q.z],{k:'rowl',al:'left',t:'stats reply',sub:'packets · bytes · durations',c:C.ink2,dx:14,a:E(K.poll,.45,.6)})}}
  if(at(K.csv))lab(null,{k:'csv',X:960,Y:320,a:E(K.csv,.05,.2),n:Math.min(6,1+Math.floor(L(K.csv,.1,.95)*6))});

  /* --- Task 4: the IDS gauge --- */
  const gA=between(K.tuple,K.recover)||at(K.metrics)?(at(K.tuple)?E(K.tuple,.15,.35):1):0;
  gaugeG.visible=gA>.004;gaugeG.scale.setScalar(Math.max(.001,back(cl(gA))));
  let rate=0;// new flows per second the gauge shows (schematic: target rates, not measurements)
  if(at(K.tuple))rate=lerp(0,1.5,E(K.tuple,.5,.9));
  if(at(K.low))rate=2;if(at(K.alert))rate=lerp(2,25,I(K.alert,.1,.45));
  if(at(K.drop))rate=lerp(25,0,I(K.drop,.5,.9));
  const lv=cl(rate*UNIT,1,GH);lev.scale.y=lv;lev.position.y=6.5+lv/2;tint(levM,C.green,C.red,rate>10?1:0);setA(thrM,1);
  if(gA>0){lab([GX,242,CZ+10],{k:'tiny',t:'new flows / s',c:C.navy,dy:-20,a:gA});
    lab([GX+34,6+10*UNIT,CZ+10],{k:'rowl',al:'left',t:'10',sub:'threshold',c:C.red,dx:4,a:gA});
    [0,20].forEach(v=>lab([GX-32,6+v*UNIT,CZ+10],{k:'rowl',t:String(v),c:C.mute,dx:-2,a:gA}))}
  // SYNs from h8 and their Packet_Ins
  const nSyn=at(K.tuple)||at(K.low)?2:at(K.alert)?(pr(K.alert)<.1?2:7):0,vSyn=at(K.alert)?.26:.16;
  if(nSyn>0){const r87=route('h8','h7');
    for(let i=0;i<nSyn;i++){const f=(t*vSyn+i/nSyn)%1;putP(r87.at(f),C.h8,.85);if(i%2===0){const g=(t*vSyn+i/nSyn+.4)%1;putQ(chans[2].c.getPointAt(g),C.h8,.8,g*4)}}}
  if(at(K.tuple))lab(null,{k:'tuple',X:120,Y:330,a:E(K.tuple,.05,.2),q:L(K.tuple,.2,.9)});
  if(at(K.low)){lab([HS[7][1],80,HZ],{k:'gen',t:'h8 → h7',sub:'target 2 /s',c:C.ink2,a:E(K.low,.05,.2)});
    lab([GX+40,30,CZ+10],{k:'chip',t:'below 10 · no alert',c:C.green,dx:10,al:'left',dy:20,a:E(K.low,.45,.6),pop:L(K.low,.45,.6)});
    lab([GX+40,30,CZ+10],{k:'tiny',t:'h8’s connections succeed',c:C.green,al:'left',dx:10,dy:62,a:E(K.low,.6,.75)})}
  if(at(K.alert)){lab([HS[7][1],80,HZ],{k:'gen',t:'h8 → h7',sub:'target 50 /s',c:C.ink2,a:E(K.alert,.05,.2)});
    lab(null,{k:'stamp',X:400,Y:690,t:'alert',a:E(K.alert,.45,.6),s:L(K.alert,.45,.6)});
    lab(null,{k:'alert',X:120,Y:330,a:E(K.alert,.55,.7)})}

  /* --- Task 4: the DROP rule goes down, barrier replies come up --- */
  if(at(K.drop)){const p=pr(K.drop);[0,1,2].forEach(s=>{const a=.08+s*.05,b=a+.28;const fd=seg(p,a,b);
      if(fd>0&&fd<1){fly[s].visible=true;flyM[s].color.set(C.red);const q=chans[s].c.getPointAt(1-fd*.85);if(fd<.85)fly[s].position.copy(q);else fly[s].position.copy(q.lerp(V3(SX[s],ROW_Y.mit,-32),seg(fd,.85,1)))}
      const fb=seg(p,.52+s*.04,.72+s*.04);if(fb>0&&fb<1)putQ(chans[s].c.getPointAt(fb),C.green,1,fb*3)});
    // h8's packets now stop at s3
    const r=toSw('h8',2);for(let i=0;i<2;i++){const f=(t*.25+i/2)%1;if(p>.5)putP(r.at(f),C.h8,f>.9?1-(f-.9)*10:1)}
    lab([-130,90,CZ+60],{k:'chip',t:'MITIGATION_INSTALLED',c:C.green,dx:-16,dy:-14,al:'right',a:E(K.drop,.8,.92),pop:L(K.drop,.8,.92)});
    lab([-130,90,CZ+60],{k:'tiny',t:'3 / 3 barrier replies',c:C.green,dx:-16,dy:26,al:'right',a:E(K.drop,.84,.95)})}
  if(between(K.drop,K.recover)&&!(at(K.recover)&&pr(K.recover)>.5)){const a=at(K.drop)?E(K.drop,.55,.7):at(K.recover)?1-E(K.recover,.4,.5):1;
    lab(at(K.drop)?[SX[0]-62,ROW_Y.mit,-32]:[SX[2]+62,ROW_Y.mit,-32],{k:'rowl',al:at(K.drop)?'right':'left',t:'200',sub:'DROP h8 → h7 · hard 30 s',c:C.red,a})}

  /* --- Task 4: isolation and recovery --- */
  if(at(K.isolate)){const p=pr(K.isolate);
    const f1=seg(p,.06,.3);if(f1>0)putP(toSw('h8',2).at(io(f1)),C.h8,f1<1?1:1-seg(p,.32,.4));
    if(p>.3)lab([SX[2],40,40],{k:'x',a:E(K.isolate,.3,.36)});
    const f2=seg(p,.45,.8);if(f2>0&&f2<1)putP(route('h1','h7').at(io(f2)),C.cob);
    res([['h8 → h7','dropped at s3',C.red,E(K.isolate,.3,.38)],['h1 → h7','reply',C.green,E(K.isolate,.78,.86)]],1380,330)}
  if(at(K.recover)){const p=pr(K.recover);
    lab([SX[2]+62,ROW_Y.mit,-32],{k:'timer',dx:14,dy:-52,v:30*mitF,a:1-E(K.recover,.42,.5),big:1});
    [0,1,2].forEach(s=>{const f=seg(p,.44,.62);if(f>0&&f<1)putQ(chans[s].c.getPointAt(f),'#FFFFFF',1,f*3)});
    lab([-130,90,CZ+60],{k:'chip',t:'FLOW_REMOVED · hard timeout',c:C.clay,dx:-16,dy:-14,al:'right',a:E(K.recover,.55,.65),pop:L(K.recover,.55,.65)});
    const f2=seg(p,.7,.92);if(f2>0&&f2<1)putP(route('h8','h7').at(io(f2)),C.h8);
    lab(null,{k:'events',X:1300,Y:330,a:E(K.recover,.6,.72),q:L(K.recover,.62,.95)})}

  /* --- Task 5 --- */
  if(at(K.integrate))lab(null,{k:'stages',X:1300,Y:300,a:E(K.integrate,.05,.18),q:L(K.integrate,.15,.9)});
  if(at(K.runs))lab(null,{k:'runs',X:1300,Y:300,a:E(K.runs,.02,.12),p0:pr(K.runs)});
  if(at(K.metrics))lab(null,{k:'metrics',X:120,Y:330,a:E(K.metrics,.05,.2),q:L(K.metrics,.1,.9)});
  if(between(K.integrate,K.metrics))setRing(ph,1);

  // flush instances
  for(let i=np;i<NP;i++){dummy.scale.setScalar(.001);dummy.position.set(0,-50,0);dummy.updateMatrix();pk.setMatrixAt(i,dummy.matrix)}
  for(let i=nq;i<NQ;i++){dummy.scale.setScalar(.001);dummy.position.set(0,-50,0);dummy.updateMatrix();mq.setMatrixAt(i,dummy.matrix)}
  pk.instanceMatrix.needsUpdate=true;mq.instanceMatrix.needsUpdate=true;if(pk.instanceColor)pk.instanceColor.needsUpdate=true;if(mq.instanceColor)mq.instanceColor.needsUpdate=true;
}
function before(k){return si<k}

/* ================= overlay (2D) ================= */
const ov=document.getElementById('ov'),x=ov.getContext('2d');
function font(o){return (o.i?'italic ':'')+(o.w||400)+' '+(o.s||24)+'px '+(o.f||SANS)}
function T(s,X,Y,o={}){if((o.a??1)<=0.003)return;x.save();x.globalAlpha*=o.a??1;x.fillStyle=o.c||C.ink;x.font=font(o);x.textAlign=o.al||'left';x.textBaseline=o.bl||'alphabetic';
  if('letterSpacing' in x)x.letterSpacing=(o.ls||0)+'px';x.fillText(s,X,Y);x.restore()}
function TW(s,o){x.save();x.font=font(o);if('letterSpacing' in x)x.letterSpacing=(o.ls||0)+'px';const w=x.measureText(s).width;x.restore();return w}
function rr(X,Y,w,h,r){x.beginPath();x.roundRect?x.roundRect(X,Y,w,h,Math.max(0,Math.min(r,w/2,h/2))):x.rect(X,Y,w,h)}
function box(X,Y,w,h,o={}){if(w<=0||h<=0||(o.a??1)<=0.003)return;x.save();x.globalAlpha*=o.a??1;rr(X,Y,w,h,o.r??8);
  if(o.fill){x.fillStyle=o.fill;x.fill()}if(o.stroke){x.strokeStyle=o.stroke;x.lineWidth=o.lw||2;if(o.dash)x.setLineDash(o.dash);x.stroke()}x.restore()}
function ln(a,b,c,d,o={}){if((o.a??1)<=0.003)return;x.save();x.globalAlpha*=o.a??1;x.strokeStyle=o.c||C.navy;x.lineWidth=o.lw||2;x.lineCap='round';if(o.dash)x.setLineDash(o.dash);x.beginPath();x.moveTo(a,b);x.lineTo(c,d);x.stroke();x.restore()}
function chip(X,Y,s,c,o={}){const sz=o.s||20,w=TW(s,{f:MONO,s:sz,w:600})+28,h=sz*1.85;const a=o.a??1;if(a<=.003)return;let X0=o.al==='right'?X-w:o.al==='left'?X:X-w/2;
  const sc=o.pop!==undefined?back(cl(o.pop)):1;x.save();x.translate(X0+w/2,Y);x.scale(sc,sc);x.translate(-(X0+w/2),-Y);
  box(X0,Y-h/2,w,h,{fill:o.bg||'#FFFFFF',stroke:c,lw:2,r:4,a});T(s,X0+14,Y+sz*.36,{f:MONO,s:sz,w:600,c,a});x.restore()}
function tick(X,Y,c,a){if(a<=.003)return;x.save();x.globalAlpha*=a;x.strokeStyle=c;x.lineWidth=3.5;x.lineCap='round';x.lineJoin='round';x.beginPath();x.moveTo(X-8,Y);x.lineTo(X-2,Y+6);x.lineTo(X+9,Y-7);x.stroke();x.restore()}
function cross(X,Y,c,a,r=7){ln(X-r,Y-r,X+r,Y+r,{c,lw:3.5,a});ln(X-r,Y+r,X+r,Y-r,{c,lw:3.5,a})}
let VW=1,VH=1,SC=1,OX=0,OY=0;
function proj(p){tmpV.set(p[0],p[1],p[2]).project(cam);return [((tmpV.x+1)/2*VW-OX)/SC,((1-tmpV.y)/2*VH-OY)/SC,tmpV.z]}
function card(X,Y,w,h,o={}){box(X+3,Y+5,w,h,{fill:'rgba(20,32,43,.08)',r:8,a:o.a});box(X,Y,w,h,{fill:'#FFFFFF',stroke:o.c||C.navy,lw:2,r:8,a:o.a})}

function drawLabel(L){const a=L.a??1;if(a<=.004)return;let X,Y,z=0;if(L.p){[X,Y,z]=proj(L.p);if(z>1)return}else{X=L.X;Y=L.Y}const sx=X+(L.dx||0),sy=Y+(L.dy||0);
  switch(L.k){
  case 'host':T(L.t,X,Y+20,{f:SERIF,s:30,w:500,c:C.ink,al:'center',a});T(L.sub,X,Y+42,{f:MONO,s:15,w:600,c:L.c,al:'center',a});break;
  case 'sw':T(L.t,X,Y+30,{f:MONO,s:20,w:600,c:C.navy,al:'center',a});break;
  case 'ctrl':T(L.t,X,Y-34,{f:SERIF,s:32,w:500,c:C.ink,al:'center',a});T(L.sub,X,Y-12,{f:MONO,s:14,w:600,c:C.clay,al:'center',a});break;
  case 'note':T(L.t,sx,sy,{f:MONO,s:18,w:600,c:L.c,al:L.al||'center',a});break;
  case 'tiny':T(L.t,sx,sy,{f:MONO,s:17,w:600,c:L.c,al:L.al||'center',a});break;
  case 'chip':chip(sx,sy,L.t,L.c,{s:19,a,pop:L.pop,al:L.al});break;
  case 'x':cross(X,Y,C.red,a,12);break;
  case 'legend':[[C.cob,'authorised users · h1–h5'],[C.sun,'guest · h6'],[C.navy,'server to protect · h7'],[C.h8,'security test host · h8'],[C.clay,'controller and its messages']].forEach(([c,t],i)=>{const y=Y+i*30;box(X,y-9,14,14,{fill:c,r:7,a});T(t,X+26,y+3,{f:MONO,s:15,w:600,c:C.ink2,a})});break;
  case 'stamp':{const s=lerp(1.6,1,eo5(cl(L.s)));x.save();x.translate(sx,sy);x.rotate(-.08);x.scale(s,s);T(L.t,0,0,{f:SERIF,s:120,i:true,w:500,c:C.red,al:'center',a});x.restore();break}
  case 'rowl':{const al=L.al||'right',d=al==='right'?-12:12;T(L.t,sx+d,sy+4,{f:MONO,s:18,w:600,c:L.c,al,a});if(L.sub)T(L.sub,sx+d,sy+24,{f:MONO,s:14,c:L.c===C.mute?C.mute:C.ink2,al,a});
    ln(sx+(al==='right'?-6:6),sy,sx,sy,{c:L.c,lw:2,a});break}
  case 'probe':{x.save();x.globalAlpha*=a;x.fillStyle=L.hit?C.red:C.navy;x.beginPath();x.moveTo(sx+6,sy);x.lineTo(sx+26,sy-10);x.lineTo(sx+26,sy+10);x.closePath();x.fill();x.restore();break}
  case 'timer':T((L.v).toFixed(1)+' s',X+(L.dx??14),sy+10,{f:SERIF,s:L.big?44:38,w:500,c:C.navy,a});break;
  case 'gen':{const w=Math.max(TW(L.t,{f:MONO,s:17,w:600}),TW(L.sub,{f:MONO,s:15}))+26,h=56,Y0=Y-h-40;ln(X,Y-8,X,Y0+h,{c:L.c,lw:1.5,a});
    box(X-w/2,Y0,w,h,{fill:'#FFFFFF',stroke:L.c,lw:2,r:6,a});T(L.t,X,Y0+23,{f:MONO,s:17,w:600,c:C.ink,al:'center',a});T(L.sub,X,Y0+45,{f:MONO,s:15,c:L.c,al:'center',a});break}
  case 'matrix':{const n=8,cs=40,w=n*cs+90,h=n*cs+92,X0=X,Y0=Y;card(X0,Y0,w,h,{a,c:C.navy});T('pingall',X0+20,Y0+32,{f:MONO,s:17,w:600,c:C.navy,a});
    T('to →',X0+w-20,Y0+32,{f:MONO,s:14,c:C.mute,al:'right',a});
    let k=0;for(let i=0;i<n;i++){T(HS[i][0],X0+20,Y0+76+i*cs,{f:MONO,s:15,w:600,c:C.ink2,a});T(HS[i][0],X0+74+i*cs,Y0+h-14,{f:MONO,s:13,w:600,c:C.ink2,al:'center',a});
      for(let j=0;j<n;j++){const cx=X0+74+j*cs,cy=Y0+70+i*cs;if(i===j){ln(cx-6,cy,cx+6,cy,{c:C.line,lw:2,a});continue}
        const s0=.08+k*(.72/56)+.12;const on=cl((L.p0-s0)/.03);box(cx-8,cy-8,16,16,{fill:C.dim,r:8,a});box(cx-8,cy-8,16,16,{fill:C.green,r:8,a:a*on});k++}}break}
  case 'mac':{const w=520,h=60+3*40+(L.h7?3*40:0)+10,X0=sx,Y0=sy-h;card(X0,Y0,w,h,{a,c:C.clay});T('mac_to_port · learned per switch',X0+20,Y0+32,{f:MONO,s:15,w:600,c:C.clay,a});
    const row=(i,sw,mac,port,c,q)=>{const y=Y0+70+i*40;box(X0+14,y-22,w-28,34,{fill:'#F6F2EC',r:5,a:a*q});T(sw,X0+28,y,{f:MONO,s:17,w:600,c:C.navy,a:a*q});
      x.save();T(mac,X0+80,y,{f:MONO,s:17,c:C.ink,a:a*q});x.restore();T('port '+port,X0+w-28,y,{f:MONO,s:17,w:600,c,al:'right',a:a*q})};
    [0,1,2].forEach(s=>row(s,'s'+(s+1),'00:00:00:00:01:11  h1',[1,4,4][s],C.cob,L.rows[s]));
    if(L.h7)[2,1,0].forEach((s,i)=>row(3+i,'s'+(s+1),'00:00:00:00:03:20  h7',[2,5,3][s],C.navy,L.h7[i]));break}
  case 'results':{const w=440,h=40+L.rows.length*52,X0=X,Y0=Y;card(X0,Y0,w,h,{a:Math.max(...L.rows.map(r=>r[3]))>0?1:0,c:C.navy});
    L.rows.forEach(([pair,txt,c,q],i)=>{const y=Y0+46+i*52;T(pair,X0+24,y,{f:MONO,s:22,w:600,c:C.ink,a:q});T(txt,X0+w-60,y,{f:MONO,s:18,w:600,c,al:'right',a:q});
      if(c===C.green)tick(X0+w-34,y-7,c,q);else cross(X0+w-34,y-7,c,q,8)});break}
  case 'csv':{const cols1=['timestamp','round','switch','active_flows','packet_count','byte_count','avg_duration_s','max_duration_s'];
    const cols2=['timestamp','round','switch','port','rx_packets','tx_packets','rx_bytes','tx_bytes','…'];
    const tbl=(Y0,name,cols)=>{const cw=cols.map(c=>TW(c,{f:MONO,s:13,w:600})+18),w=cw.reduce((p,q)=>p+q,0)+32,h=58+6*24+16;card(X,Y0,w,h,{a,c:C.navy});
      T(name,X+16,Y0+28,{f:MONO,s:16,w:600,c:C.navy,a});let cx=X+16;const cxs=cols.map((c,i)=>{const v=cx;cx+=cw[i];return v});cols.forEach((c,i)=>T(c,cxs[i],Y0+54,{f:MONO,s:13,w:600,c:C.ink2,a}));
      for(let r=0;r<L.n;r++){const y=Y0+66+r*24;cols.forEach((c,i)=>{if(c==='…')return;const bw=(c==='switch'?.5:c==='round'?.4:c==='port'?.4:c==='timestamp'?.85:.6)*(cw[i]-18);box(cxs[i],y+4,bw,10,{fill:i===2?C.navy:C.dim,r:3,a:a*(i===2?.5:1)})})}};
    tbl(Y,'flow_stats.csv · one row per switch per round',cols1);tbl(Y+250,'port_stats.csv · one row per port per round',cols2);break}
  case 'tuple':{const w=640,h=330,X0=X,Y0=Y;card(X0,Y0,w,h,{a,c:C.ink2});T('one new TCP flow',X0+22,Y0+34,{f:MONO,s:16,w:600,c:C.ink2,a});
    const f=[['src IP','10.0.3.99 · h8'],['dst IP','10.0.3.40 · h7'],['src port','new for each attempt'],['dst port','5001'],['protocol','TCP · SYN, no ACK']];
    f.forEach(([k,v],i)=>{const q=eo(seg(L.q,i*.1,.12+i*.1));const y=Y0+78+i*40;T(k,X0+22,y,{f:MONO,s:17,w:600,c:C.navy,a:a*q});T(v,X0+170,y,{f:MONO,s:19,c:C.ink,a:a*q})});
    const q2=eo(seg(L.q,.62,.8));ln(X0+22,Y0+h-62,X0+w-22,Y0+h-62,{c:C.line,lw:1.5,a:a*q2});T('rate = N',X0+22,Y0+h-24,{f:SERIF,s:26,i:true,c:C.clay,a:a*q2});T('new',X0+22+TW('rate = N',{f:SERIF,s:26,i:true})+1,Y0+h-18,{f:SERIF,s:15,i:true,c:C.clay,a:a*q2});T('/ Δt ,   Δt = 2 s monitoring round',X0+140,Y0+h-24,{f:SERIF,s:26,i:true,c:C.clay,a:a*q2});break}
  case 'alert':{const w=560,h=262,X0=X,Y0=Y;card(X0,Y0,w,h,{a,c:C.red});T('ALERT',X0+22,Y0+44,{f:MONO,s:30,w:600,c:C.red,a});
    [['timestamp','when the round closed'],['src','h8 · 10.0.3.99'],['rate','above the threshold'],['threshold','10.0 new flows / s']].forEach(([k,v],i)=>{const y=Y0+96+i*42;
      T(k,X0+22,y,{f:MONO,s:17,w:600,c:C.navy,a});T(v,X0+170,y,{f:MONO,s:19,c:C.ink,a})});break}
  case 'events':{const w=560,h=226,X0=X,Y0=Y;card(X0,Y0,w,h,{a,c:C.navy});T('security_events.csv',X0+22,Y0+34,{f:MONO,s:17,w:600,c:C.navy,a});
    [['ALERT','h8 · rate > 10.0',C.red],['MITIGATION_INSTALLED','3 switches · barrier',C.green],['MITIGATION_EXPIRED','hard timeout 30 s',C.clay]].forEach(([e,d,c],i)=>{const q=eo(seg(L.q,i*.25,.2+i*.25));const y=Y0+82+i*48;
      box(X0+14,y-26,w-28,38,{fill:'#F6F2EC',r:5,a:a*q});box(X0+14,y-26,6,38,{fill:c,r:2,a:a*q});T(e,X0+32,y,{f:MONO,s:18,w:600,c:C.ink,a:a*q});T(d,X0+w-26,y,{f:MONO,s:15,c:C.ink2,al:'right',a:a*q})});break}
  case 'stages':{const st=['connectivity','MAC learning','policy','monitoring','detection','mitigation','recovery'];const w=520,h=78+st.length*44+64,X0=X,Y0=Y;card(X0,Y0,w,h,{a,c:C.navy});
    T('run_demo · checked once',X0+22,Y0+34,{f:MONO,s:16,w:600,c:C.navy,a});
    st.forEach((s,i)=>{const q=eo(seg(L.q,i*.1,.1+i*.1));const y=Y0+82+i*44;tick(X0+36,y-6,C.green,a*q);T(s,X0+62,y,{f:SANS,s:22,w:500,c:C.ink,a:a*(.25+.75*q)})});
    const q=eo(seg(L.q,.78,.95));ln(X0+20,Y0+h-58,X0+w-20,Y0+h-58,{c:C.line,lw:1.5,a:a*q});T('→ demo/verification.txt',X0+22,Y0+h-24,{f:MONO,s:17,w:600,c:C.ink2,a:a*q});break}
  case 'runs':{const w=520,h=420,X0=X,Y0=Y;card(X0,Y0,w,h,{a,c:C.navy});T('results/video_full/',X0+22,Y0+36,{f:MONO,s:18,w:600,c:C.navy,a});
    const items=['demo/','run_1/','run_2/','run_3/','run_4/','run_5/','performance_results.md'];
    items.forEach((s,i)=>{const done=i===0?1:i<6?eo(seg(L.p0,.3+(i-1)*.11,.36+(i-1)*.11)):eo(seg(L.p0,.88,.96));const y=Y0+86+i*44;
      T(s,X0+40,y,{f:MONO,s:19,w:i===6?600:500,c:i===6?C.clay:C.ink,a:a*(.2+.8*done)});
      if(i>0&&i<6)T('csv · evidence',X0+w-24,y,{f:MONO,s:14,c:C.mute,al:'right',a:a*done});if(i===0)T('verification.txt',X0+w-24,y,{f:MONO,s:14,c:C.mute,al:'right',a})});
    T('each run: new Ryu, new Mininet, own folder',X0+22,Y0+h-22,{f:MONO,s:15,w:600,c:C.clay,a:a*eo(seg(L.p0,.2,.35))});break}
  case 'metrics':{const w=740,h=390,X0=X,Y0=Y;card(X0,Y0,w,h,{a,c:C.navy});T('performance_results.md',X0+24,Y0+36,{f:MONO,s:17,w:600,c:C.navy,a});
    T('four metrics, averaged over five runs',X0+24,Y0+60,{f:MONO,s:15,c:C.mute,a});
    const ax=Y0+160,xa=X0+50,xb=X0+360,xc=X0+690;const q=L.q;
    ln(X0+30,ax,X0+w-30,ax,{c:C.ink2,lw:2,a});
    [[xa,'first SYN from h8',C.h8,0,'left'],[xb,'ALERT',C.red,.25,'center'],[xc,'last barrier reply',C.green,.45,'right']].forEach(([px,t,c,s0,al])=>{const k=eo(seg(q,s0,s0+.15));box(px-7,ax-7,14,14,{fill:c,r:7,a:a*k});
      T(t,al==='left'?px-7:al==='right'?px+7:px,ax-22,{f:MONO,s:16,w:600,c,al,a:a*k})});
    const br=(x1,x2,t,s0)=>{const k=eo(seg(q,s0,s0+.15));ln(x1,ax+26,x2,ax+26,{c:C.navy,lw:2,a:a*k});ln(x1,ax+18,x1,ax+34,{c:C.navy,lw:2,a:a*k});ln(x2,ax+18,x2,ax+34,{c:C.navy,lw:2,a:a*k});T(t,(x1+x2)/2,ax+64,{f:SERIF,s:30,i:true,c:C.navy,al:'center',a:a*k})};
    br(xa,xb,'detection time',.3);br(xb,xc,'mitigation time',.5);
    T('t(ALERT) − t(first SYN)',(xa+xb)/2,ax+92,{f:MONO,s:14,c:C.ink2,al:'center',a:a*eo(seg(q,.35,.5))});T('t(last barrier) − t(ALERT)',(xb+xc)/2,ax+92,{f:MONO,s:14,c:C.ink2,al:'center',a:a*eo(seg(q,.55,.7))});
    ln(X0+24,Y0+h-102,X0+w-24,Y0+h-102,{c:C.line,lw:1.5,a:a*eo(seg(q,.65,.8))});
    T('average RTT · h1 → h7 · 20 pings',X0+24,Y0+h-64,{f:MONO,s:17,w:600,c:C.cob,a:a*eo(seg(q,.7,.85))});
    T('peak active flows · not table-miss · complete rounds',X0+24,Y0+h-30,{f:MONO,s:17,w:600,c:C.ink2,a:a*eo(seg(q,.8,.95))});break}
  }}

/* headline, caption, title terminal, end card */
const cap={text:'',prev:'',t0:0},hl={ch:-1,prev:-1,t0:0};
const CMD='ryu-manager --ofp-tcp-listen-port 6633 ryu.app.simple_switch_13';
function drawOverlay(){
  if(si===K.title){const p=pr(K.title);const ty=cl(p/.42),n=Math.floor(CMD.length*ty);const tw=1240,th=170;
    const shrink=io(seg(p,.5,.75));const X0=lerp((W-tw)/2,120,shrink),Y0=lerp(300,640,shrink),S=lerp(1,.62,shrink);
    x.save();x.translate(X0,Y0);x.scale(S,S);box(6,10,tw,th,{fill:'rgba(20,32,43,.14)',r:12});box(0,0,tw,th,{fill:'#14202B',r:12});
    [0,1,2].forEach(i=>box(22+i*22,20,12,12,{fill:['#D9472F','#C98316','#2E9E68'][i],r:6,a:.85}));
    T('$ ',30,104,{f:MONO,s:26,w:600,c:'#7FB2E5'});T(CMD.slice(0,n),66,104,{f:MONO,s:26,w:500,c:'#EAF1F8'});
    if(p<.46&&Math.floor(now()/450)%2===0||n<CMD.length)box(66+TW(CMD.slice(0,n),{f:MONO,s:26,w:500})+4,82,14,28,{fill:'#EAF1F8'});
    const en=seg(p,.42,.5);if(en>0)T('↵ Enter',tw-30,150,{f:MONO,s:20,w:600,c:'#F2A93B',al:'right',a:1-seg(p,.55,.7)});
    x.restore();
    const ta=E(K.title,.6,.85);T('CSI201 COURSEWORK II · ENTERPRISE SDN MANAGEMENT',120,150,{f:MONO,s:20,w:600,c:C.navy,ls:4,a:ta});
    T('NetGuardian',112,262,{f:SERIF,s:118,w:500,c:C.ink,ls:-2,a:ta});
    T('forwarding, access control, monitoring, mitigation',120,330,{f:SERIF,s:48,i:true,c:C.navy,a:E(K.title,.7,.92)});
    T('Haoyuan Li  ·  Yueqi Zhao  ·  Jingxuan Feng  ·  Yiming Li  ·  Yuheng Wang',120,970,{f:MONO,s:20,c:C.ink2,a:E(K.title,.85,1)});return}
  if(si===K.end){const a=E(K.end,.55,.8);box(-3000,-2000,8000,5000,{fill:'rgba(240,238,230,.78)',r:0,a:E(K.end,.4,.7)});
    T('From one table-miss rule',112,170,{f:SERIF,s:84,w:500,c:C.ink,ls:-2,a});T('to automatic mitigation.',112,262,{f:SERIF,s:84,i:true,c:C.navy,ls:-2,a:E(K.end,.62,.85)});
    [[8,'hosts'],[3,'switches'],[4,'rule priorities'],[5,'independent runs']].forEach((n,i)=>{const X=120+i*430,q=E(K.end,.7+i*.06,.9+i*.025);
      ln(X,800,X+380*q,800,{c:C.navy,lw:2,a:q});T(String(n[0]),X,930,{f:SERIF,s:120,w:500,c:C.ink,a:q});T(n[1],X,970,{f:MONO,s:20,w:600,c:C.navy,a:q})});
    T('Haoyuan Li · Yueqi Zhao · Jingxuan Feng · Yiming Li · Yuheng Wang',1800,150,{f:MONO,s:17,w:600,c:C.clay,al:'right',a:E(K.end,.35,.5)});return}
  const st=ST[si],ch=st.ch;
  if(hl.ch!==ch){hl.prev=hl.ch;hl.ch=ch;hl.t0=now()}
  const hk=reduce?1:eo(cl((now()-hl.t0-250)/700));
  {const vg=x.createRadialGradient(W/2,H*.52,H*.45,W/2,H*.52,H*1.05);vg.addColorStop(0,'rgba(90,80,64,0)');vg.addColorStop(1,'rgba(90,80,64,.10)');x.fillStyle=vg;x.fillRect(-3000,-2000,8000,5000)}
  const gt=x.createLinearGradient(0,0,0,300);gt.addColorStop(0,'rgba(240,238,230,.96)');gt.addColorStop(.6,'rgba(240,238,230,.82)');gt.addColorStop(1,'rgba(240,238,230,0)');x.fillStyle=gt;x.fillRect(-3000,-2000,8000,2300);
  const HH=CH[ch];T(HH.tag.toUpperCase()+'   ·   '+HH.who,120,84,{f:MONO,s:18,w:600,c:C.navy,ls:3,a:hk});
  T(HH.h[0],116,158,{f:SERIF,s:62,w:500,c:C.ink,ls:-1,a:hk});T(HH.h[1],116,226,{f:SERIF,s:62,i:true,c:C.navy,ls:-1,a:hk});
  if(cap.text!==st.cap){cap.prev=cap.text;cap.text=st.cap;cap.t0=now()}
  const ms=reduce?1e4:now()-cap.t0,kOut=cl(ms/220),kIn=cl((ms-180)/380);
  const gr=x.createLinearGradient(0,840,0,1080);gr.addColorStop(0,'rgba(240,238,230,0)');gr.addColorStop(.45,'rgba(240,238,230,.9)');gr.addColorStop(1,'rgba(240,238,230,.97)');x.fillStyle=gr;x.fillRect(-3000,840,8000,1500);
  if(cap.prev&&kOut<1)T(cap.prev,120,995-kOut*8,{f:SERIF,s:44,c:C.ink,a:1-kOut});
  if(st.cap)T(st.cap,120,995+(1-eo(kIn))*12,{f:SERIF,s:44,c:C.ink,a:eo(kIn)});
}

/* ================= camera & loop ================= */
function camTick(t){const tg=ST[si].cam;const k=reduce?1:io(cl((now()-camT0)/1900));
  camNow.p.set(...tg.p).sub(camFrom.p).multiplyScalar(k).add(camFrom.p);camNow.t.set(...tg.t).sub(camFrom.t).multiplyScalar(k).add(camFrom.t);
  // a slow drift so the model never looks frozen; a slow orbit on the title and the ending
  const orb=(si===K.title||si===K.end)?1:0;const ang=Math.max(0,(now()-camT0)/1000)*.02*orb;
  const dx=camNow.p.x-camNow.t.x,dz=camNow.p.z-camNow.t.z;const ca=Math.cos(ang),sa=Math.sin(ang);
  cam.position.set(camNow.t.x+dx*ca-dz*sa+Math.sin(t*.31)*6,camNow.p.y+Math.sin(t*.23)*4,camNow.t.z+dx*sa+dz*ca);cam.lookAt(camNow.t)}
function resize(){const w=innerWidth,h=innerHeight,d=Math.min(devicePixelRatio||1,2);R.setPixelRatio(d);R.setSize(w,h,false);cam.aspect=w/h;
  // keep the 16:9 design frame inside the window; widen the lens instead of cropping on narrow screens
  cam.fov=w/h>=16/9?30:2*Math.atan(Math.tan(15*Math.PI/180)*(16/9)/(w/h))*180/Math.PI;cam.updateProjectionMatrix();
  ov.width=Math.round(w*d);ov.height=Math.round(h*d);VW=w;VH=h;SC=Math.min(w/W,h/H);OX=(w-W*SC)/2;OY=(h-H*SC)/2;ovD=d}
let ovD=1;addEventListener('resize',resize);resize();
function frame(){const t=now()/1000;camTick(t);update(t);R.render(scene,cam);
  x.setTransform(1,0,0,1,0,0);x.clearRect(0,0,ov.width,ov.height);x.setTransform(ovD*SC,0,0,ovD*SC,ovD*OX,ovD*OY);
  if(si!==K.title&&si!==K.end)LBL.forEach(drawLabel);drawOverlay();requestAnimationFrame(frame)}

/* ================= navigation ================= */
const hud={who:document.getElementById('who'),num:document.getElementById('num'),dots:document.getElementById('dots')};
const notes=document.getElementById('notes'),over=document.getElementById('over'),help=document.getElementById('help');
const esc=s=>String(s).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
function ui(){const st=ST[si],ch=CH[st.ch];hud.who.textContent=ch.tag+' · '+ch.who;hud.num.textContent=String(si+1).padStart(2,'0')+' / '+ST.length;
  const same=ST.map((s,i)=>[s,i]).filter(([s])=>s.ch===st.ch);hud.dots.innerHTML=same.map(([,i])=>'<i class="'+(i<=si?'on':'')+'"></i>').join('');
  if(!notes.hidden)notes.innerHTML='<div class="m">'+(si+1)+' · '+esc(ch.tag)+' · '+esc(ch.who)+'</div><p>'+esc(st.note[1])+'</p><div class="c">'+esc(st.note[0])+'</div>';
  try{history.replaceState(null,'','#'+st.id)}catch(e){}}
function go(i,finished){i=cl(i,0,ST.length-1);camFrom.p.copy(cam.position);camFrom.t.copy(camNow.t);camT0=now();const far=i!==si+1;si=i;
  // the step's own animation starts once the camera has mostly arrived
  t0=finished?now()-ST[i].d*1000-10:now()+(far?0:650);ui()}
function next(){if(now()<t0){t0=now();return}if(pr(si)<1&&!reduce){t0=now()-ST[si].d*1000-10;return}if(si<ST.length-1)go(si+1)}
function prev(){if(si>0)go(si-1,true)}
const toggle=el=>{el.hidden=!el.hidden};
function grid2(){if(!over.hidden){over.hidden=true;return}
  document.getElementById('og').innerHTML=ST.map((s,i)=>'<button type="button" data-i="'+i+'" aria-current="'+(i===si)+'"><span class="n">'+String(i+1).padStart(2,'0')+' · '+esc(CH[s.ch].tag)+'</span><span class="t">'+esc(s.cap||(i?'From one table-miss rule to automatic mitigation':'NetGuardian'))+'</span></button>').join('');
  over.hidden=false;over.querySelector('[aria-current=true]')?.focus()}
over.addEventListener('click',e=>{const b=e.target.closest('button');if(b){over.hidden=true;go(+b.dataset.i,true)}});
document.getElementById('bN').onclick=()=>{toggle(notes);ui()};document.getElementById('bO').onclick=grid2;
document.getElementById('bH').onclick=()=>document.body.classList.toggle('clean');document.getElementById('bQ').onclick=()=>toggle(help);
gl.addEventListener('click',e=>{if(e.clientX<innerWidth*.2)prev();else next()});
addEventListener('keydown',e=>{if(e.metaKey||e.ctrlKey||e.altKey)return;const k=e.key;if(!over.hidden&&!['o','O','Escape'].includes(k))return;
  if(['ArrowRight','PageDown',' ','Enter'].includes(k)){e.preventDefault();next()}
  else if(['ArrowLeft','PageUp','Backspace'].includes(k)){e.preventDefault();prev()}
  else if(k==='h'||k==='H')document.body.classList.toggle('clean');else if(k==='n'||k==='N'){toggle(notes);ui()}else if(k==='o'||k==='O')grid2();
  else if(k==='r'||k==='R')t0=now();else if(k==='?')toggle(help);
  else if(k==='f'||k==='F'){try{document.fullscreenElement?document.exitFullscreen():document.documentElement.requestFullscreen().catch(()=>{})}catch(err){}}
  else if(k==='Home')go(0,true);else if(k==='End')go(ST.length-1,true);
  else if(k==='Escape'){over.hidden=true;help.hidden=true;document.body.classList.remove('clean')}});
addEventListener('hashchange',()=>{const i=K[location.hash.slice(1)];if(i!==undefined&&i!==si)go(i,true)});
window.__deck={go:(i,el)=>{si=i;t0=now()-(el??99)*1000;camFrom.p.set(...ST[i].cam.p);camFrom.t.set(...ST[i].cam.t);camT0=now()-9000;cap.text=ST[i].cap;cap.prev='';cap.t0=0;hl.ch=ST[i].ch;hl.t0=now()-9000;ui()},n:ST.length,d:ST.map(s=>s.d),ready:false};
const fontsReady=document.fonts?Promise.race([Promise.all(['500 40px Newsreader','italic 400 40px Newsreader','400 20px "IBM Plex Mono"','600 20px "IBM Plex Mono"','600 20px "IBM Plex Sans"'].map(f=>document.fonts.load(f))),new Promise(r=>setTimeout(r,2500))]):Promise.resolve();
fontsReady.then(()=>{const i=K[location.hash.slice(1)];if(i!==undefined){si=i;camFrom.p.set(...ST[i].cam.p);camFrom.t.set(...ST[i].cam.t);camT0=now()-9000;hl.ch=ST[i].ch;hl.t0=now()-9000}
  t0=now();ui();window.__deck.ready=true;requestAnimationFrame(frame)});
