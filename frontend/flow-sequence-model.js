// Presentation only. Branch browsing never changes the graph or its execution.
export const portsFor=(node,catalog)=>node?.type==='source'?catalog.sources[node.config.connector]?.ports||{}:catalog.kinds[node?.type]?.ports||{};
export function stepOwnership(node,catalog){
 const c=node.config||{},group=id=>catalog.groups?.find(g=>g.id===id)?.name;
 if(node.type==='agent')return {kind:'agent',label:'Agent',detail:'Draft only · Human review required',icon:'message'};
 if(node.type==='draft')return {kind:'agent',label:'Drafting assistant',detail:'Template in tests · Human review required',icon:'message'};
 if(node.type==='approval')return {kind:'human',label:c.approver_type==='hr_manager'?'Employee’s HR manager':c.approver_type==='group'?group(c.approver_id)||'Choose an approval group':catalog.people?.find(p=>p.id===c.approver_id)?.name||'Choose an approver',detail:`Approval required · ${c.timeout} min deadline`,icon:'person'};
 if(node.type==='callback')return c.automated?{kind:'system',label:'System',detail:'HR callback simulator · Recorded responses',icon:'system'}:{kind:'human',label:group(c.owner_group||'service_desk')||'Service desk',detail:'Analyst calls HR-listed numbers',icon:'person'};
 if(node.type==='analyst_review')return {kind:'human',label:'Help desk analyst',detail:'Explicit review and confirmation',icon:'person'};
 if(['request','email','message'].includes(node.type))return {kind:'human',label:'Authorized operator',detail:'Review and run separately · Tests never send',icon:'person'};
 if(node.type==='route')return {kind:'human',label:({dana:'Dana / IAM',soc:'Security operations',grant:'Help desk analyst',out_of_scope:'Service desk'})[c.destination]||'Service desk',detail:'Receives the completed handoff',icon:'person'};
 return {kind:'system',label:'System',detail:node.type==='source'?(catalog.sources[c.connector]?.system||'Source')+' · Snapshot lookup':node.type==='condition'?'Evaluates policy conditions':node.type==='record'?'Records the decision and evidence':'Starts from the service ticket',icon:'system'};
}
export function sequenceModel(flow,catalog,choices={}){
 const byId=new Map(flow.nodes.map(n=>[n.id,n])),outgoing=new Map(flow.nodes.map(n=>[n.id,flow.edges.filter(e=>e.source===n.id&&byId.has(e.target)&&e.port in portsFor(n,catalog))]));
 const start=flow.nodes.find(n=>n.type==='trigger')||flow.nodes[0];
 function reachesGrant(id,seen=new Set()){
  if(seen.has(id))return false;seen.add(id);const n=byId.get(id);
  return n?.type==='route'&&n.config.destination==='grant'||(outgoing.get(id)||[]).some(e=>reachesGrant(e.target,seen));
 }
 function defaultPort(node){
  const ports=Object.keys(portsFor(node,catalog)),edges=outgoing.get(node.id)||[];
  if(node.type==='condition'){const edge=edges.find(e=>e.port!=='error'&&reachesGrant(e.target));if(edge)return edge.port}
  return ports[0];
 }
 const defaults=Object.fromEntries(flow.nodes.map(n=>[n.id,defaultPort(n)]));
 const rows=[],seen=new Set();let current=start?.id,cycle=null;
 while(current&&byId.has(current)){
  if(seen.has(current)){cycle=current;break}seen.add(current);
  const node=byId.get(current),port=choices[current] in portsFor(node,catalog)?choices[current]:defaults[current],edge=outgoing.get(current)?.find(e=>e.port===port);
  rows.push({node,port,edge});current=edge?.target;
 }
 const reachable=new Set(),pending=start?[start.id]:[];
 while(pending.length){const id=pending.shift();if(reachable.has(id))continue;reachable.add(id);pending.push(...(outgoing.get(id)||[]).map(e=>e.target))}
 return {byId,outgoing,defaults,rows,cycle,start,unconnected:flow.nodes.filter(n=>!reachable.has(n.id)),custom:rows.some(r=>r.port!==defaults[r.node.id])};
}
export function pathTo(flow,target){
 const start=flow.nodes.find(n=>n.type==='trigger')||flow.nodes[0],pending=start?[[start.id,[]]]:[],seen=new Set();
 while(pending.length){const [id,path]=pending.shift();if(id===target)return Object.fromEntries(path.map(e=>[e.source,e.port]));if(seen.has(id))continue;seen.add(id);for(const edge of flow.edges.filter(e=>e.source===id))pending.push([edge.target,[...path,edge]])}
 return null;
}
