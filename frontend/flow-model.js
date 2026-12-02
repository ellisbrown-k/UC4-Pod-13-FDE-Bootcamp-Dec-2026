import {AGENT_PROMPTS} from './flow-agent.jsx';
import {stepOwnership} from './flow-sequence-model.js';
export const clone=value=>structuredClone(value);
export const icons={analyst_review:'person',record:'file',agent:'person',trigger:'list',source:'system',condition:'sliders',callback:'phone',approval:'person',draft:'message',route:'arrow',request:'plug',email:'mail',message:'message'};
export function nodeOwner(node,catalog){
 const owner=stepOwnership(node,catalog);return owner.label+' · '+owner.detail;
}
export function outputPorts(node,catalog){return node.type==='source'?catalog.sources[node.config.connector]?.ports||{}:catalog.kinds[node.type]?.ports||{}}
export const NODE_WIDTH=252;
export function height(node,catalog){return 70+Math.ceil(Object.keys(outputPorts(node,catalog)).length/3)*22}
export function vertical(flow){return flow.layout==='vertical-v1'?flow:arrange(flow)}
export function makeNode(type,connector,x=340,y=420){
 if(['request','email','message'].includes(type))return {id:'node-'+crypto.randomUUID(),type,label:({request:'Call a web API',email:'Send an email',message:'Send an instant message'})[type],x,y,config:type==='request'?{method:'POST',path:'/requests',headers:'{}',body:'{\n  "ticket": "{{ticket.number}}",\n  "request_type": "{{ticket.request_type}}"\n}'}:type==='email'?{to:'analyst@example.com',subject:'Review requested: {{ticket.number}}',body:'Please review {{ticket.number}} for {{ticket.name}}. The request is awaiting verification.'}:{connection_id:connector==='slack_message'?'slack':'teams',body:'Please review {{ticket.number}} for {{ticket.name}}. The request is awaiting verification.'}};
 const config=type==='agent'?{task:'manager',prompt:AGENT_PROMPTS.manager}:type==='source'?{connector,...(connector==='peoplesoft_contacts'?{days:30,network:'off_corporate'}:connector==='okta_activity'?{hours:168}:{})}:type==='condition'?{match:'all',rules:[{field:'hr.department',operator:'eq',value:'Claims'}]}:type==='approval'?{approver_type:'hr_manager',approver_id:'',timeout:15,channel:'Teams'}:type==='draft'?{kind:'teams'}:type==='route'?{destination:'dana'}:type==='callback'?{owner_group:'service_desk'}:{};
 const labels={analyst_review:'Analyst reviews outcome',record:'Record decision & evidence',agent:'Ask agent',peoplesoft_identity:'Resolve employee identity',crowdstrike_alerts:'Check security alerts',peoplesoft_contacts:'Inspect contact changes',okta_activity:'Read sign-in activity',condition:'Check a condition',approval:'Request approval',callback:'Verify by callback',draft:'Draft a Teams request',route:'Route to IAM'};
 return {id:'node-'+crypto.randomUUID(),type,label:labels[connector||type]||'New component',x,y,config};
}
export function connect(flow,source,port,target){return {...flow,edges:[...flow.edges.filter(edge=>!(edge.source===source&&edge.port===port)),...(target?[{id:source+'-'+port,source,port,target}]:[])]}}
export function arrange(flow){
 const rank={},indegree=Object.fromEntries(flow.nodes.map(n=>[n.id,0])),byId=Object.fromEntries(flow.nodes.map(n=>[n.id,n]));
 flow.edges.forEach(e=>{if(e.target in indegree)indegree[e.target]++});const queue=flow.nodes.filter(n=>!indegree[n.id]).map(n=>n.id);
 while(queue.length){const id=queue.shift();rank[id]??=0;flow.edges.filter(e=>e.source===id&&byId[e.target]).forEach(e=>{rank[e.target]=Math.max(rank[e.target]||0,rank[id]+1);if(!--indegree[e.target])queue.push(e.target)})}
 const lanes={};return {...flow,layout:'vertical-v1',nodes:flow.nodes.map((n,index)=>{const row=rank[n.id]??index;const lane=lanes[row]||0;lanes[row]=lane+1;return {...n,x:48+lane*310,y:24+row*142}})};
}
