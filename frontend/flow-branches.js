import {NODE_WIDTH,height,outputPorts} from './flow-model.js';

const LINK_WIDTH=210,LINK_HEIGHT=46;
const toneFor=destinations=>destinations.length===1?({dana:'iam',soc:'soc',grant:'review',out_of_scope:'standard'})[destinations[0]]||'neutral':'neutral';
const intersects=(a,b,pad=8)=>a.x<b.x+b.width+pad&&a.x+a.width+pad>b.x&&a.y<b.y+b.height+pad&&a.y+a.height+pad>b.y;

// Rounded orthogonal connectors keep the main chain and destination links distinct.
function rounded(points,radius=7){
 const p=points.filter((point,index)=>!index||point[0]!==points[index-1][0]||point[1]!==points[index-1][1]);
 let path=`M${p[0][0]},${p[0][1]}`;
 for(let i=1;i<p.length-1;i++){
  const [x,y]=p[i],[ax,ay]=p[i-1],[bx,by]=p[i+1],before=Math.hypot(x-ax,y-ay),after=Math.hypot(bx-x,by-y),r=Math.min(radius,before/2,after/2);
  path+=` L${x+(ax-x)*r/before},${y+(ay-y)*r/before} Q${x},${y} ${x+(bx-x)*r/after},${y+(by-y)*r/after}`;
 }
 return path+` L${p.at(-1)[0]},${p.at(-1)[1]}`;
}

export function buildBranches(nodes,edges,catalog){
 const byId=Object.fromEntries(nodes.map(node=>[node.id,node])),outgoing={};
 for(const edge of edges){
  if(!byId[edge.source]||!byId[edge.target]||!(edge.port in outputPorts(byId[edge.source],catalog)))continue;
  (outgoing[edge.source]??=[]).push(edge);
 }
 // Derive the destination from the graph, never from a port's name or a rule guess.
 function routes(id){
  const seen=new Set(),found=new Set(),queue=[id];
  while(queue.length){const current=queue.pop();if(seen.has(current))continue;seen.add(current);const node=byId[current];if(!node)continue;if(node.type==='route')found.add(node.config.destination);else for(const edge of outgoing[current]||[])queue.push(edge.target)}
  return [...found].sort();
 }
 function preview(id){
  const path=[],seen=new Set();
  while(byId[id]&&!seen.has(id)&&path.length<4){
   seen.add(id);path.push(byId[id]);const targets=[...new Set((outgoing[id]||[]).map(edge=>edge.target))];
   if(targets.length!==1)break;id=targets[0];
  }
  return path;
 }
 const groups=[];
 for(const source of [...nodes].sort((a,b)=>a.y-b.y||a.x-b.x)){
  const targets=new Map();
  for(const edge of outgoing[source.id]||[]){if(!targets.has(edge.target))targets.set(edge.target,[]);targets.get(edge.target).push(edge)}
  const local=[...targets].map(([id,groupEdges])=>{
   const target=byId[id],destinations=routes(id);
   const gap=target.y-(source.y+height(source,catalog));
   const corridor={x:source.x+NODE_WIDTH/2-8,y:source.y+height(source,catalog)+1,width:16,height:Math.max(0,gap-2)};
   const inline=Math.abs(source.x-target.x)<36&&gap>=24&&gap<190&&!nodes.some(node=>node.id!==source.id&&node.id!==id&&intersects(corridor,{x:node.x,y:node.y,width:NODE_WIDTH,height:height(node,catalog)},0));
   return {key:source.id+'::'+id,source,target,edges:groupEdges,ports:groupEdges.map(e=>e.port),labels:groupEdges.map(e=>outputPorts(source,catalog)[e.port]),destinations,tone:toneFor(destinations),path:preview(id),inline};
  });
  // At most one continuous continuation from each step. Other branches get named links.
  const primary=local.filter(group=>group.inline).sort((a,b)=>a.target.y-b.target.y)[0];
  const side=local.filter(group=>group!==primary);
  groups.push(...local.map(group=>({...group,inline:group===primary,branchIndex:side.indexOf(group),branchCount:side.length})));
 }
 const occupied=nodes.map(node=>({x:node.x,y:node.y,width:NODE_WIDTH,height:height(node,catalog)}));
 for(const group of groups){
  const {source,target}=group;
  if(group.inline){
   const x=source.x+NODE_WIDTH/2,y=source.y+height(source,catalog),tx=target.x+NODE_WIDTH/2;
   group.localPath=`M${x},${y} C${x},${y+20} ${tx},${target.y-20} ${tx},${target.y-6}`;
   group.label={x:(x+tx)/2-82,y:(y+target.y)/2-10,width:164,height:20};
  }else{
   const wanted={x:source.x+NODE_WIDTH+48,y:source.y+8,width:LINK_WIDTH,height:LINK_HEIGHT};
   const candidates=[];
   for(let col=0;col<4;col++)for(let row=0;row<5;row++)candidates.push({...wanted,x:wanted.x+col*(LINK_WIDTH+18),y:wanted.y+row*24,cost:col*180+row*30});
   candidates.sort((a,b)=>a.cost-b.cost);
   group.label=candidates.find(rect=>!occupied.some(other=>intersects(rect,other)))||{...wanted,x:Math.max(...occupied.map(rect=>rect.x+rect.width))+32};
   occupied.push(group.label);
   const x=source.x+NODE_WIDTH,y=source.y+height(source,catalog)*(group.branchIndex+1)/(group.branchCount+1),l=group.label,mid=l.y+l.height/2;
   group.localPath=rounded([[x,y],[x+22,y],[x+22,mid],[l.x-6,mid]]);
   const rail=Math.max(l.x+l.width,target.x+NODE_WIDTH,source.x+NODE_WIDTH)+28;
   group.remotePath=rounded([[l.x+l.width,mid],[rail,mid],[rail,target.y-18],[target.x+NODE_WIDTH/2,target.y-18],[target.x+NODE_WIDTH/2,target.y-6]]);
   group.rail=rail;
  }
 }
 return groups;
}
