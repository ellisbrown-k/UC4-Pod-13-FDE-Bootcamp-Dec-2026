// Layout changes do not alter validation, simulation, or agent context.
export function flowSignature(flow){
 return flow?JSON.stringify({...flow,layout:undefined,nodes:flow.nodes.map(({x,y,...node})=>node)}):'';
}
