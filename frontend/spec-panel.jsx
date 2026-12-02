import React,{useState} from 'react';
import './spec-panel.css';

// Render the supplied Markdown as React text nodes. No raw HTML execution.
function Inline({text}){
 return text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((part,index)=>part.startsWith('**')?<strong key={index}>{part.slice(2,-2)}</strong>:part.startsWith('`')?<code key={index}>{part.slice(1,-1)}</code>:part);
}
function Markdown({source}){
 const lines=source.split('\n'),blocks=[];
 for(let index=0;index<lines.length;index++){
  const line=lines[index].trim();
  if(!line||/^---+$/.test(line))continue;
  if(line.startsWith('|')){
   const rows=[];while(index<lines.length&&lines[index].trim().startsWith('|')){const row=lines[index].trim();if(!/^\|[\s:|\-]+\|$/.test(row))rows.push(row.replace(/^\||\|$/g,'').split('|').map(cell=>cell.trim()));index++}index--;
   blocks.push(<div className="spec-table" key={index}><table><thead><tr>{rows[0]?.map((cell,i)=><th key={i}><Inline text={cell}/></th>)}</tr></thead><tbody>{rows.slice(1).map((row,i)=><tr key={i}>{row.map((cell,j)=><td key={j}><Inline text={cell}/></td>)}</tr>)}</tbody></table></div>);continue;
  }
  if(/^#{1,4} /.test(line)){blocks.push(<h3 key={index}><Inline text={line.replace(/^#+ /,'')}/></h3>);continue}
  if(/^[-*] /.test(line)||/^\d+\. /.test(line)){const ordered=/^\d+\./.test(line),items=[];while(index<lines.length&&(ordered?/^\d+\. /:/^[-*] /).test(lines[index].trim())){items.push(lines[index].trim().replace(/^(?:[-*]|\d+\.) /,''));index++}index--;const List=ordered?'ol':'ul';blocks.push(<List key={index}>{items.map((item,i)=><li key={i}><Inline text={item}/></li>)}</List>);continue}
  const paragraph=[line];while(index+1<lines.length&&lines[index+1].trim()&&!/^(?:#|\||[-*] |\d+\. |---)/.test(lines[index+1].trim()))paragraph.push(lines[++index].trim());
  blocks.push(<p key={index}><Inline text={paragraph.join(' ')}/></p>);
 }
 return blocks;
}
export function SpecPanel({api}){
 const [spec,setSpec]=useState(null),[loading,setLoading]=useState(false),[error,setError]=useState(''),[selected,setSelected]=useState(0);
 async function load(){if(spec||loading)return;setLoading(true);setError('');try{setSpec(await api('spec'))}catch(e){setError(e.message)}finally{setLoading(false)}}
 const sections=spec?spec.content.split(/(?=^## \d+\.)/m).map((content,index)=>({title:index?content.split('\n')[0].replace('## ',''):'Overview & sources',content})):[];
 return <details className="spec-wrapper" onToggle={event=>{if(event.currentTarget.open)load()}}><summary><span>Policy specification</span><span className="spec-summary-meta">SPEC.md · v2</span></summary>{loading&&<p className="spec-loading" role="status">Loading specification…</p>}{error&&<div className="spec-loading"><p role="alert">{error}</p><button onClick={load}>Retry</button></div>}{spec&&<><div className="spec-toolbar"><label>Section<select aria-label="Specification section" value={selected} onChange={event=>setSelected(Number(event.target.value))}>{sections.map((section,index)=><option key={index} value={index}>{section.title}</option>)}</select></label><a href="/api/spec/source" download="SPEC.md">Download SPEC.md ↓</a></div><article key={selected} className="spec-document" aria-label="Policy specification content" tabIndex={0}><Markdown source={sections[selected].content}/></article></>}</details>
}
