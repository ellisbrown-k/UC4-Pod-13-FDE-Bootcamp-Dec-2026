import React from 'react';
import {Icon} from './demo.jsx';

// Placeholder installed by the server-integration workstream so the app builds and runs before the golden-case page exists.
// The golden-case UI workstream replaces this file and keeps the props contract (rendered by the audit page's Golden tab):
//   <GoldenCases api user onOpenAudit batchId />
//   api(path, body?)   the app's fetch helper
//   user               the signed-in account (golden:run decides who may start a run)
//   onOpenAudit(intent) open the audit log with a filter intent, for example {view:'activity', filters:{batch_id}, batchId}
//   batchId            a batch to show, when the page was opened from a link
export function GoldenCases({api,user,onOpenAudit,batchId}){
 return <section className="panel" aria-label="Golden cases">
  <div className="panel-heading"><h2>Golden cases</h2><span className="badge">Placeholder</span></div>
  <div className="empty">
   <p>The 20 golden use cases will run through the same verification process as a real ticket and appear here and in the audit log.{batchId?` Batch ${batchId} was requested.`:''}</p>
   <p><button onClick={()=>onOpenAudit?.({view:'activity',filters:{source:'golden'}})}><Icon name="file" size={14}/>Show golden events in the audit log</button></p>
  </div>
 </section>;
}
