const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs');
(async()=>{
 const browser=await chromium.launch({channel:'msedge',headless:true});
 const page=await browser.newPage({baseURL:'http://127.0.0.1:8000',viewport:{width:1512,height:1050},reducedMotion:'reduce'});
 const errors=[];page.on('pageerror',error=>errors.push(error.message));
 const NEW='12-01-2026 Verification Exception Policy',OLD='11-30-2026 Verification Exception Policy';
 const button=name=>page.getByRole('button',{name,exact:true});
 const nav=name=>page.getByRole('navigation',{name:'Console tabs'}).getByRole('button',{name,exact:true});
 const toggle=name=>page.getByRole('switch',{name:'Enabled: '+name,exact:true});
 const headers={'X-Console-Request':'1'};
 async function fits(label){const bounds=await page.evaluate(()=>({w:innerWidth,scroll:document.documentElement.scrollWidth}));assert.ok(bounds.scroll<=bounds.w,label+': '+JSON.stringify(bounds))}
 async function switchTo(name){await button('Switch demo account to '+name).click();await page.getByLabel('Account: '+name,{exact:true}).waitFor();await page.locator('.identity-switch-status').waitFor({state:'hidden'})}
 try{
  fs.mkdirSync('runtime/screenshots',{recursive:true});
  await page.goto('/?ticket=CALL-1385626');await page.getByRole('heading',{name:'Kim Nakamura',exact:true}).waitFor();await page.locator('.ticket-policy strong').filter({hasText:NEW}).waitFor();
  await page.getByText('Assignee',{exact:true}).first().waitFor();assert.match(await page.locator('.ticket-dates').innerText(),/Created/);
  await page.locator('[data-testid=run-verification]').click();await page.locator('[data-testid=confirm-disposition]').waitFor();
  assert.equal(await page.locator('[data-testid=confirm-disposition]').isDisabled(),true);
  assert.match(await page.locator('#ticket-drafts summary').innerText(),/Message drafts\s*Drafts prepared/);
  await page.locator('#ticket-drafts summary').click();await page.getByLabel('Draft message',{exact:true}).waitFor();assert.match(await page.getByLabel('Draft message',{exact:true}).inputValue(),/Workflow status/);
  await page.getByRole('checkbox',{name:/I confirm the callback classification/}).check();assert.equal(await page.locator('[data-testid=confirm-disposition]').isEnabled(),true);
  await page.locator('[data-testid=confirm-disposition]').click();await page.getByText('Exception proposal recorded',{exact:true}).waitFor();await fits('completed ticket');
  await page.screenshot({path:'runtime/screenshots/december-policy-ticket.png',fullPage:true});
  await nav('Policy lab').click();await toggle(NEW).waitFor();assert.equal(await toggle(NEW).getAttribute('aria-checked'),'true');assert.equal(await toggle(NEW).isDisabled(),true);
  await button(NEW).click();await page.getByLabel('Flow name',{exact:true}).waitFor();assert.equal(await page.getByLabel('Ticket execution mode').inputValue(),'automated_post_check');
  await button('Test flow').click();await page.locator('.flow-run-trace').waitFor();assert.match(await page.locator('.flow-ticket-fields').innerText(),/Luis Ortega/);assert.match(await page.locator('.flow-run-trace').innerText(),/Analyst reviews exception proposal/);
  await page.screenshot({path:'runtime/screenshots/december-policy-flow.png',fullPage:true});
  await switchTo('Dana Whitfield');await toggle(OLD).waitFor();assert.equal(await toggle(OLD).isEnabled(),true);
  await toggle(OLD).click();await page.waitForFunction(name=>document.querySelector(`[aria-label="Enabled: ${name}"]`)?.getAttribute('aria-checked')==='true',OLD);
  assert.equal(await toggle(NEW).getAttribute('aria-checked'),'false');await nav('Tickets').click();await button('Browse queue').click();await page.getByLabel('Ticket queue view',{exact:true}).selectOption('all');await page.getByLabel('Search tickets',{exact:true}).fill('INC5002338');await page.locator('[data-call-id="CALL-1385626"] .ticket-subject-cell').click();await page.locator('.ticket-policy strong').filter({hasText:OLD}).waitFor();
  await nav('Policy lab').click();await toggle(OLD).click();await page.getByText('No policy is enabled.',{exact:false}).waitFor();
  await nav('Tickets').click();await button('Browse queue').click();await page.getByLabel('Ticket queue view',{exact:true}).selectOption('all');await page.getByLabel('Search tickets',{exact:true}).fill('INC5002338');await page.locator('[data-call-id="CALL-1385626"] .ticket-subject-cell').click();await page.getByText('No verification policy enabled',{exact:true}).waitFor();assert.equal(await page.locator('[data-testid=run-verification]').isDisabled(),true);assert.match(await page.locator('.ticket-dates').innerText(),/Created/);
  await nav('Policy lab').click();await toggle(NEW).click();await page.waitForFunction(name=>document.querySelector(`[aria-label="Enabled: ${name}"]`)?.getAttribute('aria-checked')==='true',NEW);
  await page.screenshot({path:'runtime/screenshots/december-policy-list.png',fullPage:true});
  for(const width of [1512,1280,768,390]){await page.setViewportSize({width,height:1050});await fits('policy list '+width);await nav('Tickets').click();await button('Browse queue').click();await page.getByLabel('Ticket queue view',{exact:true}).selectOption('all');await page.getByLabel('Search tickets',{exact:true}).fill('INC5002338');await page.locator('[data-call-id="CALL-1385626"] .ticket-subject-cell').click();await page.locator('.ticket-policy strong').filter({hasText:NEW}).waitFor();await fits('ticket '+width);await nav('Policy lab').click();await toggle(NEW).waitFor()}
  assert.deepEqual(errors,[]);console.log('PASS: dated policies, enabled switches, ticket execution, reviewed grant, inline drafts, source ticket fields, rollback, pause, and four responsive widths');
 }finally{
  // Leave the requested December policy enabled even if an assertion fails.
  await page.request.post('/api/auth/sign-in',{data:{user_id:'dana.whitfield'},headers});
  const catalog=await page.request.get('/api/flows').then(r=>r.json());const latest=catalog.drafts.find(p=>p.name===NEW);
  if(latest&&catalog.ticket_policy.active?.flow_id!==latest.id)await page.request.post('/api/flows/enable',{data:{id:latest.id,version:latest.version,revision:catalog.ticket_policy.revision,enabled:true},headers});
  await browser.close();
 }
})().catch(error=>{console.error(error);process.exitCode=1});
