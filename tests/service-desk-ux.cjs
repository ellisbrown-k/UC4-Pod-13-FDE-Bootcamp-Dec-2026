const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs');

(async()=>{
 const browser=await chromium.launch({channel:'msedge',headless:true});
 const page=await browser.newPage({baseURL:'http://127.0.0.1:8000',viewport:{width:1512,height:1050},reducedMotion:'reduce'});
 const errors=[];page.on('pageerror',error=>errors.push(error.message));
 const button=name=>page.getByRole('button',{name,exact:true});
 const nav=name=>page.getByRole('navigation',{name:'Console tabs'}).getByRole('button',{name,exact:true});
 const heading=name=>page.getByRole('heading',{name,exact:true});
 async function screen(name,ready){await nav(name).click();await page.locator(ready).first().waitFor();await page.evaluate(()=>window.scrollTo(0,0))}
 async function fits(label){const size=await page.evaluate(()=>({viewport:innerWidth,width:document.documentElement.scrollWidth}));assert.ok(size.width<=size.viewport,`${label}: ${JSON.stringify(size)}`);assert.equal(await page.locator('main').count(),1,label+' main landmark');assert.equal(await page.locator('h1').count(),1,label+' page title')}
 try{
  fs.mkdirSync('runtime/screenshots',{recursive:true});
  await page.goto('http://127.0.0.1:8000');await heading('Kim Nakamura').waitFor();await page.locator('#gate-identity').waitFor();
  assert.equal(await nav('Tickets').getAttribute('aria-current'),'page');
  const gateBox=await page.locator('#gate-identity').boundingBox();assert.ok(gateBox.y<800,'First verification check is visible without scrolling');
  const queueBox=await page.locator('.queue').boundingBox();assert.ok(queueBox.y+queueBox.height<=1050,'Queue footer fits on screen');
  await button('Collapse navigation').click();assert.equal(Math.round((await page.locator('.workspace-sidebar').boundingBox()).width),72);
  await page.reload();await heading('Kim Nakamura').waitFor();assert.equal(Math.round((await page.locator('.workspace-sidebar').boundingBox()).width),72);await button('Expand navigation').click();
  await button('Search workspace').focus();await page.keyboard.press('/');await page.getByRole('dialog',{name:'Search workspace'}).waitFor();
  const search=page.getByRole('combobox',{name:'Search tickets and pages'});
  await search.fill('performance');assert.equal(await page.getByRole('listbox',{name:'Workspace results'}).getByRole('option').count(),1);await search.press('Enter');await heading('Performance Center').waitFor();assert.equal(await page.getByRole('dialog').count(),0);
  await button('Search workspace').click();await search.fill('INC5002338');await search.press('Enter');await heading('Kim Nakamura').waitFor();
  await button('Search workspace').click();await search.fill('nothing-matches-this-workspace');await page.getByText('No results for “nothing-matches-this-workspace”').waitFor();await page.keyboard.press('Escape');assert.equal(await button('Search workspace').evaluate(node=>node===document.activeElement),true);
  await button('Search workspace').click();await search.fill('');const first=await search.getAttribute('aria-activedescendant');await search.press('ArrowDown');assert.notEqual(await search.getAttribute('aria-activedescendant'),first);await page.keyboard.press('Escape');

  await button('Browse queue').click();await page.getByLabel('Ticket queue view',{exact:true}).selectOption('all');assert.equal(await page.locator('.queue-item').count(),30);await button('Next queue page').click();await page.getByText('31–60 of 154',{exact:true}).waitFor();
  await page.getByLabel('Search tickets',{exact:true}).fill('Kim Nakamura');assert.equal(await page.locator('.queue-item').count(),1);assert.equal(await button('Next queue page').count(),0);await button('Clear ticket search').click();
  const bootstrap=await page.request.get('/api/bootstrap').then(r=>r.json());
  const outside=bootstrap.calls.find(call=>['mfa_reset','enrollment_exception'].includes(call.request_type)&&bootstrap.work_items[call.call_id]?.assigned_to!==bootstrap.identity.id);
  assert.ok(outside);await page.getByLabel('Ticket queue view',{exact:true}).selectOption('mine');await page.getByLabel('Search tickets',{exact:true}).fill(outside.ticket_number||outside.call_id);assert.equal(await page.locator('.queue-item').count(),0,'Queue search respects assignment scope');
  await button('Search workspace').click();await search.fill(outside.ticket_number||outside.call_id);await search.press('Enter');await heading(outside.claimed_name).waitFor();await page.getByText('Outside current queue',{exact:true}).waitFor();
  await button('Clear filters').click();await button('Featured tickets').click();await button('Kim Nakamura').click();
  await page.locator('.queue-filter-disclosure>summary').click();await page.getByLabel('Filter ticket verification state').selectOption('Confirmed');
  for(const text of await page.locator('.queue-item .queue-work-status').allTextContents())assert.equal(text,'Confirmed');
  await button('Clear filters').click();await page.getByLabel('Sort tickets by confidence').selectOption('low');
  await page.waitForFunction(()=>document.querySelectorAll('.queue-item .score-pill b').length===9);
  const scores=(await page.locator('.queue-item .score-pill b').allTextContents()).map(Number);assert.deepEqual(scores,[...scores].sort((a,b)=>a-b));await button('Clear filters').click();await page.locator('.queue-filter-disclosure>summary').click();
  await button('Kim Nakamura').click();await button('Next ticket in queue').click();await heading('Eddie Perez').waitFor();await button('Previous ticket').click();await heading('Kim Nakamura').waitFor();
  await page.locator('.workspace-links').getByRole('button',{name:'Notes',exact:true}).click();await page.getByLabel('Add a note',{exact:true}).fill('Unfinished UX check — do not save');
  await page.locator('.workspace-links').getByRole('button',{name:'Checks',exact:true}).click();await button('Next ticket in queue').click();await heading('Eddie Perez').waitFor();await button('Previous ticket').click();await heading('Kim Nakamura').waitFor();await page.locator('.ticket-notes>summary').click();assert.equal(await page.getByLabel('Add a note',{exact:true}).inputValue(),'Unfinished UX check — do not save');await page.getByLabel('Add a note',{exact:true}).fill('');
  await page.getByTestId('run-verification').click();await heading('Grant 1-hour exception').waitFor();assert.equal(await page.getByTestId('confirm-disposition').isDisabled(),true);await page.getByLabel('I confirm the callback classification shown in the evidence.').check();assert.equal(await page.getByTestId('confirm-disposition').isEnabled(),true);
  await button('Next ticket in queue').click();await heading('Eddie Perez').waitFor();await page.getByTestId('run-verification').click();await heading('Escalate to Dana Whitfield').waitFor();assert.equal(await page.locator('.phone .badge').count(),0);

  // An evidence-load failure has a useful recovery path without refreshing the app.
  await page.route('**/api/sessions',route=>route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({detail:'Evidence temporarily unavailable.'})}));
  await button('Marta Kowalczyk').click();await page.getByText('Ticket evidence unavailable',{exact:true}).waitFor();await page.unroute('**/api/sessions');await button('Retry ticket').click();await page.locator('[data-testid=run-verification]:enabled').waitFor();
  await button('Kim Nakamura').click();await page.screenshot({path:'runtime/screenshots/service-desk-ticket-decision.png'});

  let checked=0;
  for(const width of [320,390,768,1024,1280,1512,1920]){
   await page.setViewportSize({width,height:1050});
   for(const [name,ready] of [['Tickets','#gate-identity'],['Policy lab','.flow-policy-list'],['Connectors','.connector-catalog-card'],['Audit Log','.audit-section table'],['Performance Center','.metric-card strong'],['People & access','.people-list article']]){
    await screen(name,ready);await fits(`${width} ${name}`);checked++;
    if(width===390||width===1512)await page.screenshot({path:`runtime/screenshots/service-desk-${name.toLowerCase().replaceAll(/[^a-z]+/g,'-')}-${width}.png`});
   }
   await nav('Tickets').click();await page.locator('#gate-identity').waitFor();
   if(width<=760){assert.equal(await page.getByLabel('Search tickets',{exact:true}).isVisible(),false);await button('Browse tickets').click();assert.equal(await page.getByLabel('Search tickets',{exact:true}).isVisible(),true);await button('Eddie Perez').click();assert.equal(await page.getByLabel('Search tickets',{exact:true}).isVisible(),false);await fits(`${width} mobile queue`)}
   await button('Search workspace').click();await search.fill('Kim');await fits(`${width} global search`);await page.keyboard.press('Escape');
  }
  await page.setViewportSize({width:1512,height:1050});await nav('Connectors').click();await page.locator('.connector-catalog-card').first().click();await page.locator('.connector-detail-layout').waitFor();await page.screenshot({path:'runtime/screenshots/service-desk-connector-details.png'});
  for(const width of [320,390,768,1280]){await page.setViewportSize({width,height:960});await fits(`${width} connector details`)}
  await page.request.post('/api/auth/sign-in',{headers:{'X-Console-Request':'1'},data:{user_id:'priya.shah'}});await page.reload();await nav('Tickets').click();await page.locator('#gate-identity').waitFor();assert.equal(await page.getByTestId('run-verification').isDisabled(),true);assert.equal(await page.locator('.workspace-links').getByRole('button',{name:'Drafts',exact:true}).count(),0);
  assert.deepEqual(errors,[]);
  console.log(`Service desk UX passed: workspace search and keyboard/focus, persistent sidebar, scoped search, queue filters/pagination, ticket navigation and unfinished-note retention, verification guardrails, failure recovery, read-only role, ${checked} page/viewport combinations, mobile queue, and connector details.`);
 }catch(error){await page.screenshot({path:'runtime/screenshots/service-desk-ux-failure.png'});throw error}finally{await browser.close()}
})().catch(error=>{console.error(error);process.exit(1)});
