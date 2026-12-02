const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const assert=require('node:assert/strict'),fs=require('node:fs');
(async()=>{
 const model=await import('data:text/javascript;base64,'+fs.readFileSync('frontend/ticket-table-model.js').toString('base64'));
 const base={created_at:'2026-10-22T18:20:00Z',sla_due_at:'2026-10-22T18:30:00Z'};
 assert.equal(model.ticketSla({...base,resolved_at:'2026-10-22T18:30:00Z'}).label,'Met');
 assert.equal(model.ticketSla({...base,resolved_at:'2026-10-22T18:39:00Z'}).time,'9m over');
 assert.equal(model.ticketSla(base,'2026-10-22T18:25:00Z').time,'5m left');assert.equal(model.ticketSla(base,'2026-10-23T23:59:00Z').label,'Overdue');
 assert.equal(model.ticketSla({},'invalid').label,'Not available');
 const browser=await chromium.launch({channel:'msedge',headless:true}),page=await browser.newPage({baseURL:'http://127.0.0.1:8000',viewport:{width:1512,height:1050},reducedMotion:'reduce'});
 const errors=[],requests=[];page.on('pageerror',e=>errors.push(e.message));page.on('request',r=>requests.push({url:r.url(),method:r.method()}));
 const button=name=>page.getByRole('button',{name,exact:true});const rows=page.locator('.ticket-table-row');
 const open=id=>page.locator(`[data-call-id="${id}"] .ticket-subject-cell`).click();
 const back=()=>button('Back to queue').click();
 try{
  fs.mkdirSync('runtime/screenshots',{recursive:true});await page.goto('/');await rows.first().waitFor();assert.equal(await rows.count(),9);
  assert.equal(requests.filter(r=>r.url.endsWith('/api/sessions')&&r.method==='POST').length,0,'Listing tickets must not start verification');
  assert.equal(requests.filter(r=>r.url.endsWith('/read')).length,0,'Listing tickets must not mark them read');
  assert.deepEqual(await page.locator('.ticket-table thead th').allTextContents(),['Unread','Ticket ID↕','Subject↕','Assignee↕','Status↕','Priority↕','Created↕','SLA↕']);
  const boot=await page.request.get('/api/bootstrap').then(r=>r.json()),kim=boot.work_items['CALL-1385626'];
  const row=page.locator('[data-call-id="CALL-1385626"]');assert.match(await row.innerText(),new RegExp(kim.subject));assert.match(await row.innerText(),/Luis Ortega/);assert.match(await row.innerText(),/Breached/);assert.match(await row.innerText(),/9m over/);
  await page.screenshot({path:'runtime/screenshots/ticket-table-desktop.png'});
  await open('CALL-1385626');await page.getByRole('heading',{name:'Kim Nakamura',exact:true}).waitFor();await page.locator('[data-testid=run-verification]:enabled').waitFor();assert.match(page.url(),/ticket=CALL-1385626/);
  await button('Mark ticket unread').click();await back();assert.equal(await row.locator('.unread-dot').count(),1);
  await row.locator('a').focus();await page.keyboard.press('Enter');await page.locator('[data-testid=run-verification]:enabled').waitFor();await back();assert.equal(await row.locator('.unread-dot').count(),0);assert.equal(await row.locator('a').evaluate(e=>e===document.activeElement),true);
  await button('Browse queue').click();await page.getByLabel('Ticket queue view',{exact:true}).selectOption('all');assert.equal(await rows.count(),30);
  await button('Sort by Created').click();const dates=await rows.locator('time').evaluateAll(nodes=>nodes.map(n=>Date.parse(n.dateTime)));assert.deepEqual(dates,[...dates].sort((a,b)=>a-b));await button('Sort by Created').click();assert.equal(await page.getByRole('columnheader').filter({hasText:'Created'}).getAttribute('aria-sort'),'descending');
  await button('Next queue page').click();await page.getByText('31–60 of 154',{exact:true}).waitFor();const id=await rows.first().getAttribute('data-call-id');await page.locator('.ticket-table-scroll').evaluate(e=>e.scrollTop=150);await open(id);await button('Back to queue').waitFor();await back();assert.equal(await rows.first().getAttribute('data-call-id'),id);await page.getByText('31–60 of 154',{exact:true}).waitFor();
  await page.getByLabel('Search tickets',{exact:true}).fill('Luis Ortega');for(const text of await rows.locator('.ticket-assignee-cell').allTextContents())assert.equal(text,'Luis Ortega');
  await page.getByLabel('Search tickets',{exact:true}).fill('no-match-9999');await page.getByText('No matching tickets',{exact:true}).waitFor();await button('Reset queue filters').click();
  await page.getByLabel('Search tickets',{exact:true}).fill('INC5002338');await open('CALL-1385626');await page.reload();await page.getByRole('heading',{name:'Kim Nakamura',exact:true}).waitFor();await back();
  await open('CALL-1385626');await page.goBack();await rows.first().waitFor();await page.goForward();await page.getByRole('heading',{name:'Kim Nakamura',exact:true}).waitFor();await back();
  for(const width of [1512,1280,768,390,320]){await page.setViewportSize({width,height:1050});const bounds=await page.evaluate(()=>({w:innerWidth,scroll:document.documentElement.scrollWidth}));assert.ok(bounds.scroll<=bounds.w,JSON.stringify(bounds));assert.equal(await page.locator('.ticket-table thead th').count(),8);await open('CALL-1385626');await page.getByRole('heading',{name:'Kim Nakamura',exact:true}).waitFor();assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await back()}
  await page.setViewportSize({width:390,height:844});await page.screenshot({path:'runtime/screenshots/ticket-table-mobile.png'});
  await page.getByLabel(/^Account:/).click();await button('Sign out').click();await page.getByLabel('Choose demo user',{exact:true}).waitFor();
  assert.deepEqual(errors,[]);console.log('PASS: ticket fields, source SLA math, unread persistence, keyboard and row navigation, deep links/back-forward, sorting/search, preserved pagination, and five widths');
 }catch(e){await page.screenshot({path:'runtime/screenshots/ticket-table-failure.png'});throw e}finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
