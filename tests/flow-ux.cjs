const {openEditor}=require('./flow-test-helpers.cjs');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const assert=require('node:assert/strict');

(async()=>{
 const browser=await chromium.launch({channel:'msedge',headless:true});
 const page=await browser.newPage({viewport:{width:1512,height:1050},reducedMotion:'reduce'}),errors=[];
 page.on('pageerror',error=>errors.push(error.message));
 const button=name=>page.getByRole('button',{name,exact:true});
 async function policy(){await button('Policy lab').click();await openEditor(page);await page.getByLabel('Flow name',{exact:true}).waitFor()}
 async function switchTo(name){await page.locator(`[aria-label="Switch demo account to ${name}"]:enabled`).waitFor();await page.getByLabel('Switch demo account to '+name,{exact:true}).click();await page.getByLabel('Account: '+name,{exact:true}).waitFor()}
 try{
  await page.goto('http://127.0.0.1:8000/?ticket=CALL-1385626');await page.getByRole('heading',{name:'Kim Nakamura',exact:true}).waitFor();await policy();
  await page.getByText('✓ All branches connected',{exact:true}).waitFor();
  assert.match(await page.locator('.flow-owner-strip').innerText(),/System.*PeopleSoft.*Snapshot lookup/);
  const contract=page.locator('.flow-contract-details').first();assert.equal(await contract.getAttribute('open'),null);await contract.locator('summary').click();await page.getByText('ticket.claimed_employee_id',{exact:true}).waitFor();
  await contract.locator('summary').click();await page.screenshot({path:'runtime/screenshots/flow-ux-desktop.png'});
  const canvasBefore=await page.locator('.sequence-viewport').boundingBox();await button('Hide component library').click();const canvasAfter=await page.locator('.sequence-viewport').boundingBox();assert.ok(canvasAfter.width>canvasBefore.width+180);
  await button('Full screen').click();assert.equal(await page.locator('.workspace-sidebar').evaluate(element=>!!element.closest("[inert]")),true);assert.ok((await page.locator('.sequence-viewport').boundingBox()).height>650);await page.screenshot({path:'runtime/screenshots/flow-ux-focus.png'});
  await page.keyboard.press('Escape');assert.equal(await page.locator('.workspace-sidebar').evaluate(element=>!!element.closest("[inert]")),false);await button('Show component library').click();
  // Search a long flow by owner, and resolve a missing branch from the issue index.
  await button('Outline').click();await page.getByLabel('Find a step in this flow',{exact:true}).fill('HR manager');assert.equal(await page.locator('.flow-outline button').count(),1);await page.locator('.flow-outline button').click();assert.match(await page.locator('.flow-owner-strip').innerText(),/HR manager/);
  await page.getByLabel('Next step for Denied',{exact:true}).selectOption('');await page.getByRole('button',{name:/items? to fix/}).click();assert.equal(await page.getByLabel('Needs attention',{exact:false}).isChecked(),true);assert.equal(await page.locator('.flow-outline button').count(),1);
  await page.getByLabel('Undo flow edit',{exact:true}).click();await page.getByText('✓ All branches connected',{exact:true}).waitFor();
  await page.getByLabel('Needs attention',{exact:false}).uncheck();await page.getByLabel('Find a step in this flow',{exact:true}).fill('Resolve employee');await page.locator('.flow-outline button').click();
  // Browsing a branch changes presentation only and never adds document undo.
  const before=await page.evaluate(()=>JSON.parse(sessionStorage.getItem('calderwick.flow-working-copy.v1.luis.ortega')).flow);
  await page.locator('[data-node-id="hr"] .sequence-outcomes-toggle').click();await button('View Unresolved branch from Resolve employee identity').click();await button('Reset path').click();
  assert.deepEqual(await page.evaluate(()=>JSON.parse(sessionStorage.getItem('calderwick.flow-working-copy.v1.luis.ortega')).flow),before);
  // Working copies survive view changes, reloads and account switching, without mixing identities.
  await page.getByLabel('Flow name',{exact:true}).fill('Luis working flow');await button('Rule comparison').click();await button('Policies').click();await openEditor(page);await page.getByLabel('Flow name',{exact:true}).waitFor();assert.equal(await page.getByLabel('Flow name',{exact:true}).inputValue(),'Luis working flow');
  await page.reload();await page.getByRole('heading',{name:'Tickets',exact:true}).waitFor();await policy();assert.equal(await page.getByLabel('Flow name',{exact:true}).inputValue(),'Luis working flow');
  await switchTo('Dana Whitfield');await openEditor(page);await page.getByLabel('Flow name',{exact:true}).waitFor();assert.equal(await page.getByLabel('Flow name',{exact:true}).inputValue(),'Help desk identity verification');await page.getByLabel('Flow name',{exact:true}).fill('Dana working flow');
  await switchTo('Luis Ortega');await openEditor(page);await page.getByLabel('Flow name',{exact:true}).waitFor();assert.equal(await page.getByLabel('Flow name',{exact:true}).inputValue(),'Luis working flow');
  // Replacement requires a deliberate choice. Failed saves leave both work and dialog intact.
  await page.getByLabel('Flow template',{exact:true}).selectOption('blank');await page.getByRole('dialog').waitFor();assert.equal(await page.getByRole('dialog').getAttribute('aria-labelledby'),'confirm-title');await page.keyboard.press('Escape');assert.equal(await page.getByLabel('Flow name',{exact:true}).inputValue(),'Luis working flow');
  await page.route('**/api/flows/save',route=>route.fulfill({status:409,contentType:'application/json',body:JSON.stringify({detail:'Draft changed in another session. Save a copy.'})}));
  await page.getByLabel('Flow template',{exact:true}).selectOption('blank');await button('Save and open').click();await page.getByRole('dialog').getByRole('alert').waitFor();assert.equal(await page.getByLabel('Flow name',{exact:true}).inputValue(),'Luis working flow');await button('Keep editing').click();await page.unroute('**/api/flows/save');
  // Slow saves must not mark edits made during the request as saved.
  let release,started;const held=new Promise(resolve=>release=resolve),pending=new Promise(resolve=>started=resolve);
  await page.route('**/api/flows/save',async route=>{const document=route.request().postDataJSON().document;started();await held;await route.fulfill({contentType:'application/json',body:JSON.stringify({id:'ux-test-local',owner_id:'luis.ortega',name:document.name,document,version:1,updated_at:'2026-12-01T00:00:00Z'})})});
  await page.getByLabel('Flow name',{exact:true}).focus();await page.keyboard.press('Control+s');await pending;await page.getByLabel('Flow name',{exact:true}).fill('Edit during save');release();await page.getByText(/Policy saved · v1/).waitFor();assert.equal(await page.locator('.flow-unsaved').innerText(),'Working changes');await page.unroute('**/api/flows/save');
  await page.getByLabel('Flow template',{exact:true}).selectOption('spec');await button('Discard changes').click();assert.equal(await page.getByLabel('Flow name',{exact:true}).inputValue(),'Help desk identity verification');
  // Shared switcher supports keyboard navigation without unexpected activation.
  const group=page.getByRole('group',{name:'Flow library views',exact:true});await group.getByRole('button',{name:'Components',exact:true}).focus();await page.keyboard.press('ArrowRight');assert.equal(await page.evaluate(()=>document.activeElement.textContent),'Outline');await page.keyboard.press('Enter');assert.equal(await button('Outline').getAttribute('aria-pressed'),'true');
  for(const width of [320,390,768,1280,1920]){
   await page.setViewportSize({width,height:960});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,`No page overflow at ${width}`);
   if(width===390){await page.evaluate(()=>scrollTo(0,0));await page.screenshot({path:'runtime/screenshots/flow-ux-mobile.png'})}
  }
  // Browser storage failure is visible; it must not promise recovery it cannot provide.
  await page.addInitScript(()=>{Storage.prototype.setItem=function(){throw new Error('Storage unavailable')}});await page.reload();await page.getByRole('heading',{name:'Tickets',exact:true}).waitFor();await policy();await page.getByRole('alert').filter({hasText:'could not retain your working copy'}).waitFor();
  assert.deepEqual(errors,[]);console.log('Flow UX passed: focus mode, search/issue navigation, keyboard editing, per-user recovery, replacement protection, save failure/race handling, responsive layout, and unavailable-storage feedback.');
 }catch(error){await page.screenshot({path:'runtime/screenshots/flow-ux-failure.png'});console.log('UI errors:',errors,await page.locator('[role=alert]').allTextContents());throw error}finally{await browser.close()}
})().catch(error=>{console.error(error);process.exit(1)});
