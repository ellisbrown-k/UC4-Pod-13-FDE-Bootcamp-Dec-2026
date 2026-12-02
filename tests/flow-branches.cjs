const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const assert=require('node:assert/strict');
(async()=>{
 const browser=await chromium.launch({channel:'msedge',headless:true}),page=await browser.newPage({baseURL:'http://127.0.0.1:8000',viewport:{width:1512,height:1050},reducedMotion:'reduce'});
 const errors=[];page.on('pageerror',e=>errors.push(e.message));const button=name=>page.getByRole('button',{name,exact:true});
 const working=()=>page.evaluate(()=>JSON.parse(sessionStorage.getItem('calderwick.flow-working-copy.v1.luis.ortega')).flow);
 const card=id=>page.locator('.sequence-card[data-node-id="'+id+'"]');
 try{
  await page.goto('/');await button('Policy lab').click();await page.locator('.flow-policy-templates article').first().getByRole('button').click();await page.getByText('✓ All branches connected',{exact:true}).waitFor();
  await card('hr').locator('.sequence-outcomes-toggle').click();assert.equal(await card('hr').locator('.sequence-branch').count(),3);
  await button('Connect Resolve employee identity output Matched').click();const before=await working();await button('View Unresolved branch from Resolve employee identity').click();await card('iam').waitFor();assert.deepEqual(await working(),before,'Branch browsing never completes a pending connection');assert.equal(await page.locator('.flow-connect-hint').count(),1);await button('Cancel').click();
  await card('iam').locator('.sequence-select').click();assert.equal(await page.getByLabel('Component name',{exact:true}).inputValue(),'IAM verification');
  await button('Reset path').click();await card('hr').locator('.sequence-select').click();await page.getByLabel('Next step for Unresolved',{exact:true}).selectOption('soc');assert.match(await card('hr').locator('[data-outcome=unresolved]').innerText(),/Security review/);await page.getByLabel('Undo flow edit',{exact:true}).click();assert.deepEqual(await working(),before);
  // Every step remains reachable through the outline, including indirect agent branches.
  await page.getByLabel('Flow template',{exact:true}).selectOption('agent_escalation');await page.getByText('✓ All branches connected',{exact:true}).waitFor();await card('hr').locator('.sequence-outcomes-toggle').click();await button('View Unresolved branch from Resolve employee identity').focus();await page.keyboard.press('Enter');await card('ask-agent').waitFor();assert.match(await card('ask-agent').innerText(),/Agent.*Draft only/s);assert.ok(await page.locator('.sequence-card.owner-agent').count());
  // Read-only users can inspect every branch but cannot connect or insert steps.
  await page.request.post('/api/auth/sign-in',{headers:{'X-Console-Request':'1'},data:{user_id:'priya.shah'}});await page.reload();await button('Policy lab').click();await page.locator('.flow-policy-templates article').first().getByRole('button').click();await card('hr').locator('.sequence-outcomes-toggle').click();await button('View Unresolved branch from Resolve employee identity').click();await card('iam').locator('.sequence-select').click();assert.equal(await page.getByLabel('Component name',{exact:true}).isDisabled(),true);assert.equal(await page.locator('.sequence-insert,.sequence-continuation button').count(),0);assert.equal(await button('Save policy').isDisabled(),true);
  for(const width of [390,768,1280]){await page.setViewportSize({width,height:960});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true)}
  assert.deepEqual(errors,[]);console.log('PASS: explicit branch outcomes, no accidental rewiring, inspector connections and undo, indirect agent paths, keyboard browsing, read-only inspection, and responsive sizing');
 }catch(e){await page.screenshot({path:'runtime/screenshots/flow-branches-failure.png'});throw e}finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
