const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const assert=require('node:assert/strict');
(async()=>{
 const browser=await chromium.launch({channel:'msedge',headless:true});const page=await browser.newPage({viewport:{width:1512,height:1050},reducedMotion:'reduce'});const errors=[];page.on('pageerror',error=>errors.push(error.message));
 try{
  await page.goto('http://127.0.0.1:8000');await page.getByRole('heading',{name:'Kim Nakamura',exact:true}).waitFor();await page.locator('.queue-item .score-pill').first().waitFor();
  await page.getByLabel('Sort tickets by confidence',{exact:true}).selectOption('low');
  const scores=await page.locator('.queue-item .score-pill b').allTextContents();assert.deepEqual(scores.map(Number),scores.map(Number).sort((a,b)=>a-b));
  await page.getByLabel('Sort tickets by confidence',{exact:true}).selectOption('default');
  await page.locator('.ticket-confidence>summary').click();await page.locator('.ticket-confidence .confidence-value strong').filter({hasText:'65'}).waitFor();
  assert.match(await page.locator('.ticket-confidence').innerText(),/Callback has not been completed/);
  await page.locator('.ticket-confidence>summary').click();await page.getByTestId('run-verification').click();await page.getByRole('heading',{name:'Grant 1-hour exception',exact:true}).waitFor();
  await page.locator('#gate-identity .gate-header').click();await page.getByText('HR employee ID',{exact:true}).waitFor();await page.locator('#gate-identity .source-record>summary').click();assert.match(await page.locator('#gate-identity .source-record pre').innerText(),/E965401/);await page.screenshot({path:'runtime/screenshots/source-hr-record.png'});
  await page.locator('#gate-manager .gate-header').click();await page.getByText('HR manager ID',{exact:true}).waitFor();await page.screenshot({path:'runtime/screenshots/source-manager-record.png'});
  await page.locator('.ticket-confidence>summary').click();await page.locator('.ticket-confidence .confidence-value strong').filter({hasText:'100'}).waitFor();await page.evaluate(()=>window.scrollTo(0,0));await page.screenshot({path:'runtime/screenshots/confidence-ticket-desktop.png'});
  async function login(id,name){await page.getByLabel(/^Account:/).click();await page.getByRole('button',{name:'Sign out',exact:true}).click();await page.getByLabel('Choose demo user',{exact:true}).selectOption(id);await page.getByRole('button',{name:'Sign in as '+name,exact:true}).click();await page.getByLabel('Account: '+name,{exact:true}).waitFor()}
  await login('morgan.chen','Morgan Chen');await page.getByRole('heading',{name:'Policy lab',exact:true}).waitFor();await page.getByRole('heading',{name:'Evidence factors',exact:true}).waitFor();await page.locator('.score-comparison strong').first().waitFor();
  await page.getByRole('spinbutton',{name:'Active HR identity weight',exact:true}).fill('25');await page.getByRole('spinbutton',{name:'Stable HR contact details weight',exact:true}).fill('10');await page.locator('.score-comparison strong').first().waitFor();
  await page.getByLabel('Confidence preview ticket',{exact:true}).selectOption('CALL-1273833');await page.waitForFunction(()=>document.querySelector('.confidence-preview .confidence-ceilings')?.innerText.includes('open security alert'));assert.ok(Number(await page.locator('.score-comparison strong').last().innerText().then(value=>value.split('/')[0]))<=10);
  await page.getByLabel('Confidence evidence stage',{exact:true}).selectOption('completed');await page.locator('.score-comparison strong').first().waitFor();
  await page.getByLabel('Confidence profile name',{exact:true}).fill('Board review example');await page.getByLabel('Governance rationale',{exact:true}).fill('Review the higher identity weighting while retaining all fixed security ceilings.');assert.equal(await page.getByRole('button',{name:/Activate profile v/}).isEnabled(),true);
  await page.evaluate(()=>window.scrollTo(0,0));await page.screenshot({path:'runtime/screenshots/confidence-governance-desktop.png'});
  for(const width of [320,390,768,1280,1512]){await page.setViewportSize({width,height:960});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,`Confidence at ${width}`);if(width===390)await page.screenshot({path:'runtime/screenshots/confidence-governance-mobile.png',fullPage:true})}
  await page.setViewportSize({width:1512,height:1050});await login('luis.ortega','Luis Ortega');await page.getByRole('button',{name:'Policy lab',exact:true}).click();await page.getByRole('button',{name:'Confidence framework',exact:true}).click();await page.getByRole('spinbutton',{name:'Active HR identity weight',exact:true}).waitFor();assert.equal(await page.getByRole('spinbutton',{name:'Active HR identity weight',exact:true}).isDisabled(),true);assert.equal(await page.getByRole('button',{name:/Activate profile v/}).count(),0);
  assert.deepEqual(errors,[]);console.log('Confidence browser checks passed: queue sorting, observed evidence stages, HR/Teams source records, governance weights, fixed alert ceiling, activation readiness, read-only roles, and five responsive widths.');
 }finally{await browser.close()}
})().catch(error=>{console.error(error);process.exit(1)});
