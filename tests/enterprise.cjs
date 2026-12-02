const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const assert=require('node:assert/strict');
(async()=>{
 const browser=await chromium.launch({channel:'msedge',headless:true});
 const page=await browser.newPage({viewport:{width:1440,height:1050},reducedMotion:'reduce'});const errors=[];page.on('pageerror',error=>errors.push(error.message));
 try{
  await page.goto('http://127.0.0.1:8000');await page.getByRole('heading',{name:'Kim Nakamura',exact:true}).waitFor();
  await page.getByTestId('run-verification').click();await page.getByRole('heading',{name:'Grant 1-hour exception',exact:true}).waitFor();
  await page.getByRole('button',{name:'Eddie Perez',exact:true}).click();await page.getByRole('button',{name:'Kim Nakamura',exact:true}).click();
  await page.getByRole('heading',{name:'Grant 1-hour exception',exact:true}).waitFor();
  await page.locator('#gate-okta .gate-header').click();await page.getByText('Last successful sign-in',{exact:true}).waitFor();
  await page.locator('#ticket-notes summary').click();await page.getByLabel('Add a note',{exact:true}).fill('Unsaved handoff context');
  await page.getByRole('button',{name:'Eddie Perez',exact:true}).click();await page.getByRole('button',{name:'Kim Nakamura',exact:true}).click();
  await page.locator('#ticket-notes summary').click();assert.equal(await page.getByLabel('Add a note',{exact:true}).inputValue(),'Unsaved handoff context');
  await page.getByRole('button',{name:'View audit log',exact:true}).click();assert.equal(await page.getByLabel('Search audit log',{exact:true}).inputValue(),'INC5002338');
  await page.getByRole('button',{name:'People & access',exact:true}).click();await page.getByRole('heading',{name:'People & access',exact:true}).waitFor();assert.equal(await page.getByRole('button',{name:'Manage access',exact:true}).count(),0);
  async function login(id,name){await page.getByLabel(/^Account:/).click();await page.getByRole('button',{name:'Sign out',exact:true}).click();await page.getByLabel('Choose demo user',{exact:true}).selectOption(id);await page.getByRole('button',{name:'Sign in as '+name,exact:true}).click();await page.getByLabel('Account: '+name,{exact:true}).waitFor()}
  await login('dana.whitfield','Dana Whitfield');await page.getByRole('heading',{name:'Performance Center',exact:true}).waitFor();assert.equal(await page.getByLabel('Performance reporting scope',{exact:true}).inputValue(),'group');await page.getByRole('heading',{name:'Identity & Access Management',exact:true}).waitFor();
  await page.locator('.workspace-metrics strong').first().waitFor();await page.screenshot({path:'runtime/screenshots/enterprise-dana-performance.png'});
  await page.getByRole('button',{name:'Tickets',exact:true}).click();assert.equal(await page.getByLabel('Ticket queue view',{exact:true}).inputValue(),'group');await page.getByRole('button',{name:'Reassign',exact:true}).waitFor();
  await page.getByRole('button',{name:'People & access',exact:true}).click();await page.locator('.people-list article').filter({hasText:'Jordan Lee'}).getByRole('button',{name:'Manage access',exact:true}).click();await page.getByLabel('User role',{exact:true}).waitFor();await page.screenshot({path:'runtime/screenshots/enterprise-directory.png'});await page.getByLabel('Close access editor',{exact:true}).click();
  await login('priya.shah','Priya Shah');await page.getByRole('heading',{name:'Audit Log',exact:true}).waitFor();await page.getByRole('button',{name:'Tickets',exact:true}).click();assert.equal(await page.getByTestId('run-verification').isDisabled(),true);assert.equal(await page.getByLabel('Ticket priority',{exact:true}).isDisabled(),true);assert.equal(await page.getByRole('button',{name:'Save note',exact:true}).count(),0);
  for(const width of [390,768,1280]){await page.setViewportSize({width,height:900});for(const tab of ['Tickets','Performance Center','People & access']){await page.getByRole('button',{name:tab,exact:true}).click();await page.getByRole('heading',{name:tab,level:1,exact:true}).waitFor();assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,`${tab} at ${width}`)}}
  assert.deepEqual(errors,[]);console.log('Enterprise browser checks passed: ticket continuity, source summaries, draft-note preservation, scoped audit, Dana defaults, directory permissions, auditor controls, and responsive layouts.');
 }finally{await browser.close()}
})().catch(error=>{console.error(error);process.exit(1)});
