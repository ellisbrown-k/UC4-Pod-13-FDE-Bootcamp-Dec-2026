const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const assert=require('node:assert/strict');
(async()=>{
 const browser=await chromium.launch({channel:'msedge',headless:true});
 const page=await browser.newPage({viewport:{width:1512,height:1000},reducedMotion:'reduce'});
 const errors=[],signouts=[];page.on('pageerror',error=>errors.push(error.message));page.on('request',request=>{if(request.url().endsWith('/api/auth/sign-out'))signouts.push(request.url())});
 const button=name=>page.getByRole('button',{name:'Switch demo account to '+name,exact:true});
 async function switchTo(name){await button(name).click();await page.getByLabel('Account: '+name,{exact:true}).waitFor();await page.locator('.identity-switch-status').waitFor({state:'hidden'})}
 async function scope(value){await page.waitForFunction(expected=>document.querySelector('[aria-label="Performance reporting scope"]')?.value===expected,value);await page.locator('.workspace-metrics strong').first().waitFor()}
 try{
  await page.goto('http://127.0.0.1:8000');await page.getByRole('heading',{name:'Kim Nakamura',exact:true}).waitFor();
  await page.getByLabel('Search tickets',{exact:true}).fill('INC5002338');
  await switchTo('Dana Whitfield');await page.getByRole('heading',{name:'Tickets',level:1,exact:true}).waitFor();assert.equal(await page.getByLabel('Ticket queue view',{exact:true}).inputValue(),'group');assert.equal(await page.getByLabel('Search tickets',{exact:true}).inputValue(),'');
  const dana=await page.request.get('http://127.0.0.1:8000/api/bootstrap').then(response=>response.json());const expected=dana.calls.filter(call=>['mfa_reset','enrollment_exception'].includes(call.request_type)&&dana.identity.groups.includes(dana.work_items[call.call_id].group_id));assert.equal(await page.locator('.queue-item').count(),expected.length);
  await page.getByRole('button',{name:'Performance Center',exact:true}).click();await scope('group');
  await switchTo('Luis Ortega');await scope('mine');await page.getByRole('heading',{name:'My work',exact:true}).waitFor();
  await switchTo('Morgan Chen');await scope('all');await page.getByRole('heading',{name:'All verification work',exact:true}).waitFor();
  await page.getByRole('button',{name:'Policy lab',exact:true}).click();await page.getByRole('heading',{name:'Evidence factors',exact:true}).waitFor();
  const weight=page.getByRole('spinbutton',{name:'Active HR identity weight',exact:true});await weight.fill('25');
  await switchTo('Luis Ortega');await page.getByRole('heading',{name:'Policies',level:1,exact:true}).waitFor();assert.equal(await page.getByRole('button',{name:'Policies',exact:true}).getAttribute('aria-pressed'),'true');
  await page.getByRole('button',{name:'Confidence framework',exact:true}).click();await weight.waitFor();assert.equal(await weight.isDisabled(),true);assert.equal(await weight.inputValue(),'20');
  await switchTo('Dana Whitfield');await page.getByRole('button',{name:'Confidence framework',exact:true}).click();await weight.waitFor();assert.equal(await weight.isEnabled(),true);assert.equal(await page.getByRole('button',{name:/Activate profile v/}).count(),0);
  await switchTo('Morgan Chen');await weight.waitFor();assert.equal(await weight.inputValue(),'20');await page.getByRole('button',{name:/Activate profile v/}).waitFor();
  await page.locator('.score-comparison strong').first().waitFor();await page.screenshot({path:'runtime/screenshots/demo-switcher-desktop.png'});
  for(const width of [320,390,768,1280]){await page.setViewportSize({width,height:900});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,`Switcher layout at ${width}`);for(const name of ['Luis Ortega','Dana Whitfield','Morgan Chen'])assert.equal(await button(name).isVisible(),true);if(width===390)await page.screenshot({path:'runtime/screenshots/demo-switcher-mobile.png'})}
  await page.setViewportSize({width:1280,height:900});await page.getByRole('button',{name:'Performance Center',exact:true}).click();await scope('all');
  // An old account's delayed unauthorized response must not sign out the new account.
  let release,started;const held=new Promise(resolve=>release=resolve),pending=new Promise(resolve=>started=resolve);let intercept=true;
  await page.route('**/api/performance?*',async route=>{if(intercept){intercept=false;started();await held;await route.fulfill({status:401,contentType:'application/json',body:JSON.stringify({detail:'Old demo session expired'})})}else await route.continue()});
  await page.getByRole('button',{name:'Refresh results',exact:true}).click();await Promise.race([pending,new Promise((_,reject)=>setTimeout(()=>reject(Error('Performance interception did not start')),8000))]);console.log('Delayed request held');await switchTo('Dana Whitfield');await scope('group');console.log('Switched while old request was pending');
  const late=page.waitForResponse(response=>response.status()===401&&response.url().includes('/api/performance'));release();await late;await page.unroute('**/api/performance?*');
  await page.locator('[aria-label="Switch demo account to Luis Ortega"]:enabled').waitFor();await button('Luis Ortega').focus();await page.keyboard.press('Enter');await page.getByLabel('Account: Luis Ortega',{exact:true}).waitFor();await scope('mine');
  // A rejected target leaves the current account and page usable.
  await page.route('**/api/auth/sign-in',route=>route.fulfill({status:403,contentType:'application/json',body:JSON.stringify({detail:'Choose an active demo account.'})}));
  await button('Dana Whitfield').click();await page.getByRole('alert').filter({hasText:'Choose an active demo account.'}).waitFor();await page.getByLabel('Account: Luis Ortega',{exact:true}).waitFor();await page.getByRole('heading',{name:'Performance Center',exact:true}).waitFor();await page.unroute('**/api/auth/sign-in');
  await switchTo('Dana Whitfield');await scope('group');
  assert.deepEqual(signouts,[]);assert.deepEqual(errors,[]);console.log('Demo switching passed: no sign-out, same-page comparisons, role queue/reporting defaults, policy permissions, isolated edits, keyboard/mobile, late-response protection, and failure recovery.');
 }catch(error){console.log('Page state:',await page.locator('.account-label,.error-banner,.identity-switch-status').allTextContents());await page.screenshot({path:'runtime/screenshots/demo-switcher-failure.png'});throw error}finally{await browser.close()}
})().catch(error=>{console.error(error);process.exit(1)});
