const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs');

(async()=>{
 const browser=await chromium.launch({channel:'msedge',headless:true});
 const page=await browser.newPage({viewport:{width:1280,height:900},reducedMotion:'reduce'});
 const errors=[];
 page.on('pageerror',error=>errors.push(error.message));
 try{
  await page.goto('http://127.0.0.1:8000');
  await page.getByRole('heading',{name:'Kim Nakamura',exact:true}).waitFor();
  await page.waitForFunction(()=>!document.querySelector('[data-testid="run-verification"]').disabled);
  await page.getByLabel('Search tickets',{exact:true}).fill('INC5002338');
  assert.equal(await page.locator('.queue-item').count(),1);
  await page.getByRole('button',{name:'Kim Nakamura',exact:true}).waitFor();
  await page.getByLabel('Search tickets',{exact:true}).fill('nothing-matches-this-ticket');
  await page.getByText('No matching tickets. Try a name or ticket ID.',{exact:true}).waitFor();
  await page.getByLabel('Clear ticket search',{exact:true}).click();
  assert.equal(await page.locator('.queue-item').count(),9);

  const gate=page.locator('#gate-identity .gate-header');
  await gate.focus();await page.keyboard.press('Enter');
  assert.equal(await gate.getAttribute('aria-expanded'),'true');
  await page.keyboard.press('Space');
  assert.equal(await gate.getAttribute('aria-expanded'),'false');
  const account=page.getByLabel('Account: Luis Ortega',{exact:true});
  await account.click();await page.keyboard.press('Escape');
  assert.equal(await page.locator('.account-menu').evaluate(node=>node.open),false);
  assert.equal(await account.evaluate(node=>node===document.activeElement),true);
  await account.click();await page.getByRole('heading',{name:'Tickets',exact:true}).click();
  assert.equal(await page.locator('.account-menu').evaluate(node=>node.open),false);

  // A late reset response must not overwrite a different ticket's session.
  let release,started;
  const pending=new Promise(resolve=>started=resolve);
  const held=new Promise(resolve=>release=resolve);
  await page.route('**/api/sessions',async route=>{
   if(route.request().postDataJSON().call_id==='CALL-1385626'){started();await held;}
   await route.continue();
  });
  await page.getByRole('button',{name:'Reset case',exact:true}).click();
  await pending;
  await page.getByRole('button',{name:'Eddie Perez',exact:true}).click();
  await page.getByLabel('Copy ticket ID',{exact:true}).filter({hasText:'INC1931539'}).waitFor();
  const lateResponse=page.waitForResponse(response=>response.url().endsWith('/api/sessions')&&response.request().postDataJSON().call_id==='CALL-1385626');
  release();await (await lateResponse).finished();await page.unrouteAll({behavior:'wait'});
  await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
  assert.match(await page.getByLabel('Copy ticket ID',{exact:true}).innerText(),/INC1931539/);
  assert.equal(await page.locator('.assistant-panel').count(),1);
  assert.equal(await page.locator('.ticket-notes').count(),1);

  await page.getByRole('button',{name:'Policy lab',exact:true}).click();
  await page.getByRole('button',{name:'Rule comparison',exact:true}).click();
  const days=page.getByLabel('Contact lookback days',{exact:true});
  await days.fill('');await days.fill('7');await days.press('Tab');
  assert.equal(await days.inputValue(),'7');
  await days.fill('1.5');await days.press('Tab');
  assert.equal(await days.inputValue(),'2');
  await page.getByRole('button',{name:'Restore default',exact:true}).click();
  await page.waitForFunction(()=>document.querySelector('[aria-label="Contact lookback days"]').value==='30');
  assert.equal(await days.inputValue(),'30');

  await page.getByRole('button',{name:'Audit Log',exact:true}).click();
  await page.getByLabel('Search audit log',{exact:true}).fill('nothing-matches-this-audit');
  await page.getByText('No matching records',{exact:true}).waitFor();
  await page.getByRole('button',{name:'Clear search',exact:true}).click();
  assert.equal(await page.getByLabel('Search audit log',{exact:true}).inputValue(),'');

  // Confirm a failed load gives a useful retry path and can recover.
  await page.route('**/api/performance?*',route=>route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({detail:'Performance results are temporarily unavailable.'})}));
  await page.getByRole('button',{name:'Performance Center',exact:true}).click();
  await page.getByRole('alert').filter({hasText:'Performance results are temporarily unavailable.'}).waitFor();
  await page.getByText('Results unavailable. Refresh to try again.',{exact:true}).waitFor();
  await page.unroute('**/api/performance?*');
  await page.getByRole('button',{name:'Refresh results',exact:true}).click();
  await page.locator('.metric-card strong').first().filter({hasText:'154'}).waitFor();
  assert.equal(await page.getByRole('alert').count(),0);

  fs.mkdirSync('runtime/screenshots',{recursive:true});
  for(const width of [320,390,768,1024,1280,1512]){
   await page.setViewportSize({width,height:900});
   for(const tab of ['Tickets','Policy lab','Audit Log','Performance Center']){
    await page.getByRole('button',{name:tab,exact:true}).click();
    await page.getByRole('heading',{name:tab==='Policy lab'?'Flow builder':tab,exact:true,level:1}).waitFor();
    if(tab==='Performance Center')await page.locator('.metric-card strong').first().filter({hasText:'154'}).waitFor();
    assert.equal(await page.locator('main').count(),1,`${width} ${tab}: main landmark`);
    assert.equal(await page.locator('h1').count(),1,`${width} ${tab}: page heading`);
    const overflow=await page.evaluate(()=>({width:innerWidth,actual:document.documentElement.scrollWidth,offenders:[...document.querySelectorAll('main *')].filter(node=>{const r=node.getBoundingClientRect();return r.width&&r.right>innerWidth+1&&getComputedStyle(node).position!=='absolute'&&!node.closest('.results-table')}).slice(0,5).map(node=>node.className)}));
    assert.ok(overflow.actual<=width,`${width} ${tab} overflow: ${JSON.stringify(overflow)}`);
    await page.evaluate(()=>window.scrollTo(0,0));
    if(width===1280||width===390)await page.screenshot({path:`runtime/screenshots/polish-${tab.toLowerCase().replaceAll(' ','-')}-${width}.png`});
   }
  }
  assert.deepEqual(errors,[]);
  console.log('Polish checks passed: ticket-ID search, empty states, keyboard controls, account dismissal, stale-response protection, editable policy numbers, error recovery, and 24 responsive screen checks.');
 }finally{await browser.close()}
})().catch(error=>{console.error(error);process.exit(1)});
