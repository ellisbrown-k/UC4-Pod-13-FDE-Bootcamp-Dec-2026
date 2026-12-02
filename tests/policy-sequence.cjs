const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const assert=require('node:assert/strict'),fs=require('node:fs');
(async()=>{
 const browser=await chromium.launch({channel:'msedge',headless:true}),page=await browser.newPage({baseURL:'http://127.0.0.1:8000',viewport:{width:1512,height:1050},reducedMotion:'reduce'});
 const errors=[];page.on('pageerror',e=>errors.push(e.message));const button=name=>page.getByRole('button',{name,exact:true});
 const card=id=>page.locator('.sequence-card[data-node-id="'+id+'"]');
 const working=()=>page.evaluate(()=>JSON.parse(sessionStorage.getItem('calderwick.flow-working-copy.v1.luis.ortega')).flow);
 try{
  await page.goto('/');await button('Policy lab').click();await page.getByRole('heading',{name:'Policies',exact:true}).waitFor();
  const catalog=await page.request.get('/api/flows').then(r=>r.json());
  const model=await import('data:text/javascript;base64,'+fs.readFileSync('frontend/flow-sequence-model.js').toString('base64'));
  for(const flow of Object.values(catalog.templates)){
   const original=JSON.stringify(flow),defaultModel=model.sequenceModel(flow,catalog);assert.equal(defaultModel.cycle,null);
   for(const node of flow.nodes){assert.ok(model.stepOwnership(node,catalog).label);const path=model.pathTo(flow,node.id);if(path){const view=model.sequenceModel(flow,catalog,path);assert.ok(view.rows.some(r=>r.node.id===node.id));assert.equal(new Set(view.rows.map(r=>r.node.id)).size,view.rows.length)}}
   assert.equal(JSON.stringify(flow),original,'Presentation never mutates the graph');
  }
  const cyclic=structuredClone(catalog.templates.spec);cyclic.edges.find(e=>e.source==='hr'&&e.port==='matched').target='start';assert.equal(model.sequenceModel(cyclic,catalog).cycle,'start');
  await button('Open policy 12-01-2026 Verification Exception Policy').first().click();await card('hr').waitFor();
  assert.equal(await page.locator('.flow-inspector').count(),0);assert.equal(await page.locator('.flow-library').count(),0);assert.equal(await page.locator('.flow-world,.flow-connections').count(),0);
  const size=await page.locator('.sequence-viewport').boundingBox();assert.ok(size.width>1100,JSON.stringify(size));assert.ok(size.height>=600,JSON.stringify(size));
  assert.ok(await page.locator('.sequence-viewport').evaluate(e=>{const box=e.getBoundingClientRect();return [...e.querySelectorAll('.sequence-card')].filter(n=>{const b=n.getBoundingClientRect();return b.top>=box.top&&b.bottom<=box.bottom}).length>=4}),'Four full steps fit without zooming');
  const owners=await page.locator('.sequence-card').count();assert.equal(await page.locator('.sequence-owner').count(),owners);assert.equal(await card('draft-manager').getAttribute('class').then(s=>s.includes('owner-agent')),true);
  assert.match(await card('callback').innerText(),/System/);assert.match(await card('manager').innerText(),/Employee’s HR manager/);assert.match(await card('approve-grant').innerText(),/Help desk analyst/);
  await page.screenshot({path:'runtime/screenshots/policy-sequence-desktop.png'});
  const before=await working();await card('hr').locator('.sequence-outcomes-toggle').click();await button('View Unresolved branch from '+before.nodes.find(n=>n.id==='hr').label).click();await card('draft-iam').waitFor();assert.equal(await card('alerts').count(),0);assert.deepEqual(await working(),before);
  await page.screenshot({path:'runtime/screenshots/policy-sequence-branch.png'});await button('Reset path').click();await card('alerts').waitFor();
  await card('hr').locator('.sequence-select').click();await page.getByLabel('Component name',{exact:true}).waitFor();assert.equal(await page.getByLabel('Component name',{exact:true}).inputValue(),before.nodes.find(n=>n.id==='hr').label);
  await button('Close step settings').click();assert.equal(await page.locator('.flow-inspector').count(),0);
  await button('Full screen').click();assert.equal(await page.locator('.flow-builder-page').evaluate(e=>e.getBoundingClientRect().top),0);assert.equal(await page.locator('.flow-builder-page').evaluate(e=>Math.round(e.getBoundingClientRect().width)),1512);assert.equal(await page.locator('.workspace-sidebar').evaluate(e=>e.inert||e.closest('[inert]')!==null),true);
  await page.screenshot({path:'runtime/screenshots/policy-sequence-fullscreen.png'});await page.keyboard.press('Escape');await button('Full screen').waitFor();
  // Insert on a branch, preserve its destination, undo, and keep navigation separate from wiring.
  await button('Insert after '+before.nodes.find(n=>n.id==='hr').label+' · Matched').click();await page.getByRole('combobox',{name:'Search steps'}).fill('agent');await page.keyboard.press('Enter');await page.getByLabel('Component name',{exact:true}).waitFor();assert.equal(await page.getByLabel('Component name',{exact:true}).inputValue(),'Ask agent');
  const inserted=await working(),agent=inserted.nodes.find(n=>n.type==='agent');assert.ok(agent);assert.equal(inserted.edges.find(e=>e.source===agent.id&&e.port==='ready').target,'alerts');assert.equal(await card(agent.id).getAttribute('class').then(s=>s.includes('owner-agent')),true);
  await page.getByLabel('Undo flow edit',{exact:true}).click();await page.getByText('✓ All branches connected',{exact:true}).waitFor();assert.deepEqual(await working(),before);
  await button('Test flow').click();await page.locator('.flow-run-comparison').waitFor();const trace=await page.locator('.flow-run-trace li').count();assert.ok(trace>5);await button('Show tested path').click();assert.equal(await page.locator('.sequence-card.executed').count(),trace);
  await button('Close step settings').click();if(await button('Hide component library').count())await button('Hide component library').click();
  for(const width of [1280,768,390,320]){await page.setViewportSize({width,height:960});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'Page fits '+width);assert.equal(await page.locator('.sequence-viewport').evaluate(e=>e.scrollWidth<=e.clientWidth),true,'Sequence fits '+width);await button('Full screen').click();assert.ok((await page.locator('.sequence-viewport').boundingBox()).width<=width);await page.keyboard.press('Escape')}
  await page.setViewportSize({width:390,height:844});await page.screenshot({path:'runtime/screenshots/policy-sequence-mobile.png'});
  assert.deepEqual(errors,[]);console.log('PASS: path navigation for all templates, cycle handling, graph immutability, all step owners, assistant outlines, expansive workspace, full screen/Escape, branch insertion/undo, test trace, and responsive widths');
 }catch(e){await page.screenshot({path:'runtime/screenshots/policy-sequence-failure.png'});throw e}finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
