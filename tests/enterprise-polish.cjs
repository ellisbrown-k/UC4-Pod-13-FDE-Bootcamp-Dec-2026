const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const assert=require('node:assert/strict');
(async()=>{
 const browser=await chromium.launch({channel:'msedge',headless:true});
 const page=await browser.newPage({baseURL:'http://127.0.0.1:8000',viewport:{width:1512,height:1050},reducedMotion:'reduce'});
 const errors=[],requests=[];page.on('pageerror',e=>errors.push(e.message));page.on('request',r=>requests.push(r.url()));
 const button=name=>page.getByRole('button',{name,exact:true});const queue=page.getByRole('complementary',{name:'Ticket queue'});
 const row=name=>queue.getByRole('button',{name,exact:true});
 async function open(name){await row(name).click();await page.getByRole('heading',{name,exact:true}).waitFor();await page.getByTestId('run-verification').waitFor({state:'visible'})}
 try{
  await page.goto('/');await page.getByRole('heading',{name:'Kim Nakamura',exact:true}).waitFor();await page.locator('[data-testid=run-verification]:enabled').waitFor();
  await page.waitForFunction(()=>!document.querySelector('[aria-label="Kim Nakamura"].queue-item')?.classList.contains('unread'));
  assert.equal(requests.filter(url=>url.endsWith('/api/suite')).length,0,'No dataset comparison during ticket bootstrap');
  assert.equal(await page.evaluate(()=>getComputedStyle(document.documentElement).backgroundColor),'rgb(22, 22, 22)');
  await open('Eddie Perez');await button('Mark ticket unread').waitFor();await button('Mark ticket unread').click();assert.ok((await row('Eddie Perez').getAttribute('class')).includes('unread'));
  await open('Kim Nakamura');await page.reload();await row('Eddie Perez').waitFor();assert.ok((await row('Eddie Perez').getAttribute('class')).includes('unread'),'Unread survives refresh');
  await open('Eddie Perez');await button('Mark ticket unread').waitFor();assert.ok(!(await row('Eddie Perez').getAttribute('class')).includes('unread'),'Opening marks the version read');
  await open('Kim Nakamura');await queue.getByRole('button',{name:/^Unread/}).click();
  for(const classes of await page.locator('.queue-item').evaluateAll(nodes=>nodes.map(n=>n.className)))assert.ok(classes.includes('unread'));
  await queue.getByRole('button',{name:/^Unread/}).click();
  const times=[];for(const name of ['Eddie Perez','Kim Nakamura','Eddie Perez','Kim Nakamura']){const start=Date.now();await open(name);await page.locator('[data-testid=run-verification]:enabled').waitFor();times.push(Date.now()-start)}
  await button('Refresh ticket queue').click();await button('Refresh ticket queue').waitFor();
  await page.screenshot({path:'runtime/screenshots/enterprise-dark-ticket.png'});
  await page.getByRole('navigation',{name:'Console tabs'}).getByRole('button',{name:'Policy lab',exact:true}).click();await page.getByRole('heading',{name:'Policies',exact:true}).waitFor();
  assert.equal(requests.filter(url=>url.endsWith('/api/suite')).length,0,'Saved-policy list does not run a dataset comparison');
  await page.getByRole('button',{name:'Rule comparison',exact:true}).click();await page.waitForResponse(r=>r.url().endsWith('/api/suite'));
  assert.equal(requests.filter(url=>url.endsWith('/api/suite')).length,1);
  await page.getByRole('button',{name:'Policies',exact:true}).click();await page.getByRole('button',{name:'Rule comparison',exact:true}).click();
  assert.equal(requests.filter(url=>url.endsWith('/api/suite')).length,1,'Unchanged policy comparison is cached');
  assert.deepEqual(errors,[]);console.log('PASS: neutral palette, durable personal unread markers, unread filter, queue refresh, lazy/cached policy comparison; cached ticket switches (ms): '+times.join(', '));
 }catch(error){await page.screenshot({path:'runtime/screenshots/enterprise-polish-failure.png'});throw error}finally{await browser.close()}
})().catch(error=>{console.error(error);process.exitCode=1});
