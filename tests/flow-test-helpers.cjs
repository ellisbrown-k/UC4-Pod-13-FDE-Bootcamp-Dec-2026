async function openEditor(page){
 await page.waitForSelector('.flow-policies, input[aria-label="Flow name"]');
 if(await page.locator('.flow-policies').count()){
  const resume=page.getByRole('button',{name:'Continue editing',exact:true});
  if(await resume.count())await resume.click();else{await page.locator('.flow-policy-templates article').first().getByRole('button',{name:'Use template →',exact:true}).click();await page.locator('[data-node-id="hr"] .sequence-select').click()}
 }
 if(!await page.getByLabel('Component name',{exact:true}).count())await page.getByRole('button',{name:'Step settings',exact:true}).click();
 const library=page.getByLabel('Show component library',{exact:true});if(await library.count())await library.click();
 const overview=page.getByRole('button',{name:'Show overview',exact:true});if(await overview.count())await overview.click();
}
module.exports={openEditor};
