// Comprueba el despliegue HTTP real con Chrome; no intercepta ni simula la API.
const { chromium } = require('playwright');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
(async () => {
 const out = process.env.SOC_EVIDENCE_DIR || path.resolve(__dirname, '../docs/evidencias'); fs.mkdirSync(out, {recursive:true});
 const browser = await chromium.launch({channel:'chrome', headless:true});
 const context = await browser.newContext({viewport:{width:1440,height:1050},colorScheme:'light'});
 const page = await context.newPage(); const errors=[], badResponses=[], checks=[];
 page.on('pageerror', e=>errors.push(e.message));
 page.on('response',r=>{if(r.status()>=400 && r.url().includes('/api/'))badResponses.push({url:r.url().split('?')[0],status:r.status()});});
 const check=(name,detail)=>{checks.push({name,detail});console.log('OK:',name,JSON.stringify(detail));};
 await page.goto('http://localhost:8080/access', {waitUntil:'networkidle'});
 await page.locator('input[name=username]').fill(process.env.SOC_USER||'admin');
 await page.locator('input[name=password]').fill(process.env.SOC_PASSWORD||'Admin123!');
 await page.getByRole('button',{name:'Entrar al SOC',exact:true}).click();
 await page.waitForURL('**/access');
 await page.getByRole('button',{name:'Modelos',exact:true}).click();
 await page.getByRole('heading',{name:'Configurar una ejecución',exact:true}).waitFor({timeout:20000});
 await page.waitForLoadState('networkidle');
 check('Inicio de sesión y módulo Modelos reales',page.url());
 await page.getByRole('combobox',{name:'Idioma',exact:true}).selectOption('en');
 await page.getByRole('heading',{name:'Configure a run',exact:true}).waitFor();
 assert.equal(await page.locator('html').getAttribute('lang'),'en');
 await page.reload({waitUntil:'networkidle'});
 await page.getByRole('button',{name:'Models',exact:true}).click();
 await page.getByRole('combobox',{name:/^Model\b/}).selectOption('tree');
 await page.getByRole('combobox',{name:'Language',exact:true}).selectOption('es');
 assert.equal(await page.getByRole('combobox',{name:/^Modelo\b/}).inputValue(),'tree');
 check('Idioma persistente y formulario conservado al cambiar de idioma',true);
 console.log('SELECTS',await page.locator('select').evaluateAll(xs=>xs.map(x=>({label:x.closest('label')?.innerText,options:[...x.options].map(o=>({text:o.text,value:o.value}))}))));
 console.log('BUTTONS',await page.getByRole('button').allTextContents());
 const systemTheme=await page.locator('html').getAttribute('data-theme'); assert.equal(systemTheme,'light');check('Primera visita respeta sistema claro',systemTheme);
 for(const [name,width,height] of [['escritorio',1440,1050],['movil',390,844]]) {
  await page.setViewportSize({width,height});
  for(const [label,value] of [['Claro','light'],['Oscuro','dark']]) {
   await page.getByRole('button',{name:label,exact:true}).click();
   assert.equal(await page.locator('html').getAttribute('data-theme'),value);
   await page.screenshot({path:path.join(out,`modelos-${name}-${value}.png`),fullPage:true});
   await page.screenshot({path:path.join(out,`modelos-${name}-${value}-vista.png`),fullPage:false});
   const layout=await page.evaluate(()=>({viewport:innerWidth,document:document.documentElement.scrollWidth,theme:document.documentElement.dataset.theme}));
   assert(layout.document<=layout.viewport+1,`Desbordamiento horizontal ${name} ${label}: ${JSON.stringify(layout)}`);
   check(`Tema ${label} / ${name} sin desbordamiento`,layout);
  }
 }
 await page.reload({waitUntil:'networkidle'});assert.equal(await page.locator('html').getAttribute('data-theme'),'dark');check('Preferencia oscura persiste al recargar',true);
 await page.getByRole('button',{name:'Modelos',exact:true}).click();
 await page.getByRole('button',{name:'Claro',exact:true}).focus();await page.keyboard.press('Enter');
 assert.equal(await page.locator('html').getAttribute('data-theme'),'light');check('Selector operable por teclado',true);
 const darkContext=await browser.newContext({colorScheme:'dark'});const darkPage=await darkContext.newPage();
 await darkPage.goto('http://localhost:8080/login',{waitUntil:'networkidle'});assert.equal(await darkPage.locator('html').getAttribute('data-theme'),'dark');check('Primera visita respeta sistema oscuro',true);await darkContext.close();
 check('Errores JavaScript',errors);check('Respuestas API fallidas',badResponses);
 fs.writeFileSync(path.join(out,'verificacion-navegador.json'),JSON.stringify({at:new Date().toISOString(),url:page.url(),checks,errors,badResponses},null,2));
 await browser.close(); assert.equal(errors.length,0); assert.equal(badResponses.length,0);
})().catch(e=>{console.error(e);process.exit(1)});
