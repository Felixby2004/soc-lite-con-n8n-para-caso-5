// Demostración real en navegador de entrenar M1-M3 y abrir su cohorte final.
// No usar la muestra sintética como evidencia de eficacia operacional.
const { chromium } = require('playwright');
const { expect } = require('@playwright/test');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
(async()=>{
 const out=process.env.SOC_EVIDENCE_DIR || path.resolve(__dirname,'../docs/evidencias');fs.mkdirSync(out,{recursive:true});
 const browser=await chromium.launch({channel:'chrome',headless:true});
 const page=await browser.newPage({viewport:{width:1440,height:1050},colorScheme:'light',acceptDownloads:true});
 const errors=[];page.on('pageerror',e=>errors.push(e.message));
 const priorFile=path.join(out,'ejecuciones-ui.json');
 const previous=fs.existsSync(priorFile)?JSON.parse(fs.readFileSync(priorFile,'utf8')).runs:[];
 const runs=[];
 await page.goto('http://localhost:8080/access',{waitUntil:'networkidle'});
 await page.getByLabel('Usuario',{exact:true}).fill(process.env.SOC_USER||'admin');
 await page.locator('input[name=password]').fill(process.env.SOC_PASSWORD||'Admin123!');
 await page.getByRole('button',{name:'Entrar al SOC',exact:true}).click();await page.waitForURL('**/access');
 await page.getByRole('button',{name:'Modelos',exact:true}).click();
 await page.getByRole('heading',{name:'Configurar una ejecución',exact:true}).waitFor();
 await page.getByRole('combobox',{name:/^Origen/}).selectOption('demo');
 const save=()=>fs.writeFileSync(path.join(out,'ejecuciones-ui.json'),JSON.stringify({at:new Date().toISOString(),origin:'Demostración sintética',runs,errors},null,2));
 for(const algorithm of ['logistic','tree','forest']){
  const prior=previous.find(r=>r.configuration.algorithm===algorithm&&r.status==='completed'&&r.result?.evaluation_stage==='validation');
  if(prior){runs.push(prior);console.log(`REUTILIZAR QA ${algorithm} #${prior.id}`);continue;}
  await page.getByRole('combobox',{name:/^Modelo/}).selectOption(algorithm);
  const start=page.getByRole('button',{name:'Entrenar modelo',exact:true});await expect(start).toBeEnabled({timeout:20000});
  const enqueued=page.waitForResponse(r=>r.url().endsWith('/api/v1/access/models/runs')&&r.request().method()==='POST');
  await start.click();const response=await enqueued;const queued=await response.json();assert.equal(response.status(),202,JSON.stringify(queued));
  console.log(`INICIO ${algorithm} #${queued.id}`);
  const completed=page.waitForResponse(async r=>{
   if(!r.url().endsWith(`/api/v1/access/models/runs/${queued.id}`)||r.request().method()!=='GET')return false;
   const data=await r.json();return data.status==='completed'||data.status==='failed';
  },{timeout:900000});
  if(algorithm==='forest'){
   const authorization=await response.request().headerValue('authorization');
   const duplicate=await page.request.post('http://localhost:8080/api/v1/access/models/runs',{headers:{Authorization:authorization},data:queued.configuration});
   const detail=await duplicate.json();assert.equal(duplicate.status(),409,JSON.stringify(detail));
   fs.writeFileSync(path.join(out,'proteccion-duplicacion.json'),JSON.stringify({status:duplicate.status(),detail},null,2));
   console.log('OK: segundo entrenamiento concurrente rechazado con HTTP 409');
  }
  const final=await (await completed).json();runs.push(final);save();
  assert.equal(final.status,'completed',final.error||'Entrenamiento no completado');
  assert.equal(final.result.evaluation_stage,'validation');assert.equal(final.result.final_evaluation,null);
  assert.equal(final.result.artifact_verification.json_roundtrip,true);
  console.log(`OK ${algorithm} #${final.id}: ${final.progress.completed} ensayos, ${final.result.budget.duration_seconds.toFixed(3)} s, prueba reservada`);
  await page.locator('[aria-labelledby=optuna-title]').screenshot({path:path.join(out,`optuna-${algorithm}-run-${final.id}.png`)});
  await page.getByRole('button',{name:'Usar ejemplo',exact:true}).click();
  const predicting=page.waitForResponse(r=>r.url().endsWith(`/api/v1/access/models/runs/${final.id}/predict`)&&r.request().method()==='POST');
  await page.getByRole('button',{name:'Evaluar con modelo',exact:true}).click();
  const inferred=await predicting;const prediction=await inferred.json();assert.equal(inferred.status(),200,JSON.stringify(prediction));assert(prediction.probability>=0&&prediction.probability<=1);
  fs.writeFileSync(path.join(out,`inferencia-${algorithm}-run-${final.id}.json`),JSON.stringify(prediction,null,2));
  console.log(`OK inferencia guardada ${algorithm} #${final.id}: ${prediction.probability}`);
 }
 assert.equal(new Set(runs.map(r=>r.result.dataset_sha256)).size,1);
 const finalSection=page.locator('section[aria-labelledby=final-title]');
 for(let i=0;i<runs.length;i++)await finalSection.getByRole('combobox').nth(i).selectOption(String(runs[i].id));
 await finalSection.getByRole('button',{name:'Abrir prueba final y comparar M1–M3',exact:true}).click();
 const opened=page.waitForResponse(r=>r.url().endsWith('/api/v1/access/models/compare-final')&&r.request().method()==='POST');
 await page.getByRole('button',{name:'Confirmar y evaluar',exact:true}).click();const response=await opened;const comparison=await response.json();
 assert.equal(response.status(),200,JSON.stringify(comparison));assert.equal(comparison.models.length,3);assert.equal(comparison.test.events,180);
 const comparisonFile=path.join(out,'comparacion-final.json');
 if(fs.existsSync(comparisonFile)){
  const priorComparison=JSON.parse(fs.readFileSync(comparisonFile,'utf8'));
  assert.equal(comparison.opened_at,priorComparison.opened_at,'La reapertura debe ser idempotente.');
  assert.deepEqual(comparison.models,priorComparison.models);
  fs.writeFileSync(path.join(out,'idempotencia-final.json'),JSON.stringify({status:200,comparison_run_ids:comparison.comparison_run_ids,opened_at:comparison.opened_at,identical_metrics:true},null,2));
 }
 fs.writeFileSync(comparisonFile,JSON.stringify(comparison,null,2));
 await finalSection.getByRole('button',{name:'Exportar tabla CSV',exact:true}).waitFor();
 for(const [label,filename] of [['Exportar tabla CSV',`comparacion-final-demo-runs-${comparison.comparison_run_ids.join('-')}.csv`],['Exportar figura SVG',`prueba-final-demo-runs-${comparison.comparison_run_ids.join('-')}.svg`]]){
  const waiting=page.waitForEvent('download');await finalSection.getByRole('button',{name:label,exact:true}).click();await (await waiting).saveAs(path.join(out,filename));
 }
 for(const theme of ['Claro','Oscuro']){
  await page.getByRole('button',{name:theme,exact:true}).click();
  // La captura de un elemento largo no debe incluir la barra sticky del layout.
  const captureStyle=await page.addStyleTag({content:'header.sticky { visibility: hidden !important; }'});
  await finalSection.screenshot({path:path.join(out,`comparacion-final-${theme.toLowerCase()}.png`)});
  await captureStyle.evaluate(element=>element.remove());
 }
 save();await browser.close();assert.equal(errors.length,0,JSON.stringify(errors));console.log('OK: entrenamiento, consulta y comparación final desde interfaz real.');
})().catch(e=>{console.error(e);process.exit(1)});
