import { chromium } from 'file:///C:/Users/郭俊义/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright/index.mjs';
import fs from 'node:fs/promises';
await fs.mkdir('.workflow-test',{recursive:true});
const browser=await chromium.launch({channel:'msedge',headless:true});
try {
for(const name of ['login','register']) {
 let html=await fs.readFile(`system/web/WEB-INF/view/${name}.jsp`,'utf8');
 html=html.replace(/<%[\s\S]*?%>/g,'').replace(/<c:if[\s\S]*?<\/c:if>/g,'').replace(/<c:forEach[\s\S]*?<\/c:forEach>/g,'<option value="1">业务测评人员</option>').replace(/<link[^>]+>/g,'').replace(/<script[\s\S]*?<\/script>/g,'').replace(/\$\{[^}]+\}/g,'');
 const css=await fs.readFile('system/web/assets/auth.css','utf8');
 html=html.replace('</head>',`<style>.mb-3{margin-bottom:16px}.mb-4{margin-bottom:24px}.form-label{display:block}.form-control,.form-select{width:100%}.btn{color:white;cursor:pointer}h5{margin:0}a{color:#165dff} ${css}</style></head>`);
 for(const [label,width,height] of [['desktop',1440,1000],['mobile',390,844]]) {
  const page=await browser.newPage({viewport:{width,height}});
  await page.setContent(html);
  await page.addScriptTag({content:await fs.readFile('system/web/assets/auth.js','utf8')});
  if(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth))throw Error(name+' horizontal overflow');
  await page.getByRole('button',{name:'显示密码'}).click();
  if(await page.locator('input[name=password]').getAttribute('type')!=='text')throw Error('password toggle');
  await page.screenshot({path:`.workflow-test/${name}-${label}.png`,fullPage:true});
  await page.close();
 }
}
console.log('PASS: login/register desktop/mobile layout and password toggle');
let biz=await fs.readFile('system/web/WEB-INF/view/bizSystem.jsp','utf8');
biz=biz.replace(/<%[\s\S]*?%>/g,'').replace(/<link[^>]+>/g,'').replace(/<script[^>]+src=[^>]+>[\s\S]*?<\/script>/g,'').replace(/\$\{[^}]+\}/g,'');
const page=await browser.newPage();const errors=[];page.on('pageerror',error=>errors.push(error.message));
await page.setContent(biz);
await page.evaluate(()=>{window.bootstrap={Modal:class{show(){}}};});
for(const value of ['1','2','3']) {await page.selectOption('#addType',value);if(!(await page.locator('#addTypeHint').textContent()).includes({'1':'业务系统','2':'中间件','3':'存储平台'}[value]))throw Error('type hint');}
await page.evaluate(()=>editData(1,'存储测试',3,1));
if(!(await page.locator('#editTypeHint').textContent()).includes('存储平台'))throw Error('edit hint');
if(await page.locator('input[name=complianceLevel]').count())throw Error('compliance field retained');
await page.setInputFiles('#addAssetInput',{name:'sample.sqlite',mimeType:'application/octet-stream',buffer:Buffer.from('SQLite format 3')});
if(!(await page.locator('#addFileName').textContent()).includes('1 个文件'))throw Error('asset selection');
if(errors.length)throw Error(errors.join('\n'));
await page.close();console.log('PASS: business type hints, edit fill and standalone file selection');
}finally {await browser.close();}
