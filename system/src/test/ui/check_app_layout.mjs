import { chromium } from 'file:///C:/Users/郭俊义/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright/index.mjs';
import fs from 'node:fs/promises';
const browser=await chromium.launch({channel:'msedge',headless:true});
const routes=[['dashboard','dashboard'],['bizSystem','bizSystem'],['evalTask','evalTask'],['standardRule','standardRule'],['privacyCompliance','privacyCompliance'],['riskAlarm','riskAlarm'],['evalReport','evalReport'],['standardRule/module?code=GM','standardRule'],['standardRule/params','standardRule'],['evalReport/detail?taskId=7','evalReport']];
const base='http://localhost:8080';
const labels=['首页驾驶舱','业务系统管理','测评任务管理','标准规则库','隐私政策合规检测','风险告警处置','测评报告','系统设置'];
await fs.mkdir('reports/ui-preview',{recursive:true});
try {
    const context=await browser.newContext();
    const login=await context.request.post(base+'/login',{form:{roleType:'4',password:'123456'},maxRedirects:0});
    if(login.status()!==302)throw Error('Test login failed');
    let expectedMenu;
    for(const [width,height] of [[1440,1000],[1920,1080],[390,844]]) {
        const page=await context.newPage();
        await page.setViewportSize({width,height});
        let errors=[];
        page.on('pageerror',e=>errors.push(e.message));
        for(const [route,active] of routes) {
            errors=[];
            const response=await page.goto(base+'/'+route,{waitUntil:'networkidle',timeout:90000});
            if(response.status()!==200 || new URL(page.url()).pathname==='/login')throw Error('HTTP/login failure '+route);
            const state=await page.evaluate(()=>{
                const nav=document.querySelector('.app-sidebar'),main=document.querySelector('.app-main');
                if(!nav || !main)return {missingShell:true};
                const a=nav.getBoundingClientRect(),b=main.getBoundingClientRect();
                return {viewport:innerWidth,overflow:document.documentElement.scrollWidth>innerWidth,nav:{x:a.x,y:a.y,width:a.width,bottom:a.bottom},main:{x:b.x,y:b.y},menus:[...nav.querySelectorAll('a')].map(a=>[a.textContent.trim(),a.getAttribute('href')]),active:[...nav.querySelectorAll('a.active')].map(a=>a.getAttribute('href')),css:getComputedStyle(nav.querySelector('a')).fontSize};
            });
            if(state.missingShell || state.viewport!==width || state.overflow || state.menus.length!==8 || state.active.length!==1 || state.active[0]!=='/'+active)throw Error(route+' '+width+': '+JSON.stringify(state));
            if(JSON.stringify(state.menus.map(item=>item[0]))!==JSON.stringify(labels))throw Error('Menu labels/encoding '+route);
            if(!(await page.locator('.app-header .brand-title').innerText()).includes('数据安全与密码应用安全自动化测评系统'))throw Error('Header encoding');
            if(!expectedMenu)expectedMenu=state.menus;
            if(JSON.stringify(expectedMenu)!==JSON.stringify(state.menus))throw Error('Menu inconsistent '+route);
            if(width>900 && (state.nav.width<260 || Math.abs(state.nav.y-state.main.y)>2 || state.main.x<=state.nav.x))throw Error('Desktop columns '+route);
            if(width<=900 && state.main.y<state.nav.bottom)throw Error('Mobile overlap '+route);
            if(route==='bizSystem') {
                await page.locator('[data-bs-target="#addModal"]').click();
                await page.locator('#addModal').waitFor({state:'visible'});
                await page.selectOption('#addType','2');
                if(!(await page.locator('#addTypeHint').innerText()).includes('配置文件'))throw Error('Upload hints');
                await page.locator('#addModal .btn-close').click();
                await page.locator('#addModal').waitFor({state:'hidden'});
                await page.locator('button[onclick^="editData"]').first().click();
                await page.locator('#editModal').waitFor({state:'visible'});
                await page.locator('#editModal .btn-close').click();
                await page.locator('#editModal').waitFor({state:'hidden'});
            }
            if(route==='evalTask') {
                await page.locator('[data-bs-target="#addTaskModal"]').click();
                await page.locator('#addTaskModal').waitFor({state:'visible'});
                await page.locator('#addTaskModal .btn-close').click();
                await page.locator('#addTaskModal').waitFor({state:'hidden'});
            }
            if(route==='privacyCompliance') {
                await page.setInputFiles('#csvFile',{name:'layout-check.csv',mimeType:'text/csv',buffer:Buffer.from('text\nexample')});
                if(!(await page.locator('#fileName').innerText()).includes('layout-check.csv'))throw Error('CSV selection');
                await page.setInputFiles('#csvFile',[]);
            }
            if(route==='riskAlarm') {
                await page.locator('.btn-detail').first().click();
                await page.locator('#detailModal').waitFor({state:'visible'});
                if(!(await page.locator('#detailDesc').innerText()).trim())throw Error('Risk details missing');
                await page.locator('#detailModal .btn-close').click();
                await page.locator('#detailModal').waitFor({state:'hidden'});
                await page.locator('button[onclick^="openHandleModal"]').first().click();
                await page.locator('#handleModal').waitFor({state:'visible'});
                await page.locator('#handleModal .btn-close').click();
                await page.locator('#handleModal').waitFor({state:'hidden'});
            }
            if(route.startsWith('evalReport/detail')) {
                await page.emulateMedia({media:'print'});
                if(await page.locator('.app-sidebar').isVisible() || await page.locator('.app-header').isVisible())throw Error('Print navigation must be hidden');
                await page.emulateMedia({media:'screen'});
            }
            if(errors.length)throw Error(route+': '+errors.join(' | '));
            await page.waitForFunction(()=>!document.querySelector('.modal-backdrop'));
            if(width===1440 && !route.includes('?') && !route.includes('/'))await page.screenshot({path:`reports/ui-preview/${route}-unified.png`,fullPage:false});
            console.log('PASS '+width+' '+route);
        }
        // Exercise actual links so both formerly inconsistent pages retain Settings.
        for(const route of ['standardRule','privacyCompliance','bizSystem']) {
            await Promise.all([page.waitForURL(base+'/'+route,{waitUntil:'networkidle'}),page.locator(`.app-sidebar a[href="/${route}"]`).click()]);
            await page.waitForLoadState('networkidle');
            if(await page.locator('.app-sidebar a').count()!==8 || !(await page.locator('.app-sidebar').innerText()).includes('系统设置'))throw Error('Navigation lost '+route+' '+page.url()+' '+await page.title());
        }
        await page.close();
    }
} finally {await browser.close();}
