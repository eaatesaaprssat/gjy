import { chromium } from 'file:///C:/Users/郭俊义/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright/index.mjs';
import fs from 'node:fs/promises';
let html = await fs.readFile('system/web/WEB-INF/view/dashboard.jsp', 'utf8');
for (const part of ['header','sidebar']) {
    html=html.replace(`<%@ include file="shared/${part}.jspf" %>`,await fs.readFile(`system/web/WEB-INF/view/shared/${part}.jspf`,'utf8'));
}
const css = await fs.readFile('system/web/assets/dashboard.css', 'utf8');
const layoutCss = await fs.readFile('system/web/assets/app-layout.css','utf8');
const distribution = JSON.stringify([{name:'高危风险',value:144},{name:'中危风险',value:70},{name:'低危风险',value:219}]);
html = html.replace(/<%[\s\S]*?%>/g, '')
    .replace(/<c:forEach[\s\S]*?<\/c:forEach>/g, Array.from({length:12}, (_,i) => `<tr><td class="text-dark fw-medium">${i % 2 ? '客户业务系统' : '数据交换平台'}</td><td><span class="badge badge-high">高危</span></td><td class="text-secondary text-truncate" style="max-width:220px">发现固定密钥和不安全的加密模式，需进一步处置</td><td>2026-11-27 19:30</td></tr>`).join(''))
    .replace(/<c:if[\s\S]*?<\/c:if>/g, '')
    .replace(/<fmt:formatDate[^>]*\/>/g, '2026年11月27日')
    .replace(/\$\{riskDistributionStr\}/g, distribution)
    .replace(/\$\{stat.systemTotal\}/g, '6')
    .replace(/\$\{stat.highRiskTotal\}/g, '144')
    .replace(/\$\{stat.taskTotal\}/g, '3')
    .replace(/\$\{stat.complianceRate\}/g, '67%')
    .replace(/\$\{loginUser.realName\}/g, '业务负责人')
    .replace(/\$\{pageContext.request.contextPath\}/g, '')
    .replace(/<link[^>]*dashboard\.css[^>]*>/, `<style>${css}</style>`)
    .replace(/<link[^>]*app-layout\.css[^>]*>/, `<style>${layoutCss}</style>`);
await fs.mkdir('reports/ui-preview', {recursive:true});
const browser = await chromium.launch({channel:'msedge', headless:true});
try {
    for (const [name,width,height] of [['wide',2560,1440],['desktop',1440,1000],['tablet',1024,1000],['mobile',390,844]]) {
        const page = await browser.newPage({viewport:{width,height}});
        const errors = [];
        page.on('pageerror', error => errors.push(error.message));
        await page.setContent(html, {waitUntil:'networkidle', timeout:90000});
        const layout = await page.evaluate(() => {
            const bounds = selector => { const r=document.querySelector(selector).getBoundingClientRect(); return {x:r.x,y:r.y,right:r.right,bottom:r.bottom,width:r.width}; };
            return {overflow:document.documentElement.scrollWidth>innerWidth,nav:bounds('.app-sidebar'),main:bounds('.dashboard-main'),stats:bounds('.dashboard-stats'),cards:document.querySelectorAll('.stat-card').length,links:[...document.querySelectorAll('.sidebar-menu a')].map(a=>a.getAttribute('href')),chart:document.querySelectorAll('#pieChart canvas').length,table:document.querySelector('.alert-table-scroll').scrollHeight>document.querySelector('.alert-table-scroll').clientHeight};
        });
        if(layout.overflow || layout.cards!==4 || layout.links.length!==8 || !layout.chart || !layout.table) throw Error(name+': '+JSON.stringify(layout));
        if(width>900 && (layout.main.x<=layout.nav.x || Math.abs(layout.main.y-layout.nav.y)>2)) throw Error(name+': navigation and content must share a row');
        if(width<=900 && layout.main.y<layout.nav.bottom) throw Error('mobile navigation overlaps content');
        await page.setViewportSize({width:Math.max(360,width-100),height});
        await page.waitForTimeout(200);
        const chartFits=await page.evaluate(()=>{const host=document.querySelector('#pieChart');return Math.abs(echarts.getInstanceByDom(host).getWidth()-host.clientWidth)<2;});
        if(!chartFits || errors.length) throw Error(name+': resize/errors '+errors.join(','));
        await page.setViewportSize({width,height});
        await page.waitForTimeout(200);
        await page.screenshot({path:`reports/ui-preview/dashboard-${name}.png`,fullPage:true});
        await page.close();
        console.log('PASS '+name+': layout, navigation, statistics, chart resize, scrollable alerts');
    }
} finally { await browser.close(); }
