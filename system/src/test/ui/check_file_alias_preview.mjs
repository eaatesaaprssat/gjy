import { chromium } from 'file:///C:/Users/郭俊义/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright/index.mjs';
import fs from 'node:fs/promises';
import assert from 'node:assert/strict';

// Exercise the actual upload form and browser modules without a database dependency.
const root = process.cwd().replaceAll('\\', '/');
const jsp = await fs.readFile(root + '/system/web/WEB-INF/view/bizSystem.jsp', 'utf8');
const html = jsp.replace(/<%@[^]*?%>/g, '').replace(/<c:forEach[^]*?<\/c:forEach>/g, '')
    .replace(/<c:if[^]*?<\/c:if>/g, '').replace(/<c:set[^>]*\/>/g, '').replaceAll('${pageContext.request.contextPath}', '');
const fixture = JSON.stringify([
    {name:'idCardNumber', kind:'data', aliases:['certNo', 'id_card_number']},
    {name:'HTTPServerLog', kind:'data'},
    {name:'customer.record', kind:'data'},
    {name:'customer_record.json', kind:'data'},
    {name:'<img src=x onerror=alert(1)>', kind:'data'},
    {name:'customer-records.csv', kind:'file', aliases:['manual.csv']},
    {name:'customer_db', kind:'database'}
]);
const folder = await fs.mkdtemp(root + '/.analysis-work/config-upload-');
for (const name of ['catalog.json', 'App.java', 'readme.txt', 'photo.png']) {
    await fs.writeFile(folder + '/' + name, name.endsWith('.json') ? fixture : 'sample');
}
const browser = await chromium.launch({channel:'msedge', headless:true});
try {
    const page = await browser.newPage();
    const errors = [];
    let submitted;
    page.on('pageerror', error => errors.push(error.message));
    await page.route('http://alias.local/**', async route => {
        const request = route.request();
        const path = new URL(request.url()).pathname;
        if (request.method() === 'POST') {
            submitted = request.postDataBuffer().toString('utf8');
            return route.fulfill({contentType:'text/html', body:'Upload received'});
        }
        if (path.startsWith('/assets/')) {
            return route.fulfill({contentType:path.endsWith('.css') ? 'text/css' : 'text/javascript', body:await fs.readFile(root + '/system/web' + path, 'utf8')});
        }
        return route.fulfill({contentType:'text/html', body:html});
    });
    const upload = async (text, name='catalog.json') => page.setInputFiles('#addAssetInput', {name, mimeType:'application/json', buffer:Buffer.from(text)});
    const waitCount = async count => page.waitForFunction(count => document.querySelectorAll('.file-alias-item').length === count, count);
    for (const width of [1440, 390]) {
        await page.setViewportSize({width, height:1000});
        await page.goto('http://alias.local/bizSystem', {waitUntil:'networkidle'});
        await page.waitForFunction(() => !!window.bootstrap);
        await page.locator('[data-bs-target="#addModal"]').click();
        await page.waitForFunction(() => !bootstrap.Modal.getInstance(document.querySelector('#addModal'))._isTransitioning);
        await page.selectOption('#addType', '1');
        assert.equal(await page.locator('#addAliasPanel').isVisible(), false);
        await page.selectOption('#addType', '2');
        await page.locator('#addAliasPanel').waitFor({state:'visible'});
        assert((await page.locator('#addUploadBox p').textContent()).includes('支持单个 JSON'));
        const chooserPromise = page.waitForEvent('filechooser');
        await page.locator('#addUploadBox').click();
        const chooser = await chooserPromise;
        assert.equal(await chooser.element().getAttribute('id'), 'addAssetInput');
        assert((await chooser.element().getAttribute('accept')).includes('.json'));
        await chooser.setFiles({name:'catalog.json', mimeType:'application/json', buffer:Buffer.from(fixture)});
        assert.equal(await page.locator('#addFileName').textContent(), '已识别 1 个配置文件');
        await page.locator('#addSwitchFolder').click();
        await page.setInputFiles('#addFileInput', folder);
        assert.equal(await page.locator('#addFileName').textContent(), '已识别 1 个配置文件，忽略 3 个其他文件');
        await page.locator('#switchToZip').click();
        assert((await page.locator('#addUploadBox p').textContent()).includes('ZIP'));
        assert.equal(await page.locator('#addFileInput').evaluate(input => input.files.length), 0);
        await page.locator('#addSwitchFile').click();
        await page.locator('#addUploadBox').evaluate(box => {
            const dataTransfer = new DataTransfer();
            dataTransfer.items.add(new File(['[]'], 'dropped.json', {type:'application/json'}));
            box.dispatchEvent(new DragEvent('drop', {dataTransfer, bubbles:true, cancelable:true}));
        });
        await page.waitForFunction(() => document.querySelector('#addFileName').textContent === '已识别 1 个配置文件');
        await upload(fixture);
        assert.equal(await page.locator('#addAliasToggle').getAttribute('aria-pressed'), 'false');
        assert.equal(await page.locator('.file-alias-item').count(), 0);
        await page.locator('#addAliasToggle').click();
        await waitCount(5);
        const aliases = await page.locator('.file-alias-item').first().locator('.file-alias-tag').allTextContents();
        assert.deepEqual(aliases, ['certNo','id_card_number','IdCardNumber','id-card-number','ID_CARD_NUMBER']);
        assert((await page.locator('.file-alias-item').nth(1).locator('.file-alias-tag').allTextContents()).includes('httpServerLog'));
        assert((await page.locator('.file-alias-item').nth(2).locator('.file-alias-tag').allTextContents()).includes('customerRecord'));
        assert((await page.locator('.file-alias-item').nth(3).locator('.file-alias-tag').allTextContents()).includes('customerRecordJson'));
        const transformed = JSON.parse(await page.locator('.file-alias-json pre').textContent());
        const original = JSON.parse(fixture);
        assert.deepEqual(transformed[0].aliases, aliases);
        assert.deepEqual(transformed.map(item => item.name), original.map(item => item.name));
        assert.deepEqual(transformed[5], original[5]);
        assert.deepEqual(transformed[6], original[6]);
        assert.equal(await page.locator('#addAliasResults img').count(), 0);
        assert.equal(await page.locator('#addAssetInput').evaluate(async input => input.files[0].text()), fixture);
        await page.locator('#addAliasResults').scrollIntoViewIfNeeded();
        assert(await page.locator('#addAliasResults').evaluate(element => element.scrollWidth <= element.clientWidth + 1));
        await page.screenshot({path:root + '/.analysis-work/alias-preview-' + width + '.png'});
        await upload('{invalid');
        await page.waitForFunction(() => document.querySelector('.file-alias-error')?.textContent.includes('JSON 格式有误'));
        assert.equal(await page.locator('.file-alias-item').count(), 0);
        await upload('[{"kind":"data"}]');
        await page.waitForFunction(() => document.querySelector('.file-alias-error')?.textContent.includes('非空 name'));
        await upload('[{"kind":"data","name":"testName","aliases":42}]');
        await page.waitForFunction(() => document.querySelector('.file-alias-error')?.textContent.includes('aliases'));
        await upload('[{"kind":"file","name":"customer_record.json"},{"kind":"database","name":"customer_db"}]');
        await page.waitForFunction(() => document.querySelector('#addAliasStatus').textContent.includes('没有 kind 为 data'));
        await page.setInputFiles('#addAssetInput', [
            {name:'invalid.json', mimeType:'application/json', buffer:Buffer.from('{invalid')},
            {name:'valid.json', mimeType:'application/json', buffer:Buffer.from(fixture)}
        ]);
        await waitCount(5);
        assert.equal(await page.locator('.file-alias-error').count(), 1);
        await page.evaluate(() => {
            const readText = File.prototype.text;
            File.prototype.text = async function () {
                if (this.name === 'slow.json') await new Promise(resolve => setTimeout(resolve, 300));
                return readText.call(this);
            };
        });
        await upload('[{"name":"oldName","kind":"data"}]', 'slow.json');
        await upload('[{"name":"newName","kind":"data"}]', 'latest.json');
        await waitCount(1);
        await page.waitForTimeout(400);
        assert.equal(await page.locator('.file-alias-item h6').innerText(), 'newName');
        await page.setInputFiles('#addAssetInput', []);
        await page.waitForFunction(() => document.querySelector('#addAliasStatus').textContent.includes('请选择 JSON'));
        await upload(fixture);
        await waitCount(5);
        await page.locator('#addAliasToggle').click();
        assert.equal(await page.locator('.file-alias-item').count(), 0);
        await page.locator('#addAliasToggle').click();
        await waitCount(5);
        await page.selectOption('#addType', '1');
        assert.equal(await page.locator('#addAliasPanel').isVisible(), false);
        await page.selectOption('#addType', '2');
        await waitCount(5);
        await page.locator('#addForm input[name="systemName"]').fill('Alias preview test');
        await Promise.all([
            page.waitForResponse(response => response.url().endsWith('/bizSystem/add') && response.request().method() === 'POST'),
            page.locator('#addForm button[type="submit"]').click()
        ]);
        assert(submitted.includes(JSON.stringify(transformed, null, 2)));
        assert.equal(errors.length, 0, errors.join('\n'));
        console.log('PASS ' + width + ' data-only name conversion, JSON preview, other kinds preserved, custom aliases, validation, toggle and upload');
    }
    await page.goto('http://alias.local/bizSystem', {waitUntil:'networkidle'});
    await page.evaluate(() => editData(8, '配置文件测试', 2, 1));
    await page.waitForFunction(() => !bootstrap.Modal.getInstance(document.querySelector('#editModal'))._isTransitioning);
    const editChooserPromise = page.waitForEvent('filechooser');
    await page.locator('#editUploadBox').click();
    const editChooser = await editChooserPromise;
    assert.equal(await editChooser.element().getAttribute('id'), 'editAssetInput');
    await editChooser.setFiles({name:'catalog.json', mimeType:'application/json', buffer:Buffer.from(fixture)});
    assert.equal(await page.locator('#editFileName').textContent(), '已识别 1 个配置文件');
    await page.locator('#editSwitchFolder').click();
    await page.setInputFiles('#editFileInput', folder);
    assert.equal(await page.locator('#editFileName').textContent(), '已识别 1 个配置文件，忽略 3 个其他文件');
    await page.selectOption('#editType', '1');
    assert((await page.locator('#editUploadBox p').textContent()).includes('文件夹'));
    assert.equal(await page.locator('#editSwitchFile').isVisible(), false);
    console.log('PASS: add/edit direct JSON selection, mixed-folder counts, file/ZIP/folder switching and dropped JSON');
} finally {
    await browser.close();
}
