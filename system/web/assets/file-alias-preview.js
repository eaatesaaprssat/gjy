const panel = document.getElementById('addAliasPanel');
const toggle = document.getElementById('addAliasToggle');
const type = document.getElementById('addType');
const status = document.getElementById('addAliasStatus');
const results = document.getElementById('addAliasResults');
const fileInputs = ['addAssetInput', 'addFileInput', 'addZipInput'].map(id => document.getElementById(id));
let enabled = false;
let revision = 0;
let changeCase;
const generatedConfigs = new Map();
document.getElementById('addForm').addEventListener('formdata', event => {
    if (!enabled || type.value !== '2' || !generatedConfigs.size) return;
    const files = event.formData.getAll('codeFiles');
    event.formData.delete('codeFiles');
    for (const file of files) {
        const key = file.webkitRelativePath || file.name;
        event.formData.append('codeFiles', generatedConfigs.get(key) || file, key);
    }
});
document.getElementById('addForm').addEventListener('submit', event => {
    if (enabled && type.value === '2' && results.getAttribute('aria-busy') === 'true') {
        event.preventDefault();
        status.textContent = '正在生成别名，完成后请提交。';
    }
});

function generateNameAliases(name, converters) {
    const formats = ['camelCase', 'pascalCase', 'snakeCase', 'kebabCase', 'constantCase'];
    const variants = formats.map(format => converters[format](name, { locale: false }));
    return [...new Set(variants.filter(Boolean))].filter(variant => variant !== name);
}

function appendMessage(text) {
    const message = document.createElement('p');
    message.className = 'file-alias-error';
    message.textContent = text;
    results.append(message);
}

function renderItem(file, item, index) {
    const aliases = item.aliases;
    const article = document.createElement('article');
    article.className = 'file-alias-item';
    const title = document.createElement('h6');
    title.textContent = item.name;
    const origin = document.createElement('p');
    origin.className = 'file-alias-origin';
    origin.textContent = file.name + ' · 第 ' + (index + 1) + ' 项 · ' + aliases.length + ' 个别名（含自定义别名）';
    const tags = document.createElement('div');
    tags.className = 'file-alias-tags';
    for (const alias of aliases) {
        const tag = document.createElement('span');
        tag.className = 'file-alias-tag';
        tag.textContent = alias;
        tags.append(tag);
    }
    if (!aliases.length) tags.textContent = '当前名称没有可生成的其他命名风格。';
    article.append(title, origin, tags);
    return article;
}

async function refreshPreview() {
    const current = ++revision;
    generatedConfigs.clear();
    results.replaceChildren();
    results.hidden = true;
    results.setAttribute('aria-busy', 'false');
    panel.hidden = type.value !== '2';
    if (panel.hidden || !enabled) {
        status.textContent = '需要时点击“启用别名生成”，预览不同命名风格。';
        return;
    }
    const files = fileInputs.flatMap(input => [...input.files]);
    const jsonFiles = files.filter(file => file.name.toLowerCase().endsWith('.json'));
    if (!jsonFiles.length) {
        status.textContent = '已启用。请选择 JSON 数据清单，或选择包含 JSON 清单的文件夹。ZIP 请先解压后选择清单预览。';
        return;
    }
    status.textContent = '正在读取配置并生成别名…';
    results.setAttribute('aria-busy', 'true');
    let count = 0;
    let failures = 0;
    try {
        changeCase = await import('./vendor/change-case/index.js');
        for (const file of jsonFiles) {
            if (current !== revision) return;
            try {
                const text = await file.text();
                if (current !== revision) return;
                let items;
                try {
                    items = JSON.parse(text.replace(/^\uFEFF/, ''));
                } catch {
                    throw new Error('JSON 格式有误，请检查逗号、引号和括号。');
                }
                if (!Array.isArray(items)) throw new Error('数据清单顶层应为数组，格式示例见“使用说明”。');
                const entries = [];
                const transformed = [...items];
                for (const [index, item] of items.entries()) {
                    if (item?.kind !== 'data') continue;
                    if (typeof item.name !== 'string' || !item.name.trim()) throw new Error('第 ' + (index + 1) + ' 项 data 数据需要填写非空 name。');
                    if (item.aliases !== undefined && (!Array.isArray(item.aliases) || item.aliases.some(alias => typeof alias !== 'string' || !alias.trim()))) {
                        throw new Error('第 ' + (index + 1) + ' 项 aliases 应为非空字符串组成的数组。');
                    }
                    const generated = generateNameAliases(item.name, changeCase);
                    const aliases = [...new Set([...(item.aliases || []), ...generated])].filter(alias => alias !== item.name);
                    transformed[index] = {...item, aliases};
                    entries.push(renderItem(file, transformed[index], index));
                }
                results.append(...entries);
                if (entries.length) {
                    const details = document.createElement('details');
                    details.className = 'file-alias-json';
                    const summary = document.createElement('summary');
                    summary.textContent = '查看生成后的配置 JSON · ' + file.name;
                    const code = document.createElement('pre');
                    code.textContent = JSON.stringify(transformed, null, 2);
                    details.append(summary, code);
                    generatedConfigs.set(file.webkitRelativePath || file.name, new Blob([code.textContent], {type:"application/json"}));
                    results.append(details);
                }
                count += entries.length;
            } catch (error) {
                failures++;
                appendMessage(file.name + ' — ' + error.message);
            }
        }
        if (current !== revision) return;
        status.textContent = '已为 ' + count + ' 项 data 数据生成 name 的别名，并合并到 aliases 预览中。' +
            (failures ? '有 ' + failures + ' 份配置需要检查，详见下方提示。' : '') +
            (!count && !failures ? '清单中没有 kind 为 data 的数据。' : '');
        results.hidden = !results.childElementCount;
    } catch {
        if (current !== revision) return;
        status.textContent = '别名生成组件加载失败，请刷新页面后重试。';
    } finally {
        if (current === revision) results.setAttribute('aria-busy', 'false');
    }
}

toggle.addEventListener('click', () => {
    enabled = !enabled;
    toggle.setAttribute('aria-pressed', String(enabled));
    toggle.textContent = enabled ? '关闭别名生成' : '启用别名生成';
    toggle.classList.toggle('btn-primary', enabled);
    toggle.classList.toggle('btn-outline-primary', !enabled);
    refreshPreview();
});
type.addEventListener('change', refreshPreview);
fileInputs.forEach(input => input.addEventListener('change', refreshPreview));
document.getElementById('addUploadBox').addEventListener('uploadselectionchange', refreshPreview);
document.getElementById('switchToZip').addEventListener('click', refreshPreview);
refreshPreview();
