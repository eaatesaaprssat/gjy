// Shared upload modes for the add and edit dialogs.
const configExtensions = new Set(['json']);
const excludedUploadDirectories = new Set(['.git', '.idea', '.vscode', 'target', 'build', 'out', 'dist',
    'node_modules', '__pycache__', '.venv', 'venv', 'site-packages', '.crypto-sast-reports']);

const sourceExtensions = new Set(["sql","java","py","c","cc","cpp","cxx","h","hpp","hxx"]);
function isRecognized(file, extensions) {
    const path = (file.webkitRelativePath || file.name).replaceAll('\\', '/').toLowerCase();
    const parts = path.split('/');
    const name = parts.at(-1);
    return !parts.slice(0, -1).some(part => excludedUploadDirectories.has(part)) &&
        name.includes('.') && extensions.has(name.split('.').pop());
}

function createUploadControl(prefix) {
    const get = suffix => document.getElementById(prefix + suffix);
    const type = get('Type');
    const form = type.closest('form');
    const fileLimit = Number(form.dataset.fileLimit);
    const box = get('UploadBox');
    const inputs = {folder: get('FileInput'), zip: get('ZipInput'), file: get('AssetInput')};
    const zipSwitch = document.getElementById(prefix === 'add' ? 'switchToZip' : 'switchToZipEdit');
    let mode = type.value === '2' ? 'file' : 'folder';
    let dropRevision = 0;
    const isConfig = () => type.value === '2';

    let selectionRevision = 0;
    async function showSelection() {
        const current = ++selectionRevision;
        get('FileName').classList.remove('text-danger');
        const selected = Object.values(inputs).find(input => input.files.length);
        if (!selected) { get('FileName').textContent = ''; return; }
        if (selected === inputs.zip) {
            get('FileName').textContent = '已选择ZIP文件：' + selected.files[0].name +
                (isConfig() ? '（仅识别并统计配置文件）' : '（解压后统计源码和 SQL 文件）');
            return;
        }
        const files = [...selected.files];
        const candidates = files.filter(file => isRecognized(file, isConfig() ? configExtensions : sourceExtensions));
        if (!isConfig()) {
            get('FileName').textContent = '已识别 ' + candidates.length + ' 个检测文件';
            return;
        }
        get('FileName').textContent = '正在校验 JSON 数据清单…';
        let count = 0;
        for (const file of candidates) {
            if (current !== selectionRevision) return;
            try {
                const entries = JSON.parse((await file.text()).replace(/^\uFEFF/, ''));
                const validText = value => typeof value === 'string' && value.trim().length > 0;
                if (Array.isArray(entries) && entries.every(item => item && ['data','file','database'].includes(item.kind)
                    && validText(item.name) && (item.aliases === undefined ||
                        (Array.isArray(item.aliases) && item.aliases.every(validText))))) count++;
            } catch { /* The server also validates the persisted files. */ }
        }
        if (current !== selectionRevision) return;
        get('FileName').textContent = count === 1 ? '已识别 1 份有效 JSON 数据清单' :
            '识别到 ' + count + ' 份有效 JSON 数据清单，请选择唯一一份。';
        get('FileName').classList.toggle('text-danger', count !== 1);
    }

    function render() {
        Object.entries(inputs).forEach(([key, input]) => { input.disabled = key !== mode; });
        const labels = {folder: '文件夹', zip: 'ZIP压缩包', file: isConfig() ? 'JSON 数据清单' : '源码或 SQL 文件'};
        box.querySelector('p').textContent = '点击或拖拽' + labels[mode] + '到此处上传';
        box.querySelector('i').className = 'bi ' + (mode === 'folder' ? 'bi-folder' : 'bi-file-earmark') + ' fs-2';
        zipSwitch.textContent = mode === 'zip' ? '切换为上传文件夹' : '切换为上传ZIP压缩包';
        get('SwitchFile').textContent = isConfig() ? '切换为上传 JSON 清单' : '切换为上传单个检测文件';
        get('SwitchFile').hidden = mode === 'file';
        get('SwitchFolder').hidden = mode !== 'file';
        showSelection();
    }

    function clear() {
        dropRevision++;
        Object.values(inputs).forEach(input => { input.value = ''; });
        get('FileName').textContent = '';
        box.dispatchEvent(new Event('uploadselectionchange'));
    }

    function setMode(next) { clear(); mode = next; render(); }
    function updateType() {
        const descriptions = {
            '1': '业务系统：支持 Java、C/C++、Python 源码及 SQL 初始化文件。',
            '2': '配置文件：仅识别符合下方数据清单格式的 JSON。文件夹或 ZIP 中应包含唯一一份有效清单。'
        };
        get('TypeHint').textContent = descriptions[type.value] || '请选择系统类型。';
        inputs.file.accept = isConfig() ? [...configExtensions].map(ext => '.' + ext).join(',') : '.sql,.java,.py,.c,.cc,.cpp,.cxx,.h,.hpp,.hxx';
        mode = isConfig() ? 'file' : 'folder';
        render();
    }

    type.addEventListener('change', () => { clear(); updateType(); });
    zipSwitch.addEventListener('click', () => setMode(mode === 'zip' ? 'folder' : 'zip'));
    get('SwitchFile').addEventListener('click', () => setMode('file'));
    get('SwitchFolder').addEventListener('click', () => setMode('folder'));
    Object.entries(inputs).forEach(([key, input]) => {
        input.addEventListener('click', event => event.stopPropagation());
        input.addEventListener('change', () => {
            if (fileLimit >= 0 && input.files.length > fileLimit) {
                const count = input.files.length;
                setMode('zip');
                get('FileName').classList.add('text-danger');
                get('FileName').textContent = '已选择 ' + count + ' 个文件，超过本次上限 ' + fileLimit + ' 个。已切换为 ZIP 上传，请将文件夹压缩后选择 ZIP 文件。';
                return;
            }
            dropRevision++;
            Object.values(inputs).filter(other => other !== input).forEach(other => { other.value = ''; });
            mode = key;
            render();
        });
    });
    box.addEventListener('click', () => inputs[mode].click());
    box.addEventListener('dragover', event => { event.preventDefault(); box.classList.add('active'); });
    box.addEventListener('dragleave', () => box.classList.remove('active'));
    box.addEventListener('drop', async event => {
        event.preventDefault();
        box.classList.remove('active');
        const entries = [...event.dataTransfer.items].map(item => item.webkitGetAsEntry?.()).filter(Boolean);
        const fallback = [...event.dataTransfer.files];
        const revision = ++dropRevision;
        try {
            const files = entries.length ? (await Promise.all(entries.map(readDroppedEntry))).flat() : fallback;
            if (!files.length || revision !== dropRevision) return;
            const target = files.length === 1 && files[0].name.toLowerCase().endsWith('.zip') ? 'zip' :
                entries.some(entry => entry.isDirectory) ? 'folder' : 'file';
            const transfer = new DataTransfer();
            files.forEach(file => transfer.items.add(file));
            inputs[target].files = transfer.files;
            inputs[target].dispatchEvent(new Event('change', {bubbles: true}));
        } catch {
            if (revision === dropRevision) get('FileName').textContent = '读取拖拽文件失败，请点击上传区域重新选择。';
        }
    });
    updateType();
    return {reset() { clear(); updateType(); }};
}

async function readDroppedEntry(entry, parent = '') {
    const path = parent + entry.name;
    if (entry.isFile) {
        const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
        return [new File([file], path, {type: file.type, lastModified: file.lastModified})];
    }
    const reader = entry.createReader();
    const children = [];
    for (;;) {
        const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
        if (!batch.length) break;
        children.push(...batch);
    }
    return (await Promise.all(children.map(child => readDroppedEntry(child, path + '/')))).flat();
}

const uploadControls = {add: createUploadControl('add'), edit: createUploadControl('edit')};
function editData(id, name, type, access) {
    document.getElementById('editId').value = id;
    document.getElementById('editName').value = name;
    document.getElementById('editType').value = type;
    document.getElementById('editOldAccess').value = access;
    uploadControls.edit.reset();
    document.getElementById('editName').setCustomValidity('');
    document.getElementById('editName').classList.remove('is-invalid');
    new bootstrap.Modal(document.getElementById('editModal')).show();
}

for (const prefix of ['add', 'edit']) {
    const form = document.getElementById(prefix + 'Form');
    const name = document.getElementById(prefix + 'Name');
    const type = document.getElementById(prefix + 'Type');
    const feedback = document.getElementById(prefix + 'NameFeedback');
    let revision = 0;
    let timer;
    async function validateName() {
        const current = ++revision;
        const params = new URLSearchParams({name: name.value.trim(), type: type.value || '1'});
        if (prefix === 'edit') params.set('id', document.getElementById('editId').value);
        if (!name.value.trim()) return true;
        try {
            const response = await fetch(form.action.replace(/\/(add|update)$/, '/api/name-exists') + '?' + params);
            if (!response.ok) throw new Error('Name check failed');
            const result = await response.json();
            if (current !== revision) return false;
            const message = result.exists ? '该系统名称已存在，请使用其他名称' : '';
            name.setCustomValidity(message);
            name.classList.toggle('is-invalid', result.exists);
            feedback.textContent = message;
            return !result.exists;
        } catch {
            // The server repeats name validation when saving.
            return true;
        }
    }
    function schedule() {
        revision++;
        name.setCustomValidity('');
        name.classList.remove('is-invalid');
        clearTimeout(timer);
        timer = setTimeout(validateName, 300);
    }
    name.addEventListener('input', schedule);
    name.addEventListener('blur', validateName);
    type.addEventListener('change', schedule);
    form.addEventListener('submit', async event => {
        if (form.dataset.nameChecked === 'true') { delete form.dataset.nameChecked; return; }
        event.preventDefault();
        const submitter = event.submitter;
        if (!await validateName()) { name.reportValidity(); return; }
        form.dataset.nameChecked = 'true';
        form.requestSubmit(submitter);
    });
}
