(() => {
    const form = document.getElementById('nameQueryForm');
    const table = document.getElementById('nameQueryTable');
    if (!form || !table) return;
    const input = form.querySelector('input[type="search"]');
    const reset = document.getElementById('nameQueryReset');
    const empty = document.getElementById('nameQueryEmpty');
    const column = Number(table.dataset.nameColumn) - 1;
    const rows = Array.from(table.tBodies[0].rows).filter(row => row.cells.length > column + 1);
    const names = rows.map(row => (row.cells[column].getAttribute('data-query-name') ?? row.cells[column].textContent).trim());
    const originalNumbers = rows.map(row => row.cells[0].textContent);
    const placeholders = Array.from(table.tBodies[0].rows).filter(row => !rows.includes(row) && row !== empty);

    function applyQuery() {
        const keyword = input.value.trim();
        let visible = 0;
        rows.forEach((row, index) => {
            row.hidden = Boolean(keyword) && names[index] !== keyword;
            if (!row.hidden) visible++;
            row.cells[0].textContent = keyword ? String(visible) : originalNumbers[index];
        });
        placeholders.forEach(row => { row.hidden = Boolean(keyword); });
        empty.hidden = !keyword || visible > 0;
        const url = new URL(form.action, window.location.href);
        if (keyword) url.searchParams.set(input.name, input.value.trim());
        window.history.replaceState(null, '', url.pathname + url.search);
    }

    form.addEventListener('submit', event => {
        event.preventDefault();
        applyQuery();
    });
    reset.addEventListener('click', event => {
        event.preventDefault();
        input.value = '';
        applyQuery();
    });
    input.addEventListener('input', () => {
        if (!input.value) applyQuery();
    });
    applyQuery();
})();
