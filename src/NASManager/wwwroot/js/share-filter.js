'use strict';

document.querySelectorAll('[data-share-filter-form]').forEach(form => {
    const table = form.querySelector('table');
    if (!table) return;
    const rows = Array.from(table.querySelectorAll('tbody tr[data-share-name]'));
    const isPrivateRow = row => row.dataset.privateShare === 'true';
    const kindOf = row => isPrivateRow(row) ? 'private' : 'public';

    const selected = { public: new Set(), private: new Set() };
    rows.forEach(row => { if (kindOf(row) === 'public') selected.public.add(row.dataset.shareName); });

    function applyFilters() {
        rows.forEach(row => {
            const visible = selected[kindOf(row)].has(row.dataset.shareName);
            row.hidden = !visible;
            row.querySelectorAll('input, select').forEach(field => { field.disabled = !visible; });
        });
        document.querySelectorAll('[data-share-filter-summary]').forEach(summary => {
            const kind = summary.dataset.shareFilterSummary;
            const label = kind === 'private' ? '个人' : '公共';
            const total = rows.filter(row => kindOf(row) === kind).length;
            const count = selected[kind].size;
            summary.textContent = total > 0 && count === total
                ? `${label}：全部`
                : count === 0 ? `${label}：未选` : `${label}：已选 ${count} 个`;
        });
    }

    document.querySelectorAll('[data-share-filter-open]').forEach(button => {
        button.addEventListener('click', () => {
            const dialog = document.getElementById(button.dataset.shareFilterOpen);
            if (!dialog) return;
            const kind = dialog.dataset.kind;
            dialog.querySelectorAll('[data-share-filter-check]').forEach(check => {
                check.checked = selected[kind].has(check.value);
            });
            dialog.showModal();
        });
    });

    document.querySelectorAll('[data-share-filter-dialog]').forEach(dialog => {
        const setChecks = value => dialog.querySelectorAll('[data-share-filter-check]')
            .forEach(check => { check.checked = value; });
        dialog.querySelectorAll('[data-share-filter-all]').forEach(button =>
            button.addEventListener('click', () => setChecks(true)));
        dialog.querySelectorAll('[data-share-filter-clear]').forEach(button =>
            button.addEventListener('click', () => setChecks(false)));
        dialog.querySelectorAll('[data-share-filter-cancel]').forEach(button =>
            button.addEventListener('click', () => dialog.close()));
        dialog.querySelectorAll('[data-share-filter-apply]').forEach(button =>
            button.addEventListener('click', () => {
                const kind = dialog.dataset.kind;
                selected[kind] = new Set(Array.from(dialog.querySelectorAll('[data-share-filter-check]:checked'),
                    check => check.value));
                dialog.close();
                applyFilters();
            }));
        dialog.addEventListener('click', event => {
            if (event.target === dialog) dialog.close();
        });
    });

    applyFilters();

    const sourceData = document.getElementById('permission-source-data');
    const copySelect = form.querySelector('[data-copy-source]');
    const copyButton = form.querySelector('[data-copy-apply]');
    const copyStatus = form.querySelector('[data-copy-status]');
    if (sourceData && copySelect && copyButton) {
        const levelsByUser = JSON.parse(sourceData.textContent);
        const initialHint = copyStatus ? copyStatus.textContent : '';
        copySelect.addEventListener('change', () => {
            if (copyStatus) copyStatus.textContent = initialHint;
        });
        copyButton.addEventListener('click', () => {
            const source = copySelect.value;
            if (!source) {
                if (copyStatus) copyStatus.textContent = '请先选择来源用户。';
                copySelect.focus();
                return;
            }
            const levels = levelsByUser[source] ?? {};
            let copied = 0;
            rows.forEach(row => {
                const select = row.querySelector('select');
                if (!select || select.disabled) return;
                const level = levels[row.dataset.shareName];
                if (typeof level !== 'string') return;
                select.value = level;
                copied += 1;
            });
            if (copyStatus) copyStatus.textContent = copied > 0
                ? `已填入 ${source} 的权限（${copied} 个共享），点击「保存权限」后生效。`
                : '当前没有显示的共享，请先选择文件夹范围后再复制。';
        });
    }
});
