'use strict';

document.querySelectorAll('[data-matrix-filter]').forEach(table => {
    const headers = Array.from(table.querySelectorAll('thead [data-share]'));
    const cells = Array.from(table.querySelectorAll('tbody td[data-share]'));
    const isPrivate = node => node.dataset.privateShare === 'true';
    const kindOf = node => isPrivate(node) ? 'private' : 'public';

    const selected = { public: new Set(), private: new Set() };
    headers.forEach(header => { if (kindOf(header) === 'public') selected.public.add(header.dataset.share); });

    function applyFilters() {
        [...headers, ...cells].forEach(node => {
            node.hidden = !selected[kindOf(node)].has(node.dataset.share);
        });
        document.querySelectorAll('[data-matrix-filter-summary]').forEach(summary => {
            const kind = summary.dataset.matrixFilterSummary;
            const label = kind === 'private' ? '个人' : '公共';
            const total = headers.filter(header => kindOf(header) === kind).length;
            const count = selected[kind].size;
            summary.textContent = total > 0 && count === total
                ? `${label}：全部`
                : count === 0 ? `${label}：未选` : `${label}：已选 ${count} 个`;
        });
    }

    document.querySelectorAll('[data-matrix-filter-open]').forEach(button => {
        button.addEventListener('click', () => {
            const dialog = document.getElementById(button.dataset.matrixFilterOpen);
            if (!dialog) return;
            const kind = dialog.dataset.kind;
            dialog.querySelectorAll('[data-matrix-filter-check]').forEach(check => {
                check.checked = selected[kind].has(check.value);
            });
            dialog.showModal();
        });
    });

    document.querySelectorAll('[data-matrix-filter-dialog]').forEach(dialog => {
        const setChecks = value => dialog.querySelectorAll('[data-matrix-filter-check]')
            .forEach(check => { check.checked = value; });
        dialog.querySelectorAll('[data-matrix-filter-all]').forEach(button =>
            button.addEventListener('click', () => setChecks(true)));
        dialog.querySelectorAll('[data-matrix-filter-clear]').forEach(button =>
            button.addEventListener('click', () => setChecks(false)));
        dialog.querySelectorAll('[data-matrix-filter-cancel]').forEach(button =>
            button.addEventListener('click', () => dialog.close()));
        dialog.querySelectorAll('[data-matrix-filter-apply]').forEach(button =>
            button.addEventListener('click', () => {
                const kind = dialog.dataset.kind;
                selected[kind] = new Set(Array.from(dialog.querySelectorAll('[data-matrix-filter-check]:checked'),
                    check => check.value));
                dialog.close();
                applyFilters();
            }));
        dialog.addEventListener('click', event => {
            if (event.target === dialog) dialog.close();
        });
    });

    applyFilters();
});
