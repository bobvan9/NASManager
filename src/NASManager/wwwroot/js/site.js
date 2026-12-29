'use strict';

const normalize = value => value.toLocaleLowerCase();

document.querySelectorAll('[data-filter-table]').forEach(input => {
    input.addEventListener('input', () => {
        const table = document.getElementById(input.dataset.filterTable);
        if (!table) return;
        const query = normalize(input.value.trim());
        table.querySelectorAll('tbody tr').forEach(row => {
            row.hidden = !normalize(row.dataset.search ?? '').includes(query);
            row.querySelectorAll('input, select').forEach(field => {
                field.disabled = row.hidden;
                if (row.hidden && field.type === 'checkbox') field.checked = false;
            });
        });
        updateSelectionCounts();
    });
});

document.querySelectorAll('[data-navdrop]').forEach(drop => {
    const caret = drop.querySelector('.navdrop-caret');
    const setOpen = open => {
        drop.classList.toggle('open', open);
        caret.setAttribute('aria-expanded', open ? 'true' : 'false');
    };
    caret.addEventListener('click', () => setOpen(!drop.classList.contains('open')));
    document.addEventListener('click', event => { if (!drop.contains(event.target)) setOpen(false); });
    drop.addEventListener('keydown', event => {
        if (event.key !== 'Escape') return;
        setOpen(false);
        caret.focus();
    });
});

document.querySelectorAll('[data-confirm]').forEach(form => {
    form.addEventListener('submit', event => {
        if (!window.confirm(form.dataset.confirm)) event.preventDefault();
    });
});

// Registered before the button-locking handler below so a cancelled dialog leaves the form usable.
document.querySelectorAll('[data-delete-share]').forEach(form => {
    const select = form.querySelector('select');
    const checkbox = form.querySelector('input[type=checkbox]');
    const note = form.querySelector('[data-share-directory]');
    const label = form.querySelector('[data-confirm-label]');
    const confirmInput = form.querySelector('[data-confirm-input]');
    const directory = () => select?.selectedOptions[0]?.dataset.path ?? form.dataset.sharePath ?? '';
    const shareName = () => select?.value ?? form.dataset.shareName ?? '';
    const refresh = () => {
        const permanent = checkbox.checked && shareName() !== '';
        note.hidden = !permanent;
        label.hidden = !permanent;
        confirmInput.hidden = !permanent;
        note.textContent = permanent ? '将永久删除目录 ' + directory() : '';
        if (!permanent) confirmInput.value = '';
    };
    select?.addEventListener('change', refresh);
    checkbox.addEventListener('change', refresh);
    form.addEventListener('submit', event => {
        if (!checkbox.checked) {
            if (!window.confirm('确认删除共享配置？实际目录和数据会保留。')) event.preventDefault();
            return;
        }
        const typed = window.prompt('此操作会永久删除目录 ' + directory() + ' 及其中的数据。\n请输入共享名 ' + shareName() + ' 以确认：');
        if (typed === null) { event.preventDefault(); return; }
        if (typed.trim() !== shareName()) {
            event.preventDefault();
            window.alert('输入的名称与共享名不一致，已取消。');
            return;
        }
        confirmInput.value = typed.trim();
    });
    refresh();
});

document.querySelectorAll('form').forEach(form => {
    form.addEventListener('submit', event => {
        if (event.defaultPrevented) return;
        form.querySelectorAll('button[type=submit]').forEach(button => { button.disabled = true; });
    });
});

document.querySelectorAll('[data-navtoggle]').forEach(toggle => {
    // 窄屏顶栏把导航收进抽屉：按钮切换状态，点空白、按 Esc 或点任何导航链接都收回去。
    const topbar = toggle.closest('.topbar');
    const nav = document.getElementById(toggle.getAttribute('aria-controls'));
    if (!topbar || !nav) return;
    const setOpen = open => {
        topbar.classList.toggle('menu-open', open);
        toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
        toggle.setAttribute('aria-label', open ? '收起导航' : '展开导航');
    };
    toggle.addEventListener('click', () => setOpen(!topbar.classList.contains('menu-open')));
    document.addEventListener('click', event => {
        if (!topbar.contains(event.target)) setOpen(false);
    });
    nav.addEventListener('click', event => {
        if (event.target.closest('a')) setOpen(false);
    });
    document.addEventListener('keydown', event => {
        if (event.key !== 'Escape' || !topbar.classList.contains('menu-open')) return;
        setOpen(false);
        toggle.focus();
    });
});

function selectionCount(container) {
    return container.querySelectorAll('input[type=checkbox]:checked:not(:disabled)').length;
}

function updateSelectionCounts() {
    document.querySelectorAll('[data-selection-count]').forEach(tip => {
        const container = document.getElementById(tip.dataset.selectionCount);
        if (container) tip.textContent = `已选 ${selectionCount(container)} 项`;
    });
}

document.querySelectorAll('[data-check-all]').forEach(button => {
    button.addEventListener('click', () => {
        const container = document.getElementById(button.dataset.checkAll);
        if (!container) return;
        const checks = Array.from(container.querySelectorAll('input[type=checkbox]')).filter(check => !check.disabled);
        const select = checks.some(check => !check.checked);
        checks.forEach(check => { check.checked = select; });
        updateSelectionCounts();
    });
});

document.querySelectorAll('[data-require-selection]').forEach(button => {
    const container = document.getElementById(button.dataset.requireSelection);
    if (!container) return;
    button.disabled = selectionCount(container) === 0;
    container.addEventListener('change', () => {
        button.disabled = selectionCount(container) === 0;
        updateSelectionCounts();
    });
});

document.querySelectorAll('[data-auto-submit]').forEach(form => {
    form.querySelectorAll('select').forEach(select => {
        select.addEventListener('change', () => form.requestSubmit());
    });
});

updateSelectionCounts();
