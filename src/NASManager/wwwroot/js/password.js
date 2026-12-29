'use strict';

const passwordForm = document.querySelector('[data-password-form]');
if (passwordForm) {
    const protectedUser = passwordForm.dataset.protected === 'true';
    // 原密码必须先通过服务端校验，之后才放开新密码输入。
    const gated = passwordForm.dataset.verifyRequired === 'true';
    const verifyUrl = passwordForm.dataset.verifyUrl;
    const oldInput = passwordForm.querySelector('[data-old-password]');
    const newInput = passwordForm.querySelector('[data-new-password]');
    const confirmInput = passwordForm.querySelector('[data-confirm-password]');
    const verifyButton = passwordForm.querySelector('[data-verify-button]');
    const tip = passwordForm.querySelector('[data-verify-tip]');
    const tokenField = passwordForm.querySelector('input[name="__RequestVerificationToken"]');

    let verified = false;

    function showTip(message, kind, traceId) {
        tip.textContent = '';
        tip.className = kind ? `verify-${kind}` : '';
        tip.appendChild(document.createTextNode(message));
        if (traceId) {
            const trace = document.createElement('span');
            trace.className = 'trace-id';
            trace.textContent = `（TraceID：${traceId}）`;
            tip.appendChild(trace);
        }
    }

    function lock() {
        verified = false;
        if (!gated) return;
        newInput.disabled = true;
        confirmInput.disabled = true;
        newInput.value = '';
        confirmInput.value = '';
    }

    function unlock() {
        verified = true;
        newInput.disabled = false;
        confirmInput.disabled = false;
        newInput.focus();
    }

    function setLoading(loading) {
        verifyButton.disabled = loading || protectedUser;
        verifyButton.textContent = loading ? '校验中...' : '验证原密码';
    }

    oldInput.addEventListener('input', () => {
        lock();
        showTip('', '');
    });

    // The button is a real submit so the handler still runs without scripting; here the same handler answers JSON.
    verifyButton.addEventListener('click', async event => {
        event.preventDefault();
        if (protectedUser) {
            showTip('该账号不允许修改密码。', 'error');
            return;
        }
        if (!oldInput.value) {
            showTip('请先输入原密码。', 'error');
            return;
        }
        lock();
        setLoading(true);
        showTip('正在服务器校验密码...', 'info');
        try {
            const response = await fetch(verifyUrl, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'Accept': 'application/json',
                    'RequestVerificationToken': tokenField ? tokenField.value : ''
                },
                body: new URLSearchParams({ OldPassword: oldInput.value })
            });
            if (!response.ok) throw new Error(`HTTP ${response.status}`);
            const data = await response.json();
            if (data.code === 100) {
                showTip(data.msg, 'ok', data.traceId);
                unlock();
            } else {
                showTip(data.msg, 'error', data.traceId);
            }
        } catch (error) {
            showTip(`服务器请求失败：${error && error.message ? error.message : String(error)}`, 'error');
        } finally {
            setLoading(false);
        }
    });

    passwordForm.addEventListener('reset', () => {
        lock();
        showTip('', '');
    });

    passwordForm.addEventListener('submit', event => {
        const block = reason => {
            event.preventDefault();
            passwordForm.querySelectorAll('button[type=submit]').forEach(button => { button.disabled = false; });
            showTip(reason, 'error');
        };
        if (protectedUser) return block('该账号不允许修改密码。');
        if (gated && (!verified || newInput.disabled)) return block('请先点击“验证原密码”，通过后再提交修改。');
    });
}
