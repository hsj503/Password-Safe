'use strict';

/* ============================================================
   密码保险箱 — 前端逻辑（登录 / 解锁 / 主界面）
   ============================================================ */

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

const state = {
  me: null,
  entries: [],
  idleDeadline: 0,
  idleIntervalId: null,
  idleResetAt: 0,
  lastActivity: 0,
  heartbeatAt: 0,
  heartbeatIntervalId: null,
  clipboardTimer: null,
  passwordTimers: new Map(),
  generatorTarget: null,
  lastGenerated: '',
  entriesLimit: 100,
  entriesOffset: 0,
  entriesHasMore: false,
  allTags: [],
  searchTimer: null,
  stepupResolver: null,
  masterPollTimer: null,
};

/* ---------- 基础工具 ---------- */

function escapeHtml(value) {
  return String(value == null ? '' : value).replace(/[&<>"']/g, (char) => {
    const map = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
    return map[char];
  });
}

function safeHref(value) {
  const raw = String(value || '').trim();
  if (!raw) return '';
  const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`;
  try {
    const url = new URL(candidate);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return '';
    return url.href;
  } catch (_) {
    return '';
  }
}

function formatDate(value) {
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  return date.toLocaleString('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function field(form, name) {
  return form.elements.namedItem(name);
}

function toast(message, kind = 'info') {
  const container = $('#toasts');
  if (!container) return;
  const item = document.createElement('div');
  item.className = `toast toast-${kind}`;
  item.textContent = message;
  container.appendChild(item);
  window.setTimeout(() => {
    item.classList.add('toast-out');
    window.setTimeout(() => item.remove(), 220);
  }, 3200);
}

function setMessage(id, message, kind = 'error') {
  const element = document.getElementById(id);
  if (!element) return;
  element.textContent = message || '';
  element.classList.toggle('hidden', !message);
  if (message) {
    element.classList.toggle('form-error', kind === 'error');
    element.classList.toggle('form-note', kind === 'note');
  }
}

function setBusy(form, busy) {
  const button = form.querySelector('button[type="submit"]');
  if (!button) return;
  button.disabled = busy;
  button.setAttribute('aria-busy', busy ? 'true' : 'false');
}

async function api(path, options = {}) {
  const { method = 'GET', body, redirect = true, stepup = true, _retried = false } = options;
  const init = { method, credentials: 'same-origin', headers: {} };
  if (body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }

  const response = await fetch(path, init);

  // 敏感操作缺 step-up：引导重新验证主密码后自动重试，不跳 unlock（P1-2）。
  if (response.status === 428 && stepup && !_retried && $('#stepup-dialog')) {
    const ok = await requestStepUp();
    if (ok) return api(path, { ...options, _retried: true });
    throw new Error('需要重新验证主密码');
  }

  if (response.status === 401 && redirect) {
    window.location.replace('/login');
    throw new Error('登录已过期');
  }
  if (response.status === 423 && redirect) {
    window.location.replace('/unlock');
    throw new Error('保险箱已锁定');
  }

  if (!response.ok) {
    let message = `请求失败（${response.status}）`;
    try {
      const data = await response.json();
      if (typeof data.detail === 'string') {
        message = data.detail;
      } else if (Array.isArray(data.detail)) {
        const parts = data.detail.map((item) => item.msg || '').filter(Boolean);
        if (parts.length) message = parts.join('；');
      }
    } catch (_) {
      /* 非 JSON 错误体 */
    }
    if (response.status === 413) message = '备份文件超过 64MB 上限，请分批导入';
    throw new Error(message);
  }

  if (response.status === 204) return null;
  return response.json();
}

function requestStepUp() {
  const dialog = $('#stepup-dialog');
  const form = $('#stepup-form');
  if (!dialog || !form || state.stepupResolver) return Promise.resolve(false);
  form.reset();
  setMessage('stepup-error', '');
  dialog.showModal();
  return new Promise((resolve) => {
    state.stepupResolver = (ok) => {
      state.stepupResolver = null;
      if (dialog.open) dialog.close();
      if (ok) toast('主密码验证成功', 'success');
      resolve(ok);
    };
  });
}

async function submitStepUp(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const password = String(field(form, 'master_password').value || '');
  setMessage('stepup-error', '');
  setBusy(form, true);
  try {
    await api('/api/auth/verify-stepup', {
      method: 'POST',
      body: { master_password: password },
      redirect: false,
      stepup: false,
    });
    if (state.stepupResolver) state.stepupResolver(true);
  } catch (error) {
    setMessage('stepup-error', error.message);
  } finally {
    setBusy(form, false);
  }
}

async function copyText(text, message) {
  try {
    if (!navigator.clipboard) throw new Error('clipboard unavailable');
    await navigator.clipboard.writeText(text);
  } catch (_) {
    const helper = document.createElement('textarea');
    helper.className = 'clipboard-helper';
    helper.value = text;
    document.body.appendChild(helper);
    helper.focus();
    helper.select();
    try {
      document.execCommand('copy');
    } catch (error) {
      helper.remove();
      throw new Error('复制失败，请手动选择复制');
    }
    helper.remove();
  }
  toast(message, 'success');
}

function scheduleClipboardClear() {
  window.clearTimeout(state.clipboardTimer);
  state.clipboardTimer = window.setTimeout(async () => {
    try {
      await navigator.clipboard.writeText('');
    } catch (_) {
      /* 页面失焦或无权限时无法清空 */
    }
  }, 30000);
}

function clearSensitiveState() {
  // P1-7：关闭生成器 / 锁定时统一清空明文与 DOM 残留。
  state.lastGenerated = '';
  state.generatorTarget = null;
  const output = $('#gen-output');
  if (output) {
    output.value = '';
    output.type = 'password';
  }
  const toggle = $('#gen-toggle');
  if (toggle) {
    toggle.textContent = '显示';
    toggle.title = '显示生成的密码';
  }
  state.passwordTimers.forEach((timer) => window.clearTimeout(timer));
  state.passwordTimers.clear();
  $$('.pw-value').forEach((node) => {
    node.textContent = '';
    const row = node.closest('.pw-row');
    if (row) row.classList.add('hidden');
  });
  $$('button[data-action="toggle-pass"]').forEach((button) => {
    button.textContent = '👁️';
    button.title = '显示密码';
  });
}

/* ---------- 登录页 ---------- */

async function initLoginPage() {
  const loginForm = $('#login-form');
  const registerForm = $('#register-form');
  const registerTab = $('#register-tab');
  let config = { allow_registration: true, first_user: false };

  try {
    const [configResponse, meResponse] = await Promise.all([
      fetch('/api/auth/config', { credentials: 'same-origin' }),
      fetch('/api/auth/me', { credentials: 'same-origin' }),
    ]);

    if (meResponse.ok) {
      const me = await meResponse.json();
      window.location.replace(me.unlocked ? '/vault' : '/unlock');
      return;
    }
    if (configResponse.ok) config = await configResponse.json();
  } catch (_) {
    /* 网络异常时仍展示登录表单 */
  }

  if (!config.allow_registration) registerTab.classList.add('hidden');

  if (config.first_user && config.allow_registration) {
    switchAuthTab('register');
    setMessage('auth-error', '首次部署：请创建管理员账号', 'note');
  } else if (window.location.pathname === '/register' && config.allow_registration) {
    switchAuthTab('register');
  }

  $$('.tab').forEach((tab) => {
    tab.addEventListener('click', () => switchAuthTab(tab.dataset.authTab));
  });

  loginForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const data = new FormData(loginForm);
    setMessage('auth-error', '');
    setBusy(loginForm, true);
    try {
      await api('/api/auth/login', {
        method: 'POST',
        redirect: false,
        body: {
          username: String(data.get('username') || '').trim(),
          password: String(data.get('password') || ''),
          remember: data.get('remember') === 'on',
        },
      });
      window.location.replace('/unlock');
    } catch (error) {
      setMessage('auth-error', error.message);
    } finally {
      setBusy(loginForm, false);
    }
  });

  registerForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const data = new FormData(registerForm);
    const password = String(data.get('password') || '');
    const passwordConfirm = String(data.get('password_confirm') || '');
    const master = String(data.get('master_password') || '');
    const masterConfirm = String(data.get('master_password_confirm') || '');

    if (password !== passwordConfirm) {
      setMessage('auth-error', '两次登录密码不一致');
      return;
    }
    if (master !== masterConfirm) {
      setMessage('auth-error', '两次主密码不一致');
      return;
    }
    if (master.length < 8) {
      setMessage('auth-error', '主密码至少需要 8 位');
      return;
    }

    setMessage('auth-error', '');
    setBusy(registerForm, true);
    try {
      const result = await api('/api/auth/register', {
        method: 'POST',
        redirect: false,
        body: {
          username: String(data.get('username') || '').trim(),
          password,
          master_password: master,
        },
      });
      window.location.replace(result.unlocked ? '/vault' : '/unlock');
    } catch (error) {
      setMessage('auth-error', error.message);
    } finally {
      setBusy(registerForm, false);
    }
  });
}

function switchAuthTab(name) {
  $$('.tab').forEach((tab) => tab.classList.toggle('active', tab.dataset.authTab === name));
  $('#login-form').classList.toggle('hidden', name !== 'login');
  $('#register-form').classList.toggle('hidden', name !== 'register');
  setMessage('auth-error', '');
}

/* ---------- 解锁页 ---------- */

async function initUnlockPage() {
  let me;
  try {
    const response = await fetch('/api/auth/me', { credentials: 'same-origin' });
    if (!response.ok) {
      window.location.replace('/login');
      return;
    }
    me = await response.json();
  } catch (_) {
    window.location.replace('/login');
    return;
  }

  if (me.unlocked) {
    window.location.replace('/vault');
    return;
  }

  $('#unlock-username').textContent = me.username;
  if (me.remember) $('#unlock-remember-note').classList.remove('hidden');

  const form = $('#unlock-form');
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const data = new FormData(form);
    setMessage('unlock-error', '');
    setBusy(form, true);
    try {
      await api('/api/auth/unlock', {
        method: 'POST',
        redirect: false,
        body: { master_password: String(data.get('master_password') || '') },
      });
      window.location.replace('/vault');
    } catch (error) {
      setMessage('unlock-error', error.message);
    } finally {
      setBusy(form, false);
    }
  });

  $('#unlock-logout').addEventListener('click', async (event) => {
    event.preventDefault();
    try {
      await api('/api/auth/logout', { method: 'POST', redirect: false });
    } catch (_) {
      /* 即使退出请求失败也回登录页 */
    }
    window.location.replace('/login');
  });
}

/* ---------- 主界面 ---------- */

async function initVaultPage() {
  try {
    const response = await fetch('/api/auth/me', { credentials: 'same-origin' });
    if (!response.ok) {
      window.location.replace('/login');
      return;
    }
    state.me = await response.json();
  } catch (_) {
    window.location.replace('/login');
    return;
  }

  if (!state.me.unlocked) {
    window.location.replace('/unlock');
    return;
  }

  bindVaultEvents();
  try {
    await loadEntries();
  } catch (error) {
    toast(error.message, 'error');
  }
  startIdleTimer();
}

async function loadEntries() {
  state.entriesOffset = 0;
  state.entriesHasMore = false;
  await fetchEntries(false);
}

async function fetchEntries(append) {
  const query = $('#search').value.trim();
  const tag = $('#tag-filter').value;
  const params = new URLSearchParams({
    limit: String(state.entriesLimit),
    offset: String(state.entriesOffset),
  });
  if (query) params.set('q', query);
  if (tag) params.set('tag', tag);

  const batch = await api(`/api/entries?${params.toString()}`);
  state.entries = append ? state.entries.concat(batch) : batch.slice();
  state.entriesHasMore = batch.length === state.entriesLimit;

  if (!query && !tag) {
    state.allTags = Array.from(
      new Set(state.entries.flatMap((entry) => entry.tags || []))
    ).sort((a, b) => a.localeCompare(b));
  }
  renderTagFilter();
  renderEntries();
  $('#load-more').classList.toggle('hidden', !state.entriesHasMore);
}

function renderTagFilter() {
  const select = $('#tag-filter');
  const current = select.value;
  select.innerHTML =
    '<option value="">全部标签</option>' +
    state.allTags
      .map((tag) => `<option value="${escapeHtml(tag)}">#${escapeHtml(tag)}</option>`)
      .join('');
  select.value = state.allTags.includes(current) ? current : '';
}

function renderEntries() {
  const grid = $('#entries');
  const empty = $('#empty-state');

  state.passwordTimers.forEach((timer) => window.clearTimeout(timer));
  state.passwordTimers.clear();

  grid.innerHTML = state.entries.map(entryCard).join('');
  empty.classList.toggle('hidden', state.entries.length > 0);
  if (state.entries.length === 0) {
    const hasFilter = Boolean($('#search').value.trim() || $('#tag-filter').value);
    empty.textContent = hasFilter ? '没有匹配的条目。' : '还没有密码条目，点击「新增」开始。';
  }
}

function entryCard(entry) {
  const href = safeHref(entry.url);
  const urlBlock = entry.url
    ? href
      ? `<a class="entry-url" href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(
          entry.url
        )}</a>`
      : `<span class="entry-url">${escapeHtml(entry.url)}</span>`
    : '';

  return `
    <article class="entry-card" data-id="${entry.id}">
      <header class="entry-head">
        <h3>${escapeHtml(entry.title)}</h3>
        <div class="entry-actions">
          <button type="button" class="icon-btn" data-action="copy-user" title="复制用户名" aria-label="复制用户名">👤</button>
          <button type="button" class="icon-btn" data-action="copy-pass" title="复制密码" aria-label="复制密码">📋</button>
          <button type="button" class="icon-btn" data-action="toggle-pass" title="显示密码" aria-label="显示密码">👁️</button>
          <button type="button" class="icon-btn" data-action="edit" title="编辑" aria-label="编辑">✏️</button>
          <button type="button" class="icon-btn danger" data-action="delete" title="删除" aria-label="删除">🗑️</button>
        </div>
      </header>
      ${entry.username ? `<p class="entry-user">👤 <span>${escapeHtml(entry.username)}</span></p>` : ''}
      ${urlBlock}
      <div class="pw-row hidden"><code class="pw-value"></code></div>
      <footer class="entry-foot">
        <div class="tags">${(entry.tags || [])
          .map((tag) => `<span class="tag">#${escapeHtml(tag)}</span>`)
          .join('')}</div>
        <time datetime="${escapeHtml(entry.updated_at)}">${formatDate(entry.updated_at)}</time>
      </footer>
    </article>`;
}

function handleDialogClose(dialog) {
  if (dialog.id === 'generator-dialog') {
    clearSensitiveState();
  }
  if (dialog.id === 'stepup-dialog' && state.stepupResolver) {
    state.stepupResolver(false);
  }
}

function bindVaultEvents() {
  $('#search').addEventListener('input', () => {
    window.clearTimeout(state.searchTimer);
    state.searchTimer = window.setTimeout(() => {
      loadEntries().catch((error) => toast(error.message, 'error'));
    }, 200);
  });
  $('#tag-filter').addEventListener('change', () => {
    loadEntries().catch((error) => toast(error.message, 'error'));
  });
  $('#load-more').addEventListener('click', async () => {
    state.entriesOffset += state.entriesLimit;
    try {
      await fetchEntries(true);
    } catch (error) {
      toast(error.message, 'error');
    }
  });
  $('#new-entry-btn').addEventListener('click', () => openEntryDialog(null));
  $('#generator-btn').addEventListener('click', () => openGenerator(null));
  $('#export-btn').addEventListener('click', exportBackup);
  $('#import-btn').addEventListener('click', () => $('#import-file').click());
  $('#import-file').addEventListener('change', (event) => importBackup(event.target.files[0]));
  $('#change-master-btn').addEventListener('click', openChangeMasterDialog);
  $('#lock-btn').addEventListener('click', lockVault);
  $('#logout-btn').addEventListener('click', logoutVault);
  $('#entries').addEventListener('click', handleEntryAction);

  $('#entry-form').addEventListener('submit', submitEntry);
  $('#entry-toggle-pw').addEventListener('click', toggleEntryPasswordField);
  $('#entry-gen-pw').addEventListener('click', () => openGenerator(field($('#entry-form'), 'password')));
  // 生成器是纯前端弹窗，避免在输入框里按回车触发原生表单提交
  $('#generator-form').addEventListener('submit', (event) => event.preventDefault());

  $('#gen-length').addEventListener('input', () => {
    $('#gen-length-value').textContent = $('#gen-length').value;
  });
  $('#gen-length').addEventListener('change', refreshGenerated);
  ['gen-upper', 'gen-lower', 'gen-digit', 'gen-symbol'].forEach((id) => {
    document.getElementById(id).addEventListener('change', refreshGenerated);
  });
  $('#gen-refresh').addEventListener('click', refreshGenerated);
  $('#gen-toggle').addEventListener('click', toggleGeneratedVisibility);
  $('#gen-copy').addEventListener('click', () => {
    if (!state.lastGenerated) return;
    copyText(state.lastGenerated, '生成的密码已复制').catch((error) => toast(error.message, 'error'));
    scheduleClipboardClear();
  });
  $('#gen-apply').addEventListener('click', applyGeneratedPassword);

  $('#stepup-form').addEventListener('submit', submitStepUp);
  $('#change-master-form').addEventListener('submit', submitChangeMaster);

  $$('[data-close-dialog]').forEach((button) => {
    button.addEventListener('click', () => {
      const dialog = document.getElementById(button.dataset.closeDialog);
      if (dialog) dialog.close();
    });
  });

  $$('dialog').forEach((dialog) => {
    dialog.addEventListener('click', (event) => {
      if (event.target === dialog) dialog.close();
    });
    dialog.addEventListener('close', () => handleDialogClose(dialog));
  });

  setupMoreMenu();
}

async function handleEntryAction(event) {
  const button = event.target.closest('button[data-action]');
  if (!button) return;
  const card = button.closest('.entry-card');
  if (!card) return;
  const entry = state.entries.find((item) => item.id === Number(card.dataset.id));
  if (!entry) return;

  try {
    switch (button.dataset.action) {
      case 'copy-user':
        if (!entry.username) {
          toast('该条目没有用户名', 'warn');
          return;
        }
        await copyText(entry.username, '用户名已复制');
        break;
      case 'copy-pass':
        await copyPassword(entry.id);
        break;
      case 'toggle-pass':
        await togglePassword(card, entry, button);
        break;
      case 'edit':
        openEntryDialog(entry);
        break;
      case 'delete':
        await deleteEntry(entry);
        break;
      default:
        break;
    }
  } catch (error) {
    toast(error.message, 'error');
  }
}

async function copyPassword(id) {
  const result = await api(`/api/entries/${id}/password`);
  await copyText(result.password, '密码已复制，30 秒后自动清空剪贴板');
  scheduleClipboardClear();
}

async function togglePassword(card, entry, button) {
  const row = card.querySelector('.pw-row');
  const code = card.querySelector('.pw-value');
  const existing = state.passwordTimers.get(entry.id);
  if (existing) {
    window.clearTimeout(existing);
    state.passwordTimers.delete(entry.id);
  }

  if (!row.classList.contains('hidden')) {
    row.classList.add('hidden');
    code.textContent = '';
    button.textContent = '👁️';
    button.title = '显示密码';
    return;
  }

  const result = await api(`/api/entries/${entry.id}/password`);
  code.textContent = result.password;
  row.classList.remove('hidden');
  button.textContent = '🙈';
  button.title = '隐藏密码';

  state.passwordTimers.set(
    entry.id,
    window.setTimeout(() => {
      row.classList.add('hidden');
      code.textContent = '';
      button.textContent = '👁️';
      button.title = '显示密码';
      state.passwordTimers.delete(entry.id);
    }, 20000)
  );
}

async function deleteEntry(entry) {
  if (!window.confirm(`确定删除「${entry.title}」吗？此操作不可撤销。`)) return;
  await api(`/api/entries/${entry.id}`, { method: 'DELETE' });
  state.entries = state.entries.filter((item) => item.id !== entry.id);
  renderTagFilter();
  renderEntries();
  toast('条目已删除', 'success');
}

/* ---------- 新增 / 编辑 ---------- */

function openEntryDialog(entry) {
  const dialog = $('#entry-dialog');
  const form = $('#entry-form');
  form.reset();

  field(form, 'id').value = entry ? String(entry.id) : '';
  $('#entry-dialog-title').textContent = entry ? '编辑密码' : '新增密码';
  setMessage('entry-error', '');

  const passwordInput = field(form, 'password');
  passwordInput.type = 'password';
  $('#entry-toggle-pw').textContent = '显示';

  if (entry) {
    field(form, 'title').value = entry.title || '';
    field(form, 'username').value = entry.username || '';
    field(form, 'url').value = entry.url || '';
    field(form, 'tags').value = (entry.tags || []).join(', ');
    field(form, 'notes').value = entry.notes || '';
    passwordInput.placeholder = '留空则保持原密码不变';
  } else {
    passwordInput.placeholder = '输入或生成一个强密码';
  }

  dialog.showModal();
  window.setTimeout(() => field(form, 'title').focus(), 60);
}

async function submitEntry(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const id = field(form, 'id').value;
  const password = field(form, 'password').value;
  const title = field(form, 'title').value.trim();

  if (!title) {
    setMessage('entry-error', '请填写标题');
    return;
  }
  if (!id && !password) {
    setMessage('entry-error', '请填写密码或使用生成器');
    return;
  }

  const payload = {
    title,
    username: field(form, 'username').value.trim(),
    url: field(form, 'url').value.trim(),
    notes: field(form, 'notes').value.trim(),
    tags: field(form, 'tags')
      .value.split(/[,，]/)
      .map((tag) => tag.trim())
      .filter(Boolean),
  };
  if (password) payload.password = password;

  setMessage('entry-error', '');
  setBusy(form, true);
  try {
    if (id) {
      await api(`/api/entries/${id}`, { method: 'PUT', body: payload });
    } else {
      await api('/api/entries', { method: 'POST', body: payload });
    }
    $('#entry-dialog').close();
    await loadEntries();
    toast(id ? '条目已更新' : '条目已创建', 'success');
  } catch (error) {
    setMessage('entry-error', error.message);
  } finally {
    setBusy(form, false);
  }
}

function toggleEntryPasswordField() {
  const input = field($('#entry-form'), 'password');
  const show = input.type === 'password';
  input.type = show ? 'text' : 'password';
  $('#entry-toggle-pw').textContent = show ? '隐藏' : '显示';
}

/* ---------- 生成器 ---------- */

async function openGenerator(targetInput) {
  state.generatorTarget = targetInput;
  $('#gen-apply').classList.toggle('hidden', !targetInput);
  setMessage('gen-error', '');
  $('#generator-dialog').showModal();
  await refreshGenerated();
}

async function refreshGenerated() {
  const params = new URLSearchParams({
    length: $('#gen-length').value,
    upper: $('#gen-upper').checked ? '1' : '0',
    lower: $('#gen-lower').checked ? '1' : '0',
    digit: $('#gen-digit').checked ? '1' : '0',
    symbol: $('#gen-symbol').checked ? '1' : '0',
  });

  try {
    const result = await api(`/api/generate?${params.toString()}`);
    state.lastGenerated = result.password;
    $('#gen-output').value = result.password;
    $('#gen-output').type = 'password';
    $('#gen-toggle').textContent = '显示';
    setMessage('gen-error', '');
  } catch (error) {
    state.lastGenerated = '';
    $('#gen-output').value = '';
    setMessage('gen-error', error.message);
  }
}

function toggleGeneratedVisibility() {
  const output = $('#gen-output');
  const show = output.type === 'password';
  output.type = show ? 'text' : 'password';
  $('#gen-toggle').textContent = show ? '隐藏' : '显示';
}

function applyGeneratedPassword() {
  if (!state.generatorTarget || !state.lastGenerated) return;
  state.generatorTarget.value = state.lastGenerated;
  state.generatorTarget.type = 'password';
  $('#entry-toggle-pw').textContent = '显示';
  $('#generator-dialog').close();
}

/* ---------- 导入 / 导出 ---------- */

async function exportBackup(attempt = 0) {
  try {
    const response = await fetch('/api/export', { method: 'POST', credentials: 'same-origin' });
    if (response.status === 428 && attempt === 0) {
      const ok = await requestStepUp();
      if (ok) return exportBackup(1);
      throw new Error('需要重新验证主密码');
    }
    if (response.status === 401) {
      window.location.replace('/login');
      return;
    }
    if (response.status === 423) {
      window.location.replace('/unlock');
      return;
    }
    if (!response.ok) {
      let message = '导出失败';
      try {
        const data = await response.json();
        if (typeof data.detail === 'string') message = data.detail;
      } catch (_) {
        /* ignore */
      }
      if (response.status === 413) message = '备份文件超过 64MB 上限，请分批导入';
      throw new Error(message);
    }

    const blob = await response.blob();
    const disposition = response.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename="([^"]+)"/);
    const filename = match ? match[1] : 'vault-backup.json';

    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
    toast('加密备份已导出', 'success');
  } catch (error) {
    toast(error.message, 'error');
  }
}

async function importBackup(file) {
  if (!file) return;
  try {
    const maxBytes = Number(state.me && state.me.max_import_bytes) || 64 * 1024 * 1024;
    if (file.size > maxBytes) {
      throw new Error('备份文件超过 64MB 上限，请分批导入');
    }
    const text = await file.text();
    let backup;
    try {
      backup = JSON.parse(text);
    } catch (_) {
      throw new Error('文件不是有效的 JSON');
    }

    const mode = $('#import-mode').value || 'dedupe';
    let offset = 0;
    let imported = 0;
    let skipped = 0;
    let updated = 0;
    let batches = 0;
    while (true) {
      const result = await api('/api/import', {
        method: 'POST',
        body: { ...backup, offset, limit: 5000, mode },
      });
      imported += result.imported || 0;
      skipped += result.skipped || 0;
      updated += result.updated || 0;
      batches += 1;
      if (result.next_offset == null || result.next_offset <= offset) break;
      offset = result.next_offset;
      if (batches > 1000) throw new Error('导入批次过多，请检查备份文件');
    }

    await loadEntries();
    toast(`导入完成：新增 ${imported}，跳过 ${skipped}，更新 ${updated}`, 'success');
  } catch (error) {
    toast(error.message, 'error');
  } finally {
    $('#import-file').value = '';
  }
}

/* ---------- 修改主密码 ---------- */

function openChangeMasterDialog() {
  const form = $('#change-master-form');
  form.reset();
  setMessage('change-master-error', '');
  $('#change-master-dialog').showModal();
  window.setTimeout(() => field(form, 'current_master_password').focus(), 60);
}

async function submitChangeMaster(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const current = field(form, 'current_master_password').value;
  const next = field(form, 'new_master_password').value;
  const confirm = field(form, 'new_master_password_confirm').value;

  if (next !== confirm) {
    setMessage('change-master-error', '两次输入的新主密码不一致');
    return;
  }
  if (next.length < 8) {
    setMessage('change-master-error', '新主密码至少需要 8 位');
    return;
  }

  setMessage('change-master-error', '');
  setBusy(form, true);
  try {
    const result = await api('/api/change-master-password', {
      method: 'POST',
      body: { current_master_password: current, new_master_password: next },
    });
    if (!result || !result.job_id) throw new Error('任务创建失败，请重试');
    $('#change-master-progress').classList.remove('hidden');
    $('#change-master-progress-bar').value = 0;
    $('#change-master-progress-text').textContent = '任务已创建，正在准备…';
    toast('已开始重新加密，请稍候', 'info');
    await pollMasterChange(result.job_id);
  } catch (error) {
    setMessage('change-master-error', error.message);
  } finally {
    setBusy(form, false);
  }
}

async function pollMasterChange(jobId) {
  window.clearInterval(state.masterPollTimer);
  let finished = false;
  const form = $('#change-master-form');

  const tick = async () => {
    try {
      const progress = await api(
        `/api/change-master-password/progress?job_id=${encodeURIComponent(jobId)}`,
        { redirect: false }
      );
      const bar = $('#change-master-progress-bar');
      bar.max = progress.total || 1;
      bar.value = progress.done || 0;
      $('#change-master-progress-text').textContent =
        `${progress.message || '正在重新加密'}（${progress.done}/${progress.total}）`;

      if (progress.status === 'done') {
        finished = true;
        window.clearInterval(state.masterPollTimer);
        $('#change-master-dialog').close();
        form.reset();
        $('#change-master-progress').classList.add('hidden');
        await loadEntries();
        toast('主密码已修改，其他设备会话已失效', 'success');
      } else if (progress.status === 'failed') {
        finished = true;
        window.clearInterval(state.masterPollTimer);
        setMessage('change-master-error', progress.message || '修改失败，已回滚到原主密码');
      }
    } catch (error) {
      finished = true;
      window.clearInterval(state.masterPollTimer);
      setMessage('change-master-error', error.message);
    }
  };

  await tick();
  if (!finished) state.masterPollTimer = window.setInterval(tick, 1000);
}

/* ---------- 菜单 / 锁定 ---------- */

function setupMoreMenu() {
  const button = $('#more-btn');
  const menu = $('#more-menu');

  button.addEventListener('click', (event) => {
    event.stopPropagation();
    menu.classList.toggle('hidden');
  });

  menu.addEventListener('click', (event) => {
    if (event.target.closest('button')) menu.classList.add('hidden');
  });

  document.addEventListener('click', (event) => {
    if (menu.classList.contains('hidden')) return;
    if (menu.contains(event.target) || button.contains(event.target)) return;
    menu.classList.add('hidden');
  });
}

async function lockVault() {
  clearSensitiveState();
  try {
    await api('/api/auth/lock', { method: 'POST', redirect: false });
  } catch (_) {
    /* 无论成功与否都回到解锁页 */
  }
  window.location.replace('/unlock');
}

async function logoutVault() {
  try {
    await api('/api/auth/logout', { method: 'POST' });
  } catch (_) {
    /* ignore */
  }
  window.location.replace('/login');
}

/* ---------- 自动锁定 ---------- */

function startIdleTimer() {
  const display = $('#idle-timer');

  if (state.me.remember) {
    display.textContent = `免主密码 ${state.me.remember_days} 天`;
    display.title = '已开启「记住我」，会话有效期内无需重新输入主密码';
    return;
  }

  const timeoutMs = Math.max((state.me.unlock_timeout_minutes || 15) * 60 * 1000, 60 * 1000);
  const resetDeadline = () => {
    state.idleDeadline = Date.now() + timeoutMs;
  };
  state.lastActivity = Date.now();
  resetDeadline();

  const activity = () => {
    const now = Date.now();
    if (now - state.idleResetAt < 1000) return;
    state.idleResetAt = now;
    state.lastActivity = now;
    resetDeadline();
  };

  ['pointerdown', 'keydown', 'mousemove', 'touchstart'].forEach((name) => {
    document.addEventListener(name, activity, { passive: true });
  });
  window.addEventListener('scroll', activity, { passive: true });

  // 用户活跃时定期心跳，延长服务端 Redis 中主密钥的 TTL
  state.heartbeatIntervalId = window.setInterval(async () => {
    const now = Date.now();
    if (now - state.lastActivity > 5 * 60 * 1000) return;
    if (now - state.heartbeatAt < 4 * 60 * 1000) return;
    state.heartbeatAt = now;
    try {
      const response = await fetch('/api/auth/me', { credentials: 'same-origin' });
      if (response.status === 401) {
        window.location.replace('/login');
        return;
      }
      if (response.ok) {
        const me = await response.json();
        if (!me.unlocked) window.location.replace('/unlock');
      }
    } catch (_) {
      /* 网络抖动时忽略，下一次心跳重试 */
    }
  }, 60 * 1000);

  state.idleIntervalId = window.setInterval(async () => {
    const remaining = Math.max(0, state.idleDeadline - Date.now());
    if (remaining <= 0) {
      window.clearInterval(state.idleIntervalId);
      window.clearInterval(state.heartbeatIntervalId);
      clearSensitiveState();
      display.textContent = '正在锁定…';
      try {
        await api('/api/auth/lock', { method: 'POST', redirect: false });
      } catch (_) {
        /* ignore */
      }
      window.location.replace('/unlock');
      return;
    }
    const totalSeconds = Math.ceil(remaining / 1000);
    const minutes = String(Math.floor(totalSeconds / 60)).padStart(2, '0');
    const seconds = String(totalSeconds % 60).padStart(2, '0');
    display.textContent = `自动锁定 ${minutes}:${seconds}`;
  }, 1000);
}

/* ---------- 入口 ---------- */

document.addEventListener('DOMContentLoaded', () => {
  const page = document.body.dataset.page;
  if (page === 'login') initLoginPage();
  else if (page === 'unlock') initUnlockPage();
  else if (page === 'vault') initVaultPage();
});
