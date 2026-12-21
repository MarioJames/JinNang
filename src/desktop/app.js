'use strict';

const byId = (id) => document.getElementById(id);
const typeNames = {
  password: '密码', account: '账号', totp: '动态口令', ssh: 'SSH',
  cloud_key: '云密钥', dsn: '数据库', kubeconfig: 'Kubeconfig',
  api_token: 'API 令牌', env_bundle: '环境变量组', generic: '自定义',
};
const typeMarks = {
  password: '••', account: '◎', totp: '◷', ssh: '›_', cloud_key: '⌁',
  dsn: '▤', kubeconfig: '⬡', api_token: '⌘', env_bundle: '≡', generic: '◇',
};
const fieldNames = {
  password: '密码', username: '用户名', login_url: '登录地址', totp_ref: '动态口令引用',
  seed: '种子或 otpauth URI', algorithm: '算法', digits: '位数', period: '周期（秒）',
  issuer: '签发方', account: '账号', host: '主机', port: '端口', user: '用户名',
  host_key: '主机公钥', private_key: '私钥', passphrase: '私钥口令', provider: '云服务商',
  region: '区域', access_key_id: '访问密钥 ID', secret_access_key: '访问密钥',
  session_token: '会话令牌', driver: '数据库类型', database: '数据库名',
  sslmode: 'SSL 模式', kubeconfig: 'Kubeconfig', context: '上下文', namespace: '命名空间',
  token: '令牌', base_url: 'API 地址', audience: '使用方',
};
const titles = {
  create: ['新建凭证', '保存凭证', '凭证已保存'],
  edit: ['编辑凭证资料', '保存资料', '凭证资料已更新'],
  rotate: ['替换凭证值', '保存新版本', '新版本已保存'],
  delete: ['移入回收站', '移入回收站', '凭证已移入回收站'],
  restore: ['恢复凭证', '恢复凭证', '凭证已恢复'],
  batch_delete: ['批量移入回收站', '移入回收站'],
  purge: ['彻底删除凭证', '彻底删除'],
};

let currentTab = 'all';
let detailOpen = false;
let snapshot;
let selected;
let visibleEntries = [];
const marked = new Set();
let modal;
let loading = false;
let toastTimer;
let requestId = 0;
const pending = new Map();
let viewState = emptyViewState();
let viewRevision = 0;
let versionRequest = 0;
let authMode = 'system';
let authBusy = false;
let authPending = [];
let authTrigger = null;

function call(action) {
  return new Promise((resolve, reject) => {
    const id = ++requestId;
    pending.set(id, resolve);
    try {
      window.ipc.postMessage(JSON.stringify({ id, ...action }));
    } catch (error) {
      pending.delete(id);
      reject(error);
    }
  });
}
window.jinnangReply = (id, reply) => {
  const resolve = pending.get(id);
  pending.delete(id);
  resolve?.(reply);
};

function node(tag, cls, text) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined) el.textContent = text;
  return el;
}

function button(text, style, onClick) {
  const el = node('button', style, text);
  el.type = 'button';
  el.addEventListener('click', onClick);
  return el;
}

function notice(text) {
  const el = byId('notice');
  el.textContent = text;
  el.hidden = !text;
}

function toast(text) {
  const el = byId('toast');
  clearTimeout(toastTimer);
  el.hidden = false;
  el.textContent = text;
  toastTimer = setTimeout(() => { el.hidden = true; }, 4500);
}

function formatDate(value) {
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? '未知' : new Intl.DateTimeFormat('zh-CN', {
    dateStyle: 'medium', timeStyle: 'short',
  }).format(date);
}

async function refresh(preferred = selected) {
  if (loading) return;
  loading = true;
  const hadSnapshot = Boolean(snapshot);
  byId('refresh').disabled = true;
  marked.clear();
  notice('');
  resetViewState();
  if (hadSnapshot) render();
  try {
    const reply = await call({ action: 'list' });
    if (reply.status !== 'ok') {
      snapshot = undefined;
      selected = undefined;
      notice(reply.status === 'uninitialized'
        ? '这个位置还没有凭证库。请在终端运行 jinnang init --recovery-kit <恢复包路径>，然后刷新。'
        : reply.message);
      return;
    }
    snapshot = reply.data;
    selected = preferred;
    if (!byId('type-nav').children.length) buildTypeNavigation(snapshot.types);
  } catch {
    snapshot = undefined;
    notice('无法连接本地凭证库，请刷新重试。');
  } finally {
    loading = false;
    byId('refresh').disabled = false;
    render();
  }
}

function typeMark(type) {
  const mark = node('span', 'type-mark', typeMarks[type]);
  mark.setAttribute('aria-hidden', 'true');
  return mark;
}

function buildTypeNavigation(types) {
  const nav = byId('type-nav');
  for (const { id } of types) {
    const option = button('', 'nav-item', () => changeTab(id));
    option.dataset.view = id;
    option.append(typeMark(id), node('span', 'nav-label', typeNames[id]), node('span', 'nav-count'));
    nav.append(option);
  }
}

function renderNavigation() {
  const counts = new Map();
  for (const entry of snapshot?.entries ?? []) {
    counts.set(entry.type, (counts.get(entry.type) ?? 0) + 1);
  }
  byId('active-count').textContent = snapshot?.entries.length ?? '';
  byId('trash-count').textContent = snapshot?.deleted.length ?? '';
  byId('type-group').hidden = !snapshot;
  for (const item of document.querySelectorAll('.vault-nav [data-view]')) {
    const view = item.dataset.view;
    if (view === currentTab) item.setAttribute('aria-current', 'page');
    else item.removeAttribute('aria-current');
    if (typeNames[view]) item.querySelector('.nav-count').textContent = counts.get(view) ?? 0;
  }
}

function nameOf(entry) {
  return entry.ref.slice(entry.ref.lastIndexOf('/') + 1);
}

async function copyReference(entry) {
  try {
    const reply = await call({ action: 'copy', reference: entry.ref });
    toast(reply.status === 'ok' ? '已复制凭证引用' : reply.message);
  } catch {
    toast('无法复制此引用。');
  }
}

function copyButton(entry, list = false) {
  const copy = button(list ? '' : '复制引用',
    list ? 'icon-button list-copy' : 'button secondary detail-copy',
    () => copyReference(entry));
  const icon = node('span', 'copy-icon');
  icon.setAttribute('aria-hidden', 'true');
  copy.prepend(icon);
  copy.setAttribute('aria-keyshortcuts', 'Control+Shift+C');
  copy.title = '复制引用（Ctrl+Shift+C）';
  if (list) copy.setAttribute('aria-label', `复制 ${nameOf(entry)} 的引用`);
  return copy;
}

function entryRow(entry, isTrash) {
  const row = node('li', 'entry-row');
  const pick = button('', 'entry', () => {
    if (selected !== entry.id) resetViewState();
    selected = entry.id;
    detailOpen = true;
    render();
    if (!byId('list-panel').getClientRects().length) byId('detail-heading').focus();
  });
  pick.dataset.entryId = entry.id;
  pick.setAttribute('aria-label', nameOf(entry));
  pick.setAttribute('aria-pressed', String(entry.id === selected));
  const check = node('input', 'select-box');
  check.type = 'checkbox';
  check.dataset.selectionId = entry.id;
  check.setAttribute('aria-label', `选择 ${nameOf(entry)}`);
  check.addEventListener('change', () => {
    if (check.checked) marked.add(entry.id);
    else marked.delete(entry.id);
    updateSelection();
  });
  pick.append(typeMark(entry.type), node('span', 'entry-name', nameOf(entry)));
  row.classList.toggle('selected', entry.id === selected);
  row.append(check, pick);
  if (!isTrash) row.append(copyButton(entry, true));
  return row;
}

function updateSelection() {
  const all = byId('select-all');
  for (const item of byId('entries').querySelectorAll('[data-selection-id]')) {
    item.checked = marked.has(item.dataset.selectionId);
  }
  all.disabled = !visibleEntries.length;
  all.checked = visibleEntries.length > 0 && marked.size === visibleEntries.length;
  all.indeterminate = marked.size > 0 && !all.checked;
  byId('batch-bar').hidden = !marked.size;
  byId('batch-count').textContent = `已选 ${marked.size} 项`;
  byId('batch-action').textContent = currentTab === 'trash' ? '彻底删除' : '批量移入回收站';
}

function placeholder(title, message) {
  const box = node('div', 'detail-placeholder');
  const icon = node('span', 'placeholder-icon');
  icon.setAttribute('aria-hidden', 'true');
  box.append(icon, node('h2', '', title), node('p', '', message));
  byId('detail').replaceChildren(box);
}

function render() {
  const isTrash = currentTab === 'trash';
  const filter = typeNames[currentTab] ? currentTab : '';
  byId('section-title').textContent = isTrash ? '回收站' : typeNames[filter] ?? '全部凭证';
  byId('add').hidden = isTrash || !snapshot;
  renderAuthToggle();
  byId('search').disabled = !snapshot;
  renderNavigation();

  const source = (isTrash ? snapshot?.deleted : snapshot?.entries) ?? [];
  const words = byId('search').value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const entries = source.filter((entry) => {
    if (filter && entry.type !== filter) return false;
    const searchable = [
      entry.ref, entry.description, entry.type, typeNames[entry.type],
      ...Object.entries(entry.labels).map((pair) => pair.join('=')),
      ...Object.entries(entry.public).map((pair) => pair.join('=')),
      ...entry.secret_fields,
    ].join('\n').toLowerCase();
    return words.every((word) => searchable.includes(word));
  });

  visibleEntries = entries;
  const visibleIds = new Set(entries.map((entry) => entry.id));
  for (const id of marked) if (!visibleIds.has(id)) marked.delete(id);

  const record = selected === null ? undefined : entries.find((entry) => entry.id === selected) ?? entries[0];
  if (selected !== null) selected = record?.id;
  if (!record) detailOpen = false;
  byId('workspace').classList.toggle('show-detail', detailOpen);
  byId('result-count').textContent = snapshot ? `${entries.length} 项` : '';

  const el = byId('entries');
  const focused = el.contains(document.activeElement) ? document.activeElement.dataset.entryId : null;
  const scroll = el.parentElement;
  const offset = scroll.scrollTop;
  el.replaceChildren();
  for (const entry of entries) el.append(entryRow(entry, isTrash));
  updateSelection();
  scroll.scrollTop = offset;
  if (focused) el.querySelector(`[data-entry-id="${focused}"]`)?.focus({ preventScroll: true });

  const status = byId('list-status');
  status.hidden = entries.length > 0;
  if (record) {
    showDetail(record, isTrash);
  } else if (entries.length) {
    resetViewState();
    placeholder('选择一条凭证', '选中左侧列表中的条目即可查看详情。');
  } else if (!snapshot) {
    resetViewState();
    status.textContent = loading ? '正在读取凭证库…' : '暂无可显示的条目';
    placeholder('凭证库未就绪', '打开凭证库后可查看详情。');
  } else if (words.length || filter) {
    resetViewState();
    status.textContent = words.length ? '没有匹配的凭证' : '此类型下没有凭证';
    placeholder('没有可查看的条目', '在列表中搜索或选择其他凭证类型。');
  } else if (isTrash) {
    resetViewState();
    status.textContent = '回收站为空';
    placeholder('没有可恢复的凭证', '移入回收站的凭证会保留 7 天。');
  } else {
    resetViewState();
    status.textContent = '凭证库为空';
    placeholder('还没有凭证', '新建一条凭证后，即可复制引用交给 Agent 使用。');
  }
}

function closeDetail() {
  const previous = byId('entries').querySelector('[aria-pressed=true]')?.dataset.entryId;
  selected = null;
  detailOpen = false;
  resetViewState();
  render();
  const row = previous && byId('entries').querySelector(`[data-entry-id="${previous}"]`);
  (row || byId('search')).focus({ preventScroll: true });
}

function emptyViewState() {
  return { entryId: null, deleted: false, version: null, payload: null, visibleFields: new Set() };
}

function resetViewState() {
  viewRevision += 1;
  versionRequest += 1;
  viewState = emptyViewState();
}

function ensureViewState(entry, isTrash) {
  if (viewState.entryId !== entry.id || viewState.deleted !== isTrash || !entry.versions.includes(viewState.version)) {
    viewRevision += 1;
    versionRequest += 1;
    viewState = {
      entryId: entry.id,
      deleted: isTrash,
      version: entry.version,
      payload: null,
      visibleFields: new Set(),
    };
  }
}

function fieldLabel(key) {
  return Object.hasOwn(fieldNames, key) ? fieldNames[key] : key;
}

function fieldSpec(type, key) {
  return snapshot?.types?.find(({ id }) => id === type)?.fields?.find((spec) => spec.name === key);
}

function formatSize(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes / 1024;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
  }
  const rounded = value >= 10 ? value.toFixed(0) : value.toFixed(1).replace(/\.0$/, '');
  return `${rounded} ${units[index]}`;
}

async function requestReveal(entry, isTrash, version, onSuccess, trigger) {
  const revision = viewRevision;
  const requestVersion = version === entry.version ? null : version;
  let reply;
  try {
    reply = await call({
      action: 'reveal',
      target: targetFor(entry),
      version: requestVersion,
      deleted: isTrash,
    });
  } catch {
    toast('无法读取受保护内容，请稍后重试。');
    return;
  }
  if (reply.status === 'auth_required') {
    promptAuth(() => requestReveal(entry, isTrash, version, onSuccess, trigger), trigger);
    return;
  }
  if (reply.status !== 'ok' || !reply.data?.fields) {
    toast(reply.message ?? '无法读取受保护内容，请稍后重试。');
    return;
  }
  if (revision !== viewRevision || selected !== entry.id
    || viewState.entryId !== entry.id || viewState.deleted !== isTrash) return;
  const payload = reply.data;
  const payloadVersion = payload.version ?? version;
  onSuccess(payload, payloadVersion);
}

function rerenderDetail(entry, isTrash, focus, scrollTop) {
  const panel = byId('detail');
  const scroller = panel.querySelector('.detail-content');
  const offset = scrollTop !== undefined ? scrollTop : scroller?.scrollTop ?? 0;
  showDetail(entry, isTrash);
  const next = panel.querySelector('.detail-content');
  if (next) next.scrollTop = offset;
  if (!focus) return;
  if (focus.banner) {
    const banner = panel.querySelector('.history-banner');
    if (banner) {
      banner.focus({ preventScroll: true });
      return;
    }
  }
  if (focus.heading) {
    const heading = byId('detail-heading');
    if (heading) {
      heading.focus({ preventScroll: true });
      return;
    }
  }
  for (const item of panel.querySelectorAll('button[data-field-key], button[data-version]')) {
    if (focus.fieldKey !== undefined
      && item.dataset.fieldKey === focus.fieldKey
      && item.dataset.fieldAction === focus.fieldAction) {
      item.focus({ preventScroll: true });
      return;
    }
    if (focus.version !== undefined && item.dataset.version === String(focus.version)) {
      item.focus({ preventScroll: true });
      return;
    }
  }
}

function protectedDetailRow(entry, isTrash, key, fieldPayload) {
  const row = node('div', 'detail-row');
  const label = node('dt', '', fieldLabel(key));
  if (Object.hasOwn(fieldNames, key)) label.append(node('code', 'field-key', key));
  const value = node('dd', 'protected-value');
  const isBinary = fieldPayload ? fieldPayload.kind === 'binary' : entry.binary_fields.includes(key);
  if (isBinary) {
    value.append(node('span', 'secret-mask', '受保护文件'));
    if (fieldPayload?.kind === 'binary') value.append(node('span', 'help', formatSize(fieldPayload.size)));
    const actions = node('div', 'field-actions');
    const exportButton = button('导出保存', 'button secondary', () => {
      exportField(entry, isTrash, key, exportButton);
    });
    exportButton.dataset.fieldKey = key;
    exportButton.dataset.fieldAction = 'export';
    actions.append(exportButton);
    value.append(actions);
  } else {
    const revealed = viewState.visibleFields.has(key) && fieldPayload?.kind === 'text';
    if (revealed) {
      if (fieldPayload.multiline) value.append(node('pre', 'secret-block', fieldPayload.value));
      else value.append(node('code', 'secret-value', fieldPayload.value));
    } else {
      const mask = node('span', 'secret-mask', '••••••••');
      mask.setAttribute('aria-hidden', 'true');
      value.append(mask, node('span', 'help', '受保护'));
    }
    const spec = fieldSpec(entry.type, key);
    const multiline = Boolean(spec?.multiline)
      || (fieldPayload?.kind === 'text' && fieldPayload.multiline === true);
    const actions = node('div', 'field-actions');
    const toggle = button(revealed ? '隐藏' : '显示', 'button secondary', () => {
      toggleSecretField(entry, isTrash, key, revealed, toggle);
    });
    toggle.dataset.fieldKey = key;
    toggle.dataset.fieldAction = 'toggle';
    const copy = button('复制', 'button secondary', () => {
      copySecretField(entry, isTrash, key, copy);
    });
    copy.dataset.fieldKey = key;
    copy.dataset.fieldAction = 'copy';
    actions.append(toggle, copy);
    if (multiline) {
      const exportButton = button('导出保存', 'button secondary', () => {
        exportField(entry, isTrash, key, exportButton);
      });
      exportButton.dataset.fieldKey = key;
      exportButton.dataset.fieldAction = 'export';
      actions.append(exportButton);
    }
    value.append(actions);
  }
  row.append(label, value);
  return row;
}

function toggleSecretField(entry, isTrash, key, revealed, trigger) {
  if (revealed) {
    viewState.visibleFields.delete(key);
    rerenderDetail(entry, isTrash, { fieldKey: key, fieldAction: 'toggle' });
    return;
  }
  if (viewState.payload?.fields) {
    viewState.visibleFields.add(key);
    rerenderDetail(entry, isTrash, { fieldKey: key, fieldAction: 'toggle' });
    return;
  }
  const expectedVersion = viewState.version;
  requestReveal(entry, isTrash, expectedVersion, (payload, payloadVersion) => {
    if (viewState.entryId !== entry.id || viewState.deleted !== isTrash
      || viewState.version !== expectedVersion) return;
    viewState.payload = payload;
    viewState.version = payloadVersion;
    viewState.visibleFields.add(key);
    rerenderDetail(entry, isTrash, { fieldKey: key, fieldAction: 'toggle' });
  }, trigger);
}

function returnToCurrent(entry, isTrash) {
  viewRevision += 1;
  versionRequest += 1;
  viewState.version = entry.version;
  viewState.payload = null;
  viewState.visibleFields.clear();
  rerenderDetail(entry, isTrash, { heading: true }, 0);
}

function viewHistoricalVersion(entry, isTrash, version, trigger) {
  const token = ++versionRequest;
  viewRevision += 1;
  requestReveal(entry, isTrash, version, (payload, payloadVersion) => {
    if (token !== versionRequest) return;
    viewState.version = payloadVersion;
    viewState.payload = payload;
    viewState.visibleFields.clear();
    rerenderDetail(entry, isTrash, { banner: true }, 0);
  }, trigger);
}

function selectVersion(entry, isTrash, version, trigger) {
  if (version === viewState.version) return;
  if (version === entry.version) returnToCurrent(entry, isTrash);
  else viewHistoricalVersion(entry, isTrash, version, trigger);
}

async function copySecretField(entry, isTrash, key, trigger) {
  const requestVersion = viewState.version === entry.version ? null : viewState.version;
  let reply;
  try {
    reply = await call({
      action: 'copy_secret',
      target: targetFor(entry),
      version: requestVersion,
      field: key,
      deleted: isTrash,
    });
  } catch {
    toast('无法复制该字段，请稍后重试。');
    return;
  }
  if (reply.status === 'auth_required') {
    promptAuth(() => copySecretField(entry, isTrash, key, trigger), trigger);
    return;
  }
  if (reply.status !== 'ok') {
    toast(reply.message ?? '无法复制该字段，请稍后重试。');
    return;
  }
  toast(`已复制 ${fieldLabel(key)}`);
}

async function exportField(entry, isTrash, key, trigger) {
  const requestVersion = viewState.version === entry.version ? null : viewState.version;
  let reply;
  try {
    reply = await call({
      action: 'export_field',
      target: targetFor(entry),
      version: requestVersion,
      field: key,
      deleted: isTrash,
    });
  } catch {
    toast('无法导出该字段，请稍后重试。');
    return;
  }
  if (reply.status === 'auth_required') {
    promptAuth(() => exportField(entry, isTrash, key, trigger), trigger);
    return;
  }
  if (reply.status !== 'ok') {
    toast(reply.message ?? '无法导出该字段，请稍后重试。');
    return;
  }
  if (reply.data?.saved) toast(`已导出 ${fieldLabel(key)}`);
}

function showDetail(entry, isTrash) {
  ensureViewState(entry, isTrash);
  const bar = node('header', 'detail-bar');
  bar.append(node('h2', '', '凭证详情'), button('返回列表', 'button secondary back-detail', closeDetail),
    button('关闭详情', 'button secondary close-detail', closeDetail));

  const content = node('div', 'detail-content');
  const showingHistory = viewState.version !== entry.version;
  const payload = viewState.payload;
  if (showingHistory) {
    const banner = node('div', 'history-banner');
    banner.tabIndex = -1;
    banner.append(
      node('span', '', `正在查看历史版本 v${viewState.version}（只读）`),
      button('返回当前版本', 'button secondary', () => returnToCurrent(entry, isTrash)),
    );
    content.append(banner);
  }

  const identity = node('section', 'identity');
  const heading = node('h2', '', nameOf(entry));
  heading.id = 'detail-heading';
  heading.tabIndex = -1;
  const caption = node('div', 'identity-caption');
  caption.append(heading, node('span', 'identity-type', typeNames[entry.type]));
  const title = node('div', 'identity-title');
  title.append(typeMark(entry.type), caption);
  if (!isTrash) title.append(copyButton(entry));
  identity.append(title);
  if (entry.description) identity.append(node('p', 'description', entry.description));
  if (Object.keys(entry.labels).length) {
    const tags = node('div', 'tags');
    for (const pair of Object.entries(entry.labels)) tags.append(node('span', 'chip', pair.join('=')));
    identity.append(tags);
  }
  content.append(identity);

  const publicFields = [];
  if (showingHistory && payload?.fields) {
    for (const [key, field] of Object.entries(payload.fields)) {
      if (field?.secret) continue;
      publicFields.push([key, field]);
    }
  } else {
    for (const [key, value] of Object.entries(entry.public)) {
      publicFields.push([key, { kind: entry.binary_fields.includes(key) ? 'binary' : 'text', value }]);
    }
  }
  if (publicFields.length) {
    const list = node('dl', 'detail-list');
    for (const [key, field] of publicFields) {
      addDetailRow(list, key, field.kind === 'binary' ? '文件' : field.value);
    }
    content.append(section('公开字段', list));
  }

  const secretKeys = showingHistory && payload?.fields
    ? Object.entries(payload.fields).filter(([, field]) => field?.secret).map(([key]) => key)
    : entry.secret_fields;
  if (secretKeys.length) {
    const list = node('dl', 'detail-list');
    for (const key of secretKeys) {
      list.append(protectedDetailRow(entry, isTrash, key, payload?.fields?.[key]));
    }
    content.append(section('受保护字段', list));
  }

  const versions = node('div', 'version-row');
  if (entry.versions.length > 1) {
    const versionList = node('div', 'version-buttons');
    const ordered = [...entry.versions].sort((a, b) => b - a);
    for (const version of ordered) {
      const active = version === viewState.version;
      const latest = version === entry.version;
      const versionButton = button('', `button secondary version-button${active ? ' selected' : ''}`,
        () => selectVersion(entry, isTrash, version, versionButton));
      versionButton.append(node('span', '', `v${version}`));
      if (latest) versionButton.append(node('span', 'version-current', '当前'));
      versionButton.setAttribute('aria-pressed', String(active));
      if (active) versionButton.setAttribute('aria-current', 'true');
      versionButton.dataset.version = String(version);
      versionList.append(versionButton);
    }
    versions.append(versionList);
  } else {
    versions.append(node('span', 'current-version ref', `v${entry.version}`), node('span', 'help', '当前版本'));
  }
  const date = node('p', 'help', isTrash
    ? `可恢复至 ${formatDate(entry.purge_after)}`
    : `更新于 ${formatDate(entry.updated_at)}`);
  const versionInfo = node('div', 'version-info');
  versionInfo.append(versions);
  if (isTrash) versionInfo.append(node('p', 'help', `移入时间 ${formatDate(entry.updated_at)}`));
  versionInfo.append(date);
  content.append(section('版本记录', versionInfo));
  byId('detail').replaceChildren(bar, content, detailActions(entry, isTrash));
}

function detailActions(entry, isTrash) {
  const actions = node('footer', 'actions detail-actions');
  if (isTrash) {
    const restore = button('恢复凭证', 'button primary', () => openEditor('restore', entry));
    restore.disabled = Date.parse(entry.purge_after) <= Date.now();
    actions.append(restore);
  } else {
    const edit = button('编辑资料', 'button primary edit-entry', () => openEditor('edit', entry));
    edit.title = '编辑资料（Ctrl+E）';
    edit.setAttribute('aria-keyshortcuts', 'Control+E');
    actions.append(
      edit,
      button('替换凭证值', 'button secondary', () => openEditor('rotate', entry)),
      button('移入回收站', 'button danger', () => openEditor('delete', entry)),
    );
  }
  return actions;
}

function section(title, contents) {
  const el = node('section', 'detail-section');
  el.append(node('h3', '', title), contents);
  return el;
}

function addDetailRow(list, key, value, mask) {
  const row = node('div', 'detail-row');
  const label = node('dt', '', Object.hasOwn(fieldNames, key) ? fieldNames[key] : key);
  if (Object.hasOwn(fieldNames, key)) label.append(node('code', 'field-key', key));
  const field = node('dd', mask ? 'protected-value' : '');
  if (mask) field.append(mask, node('span', 'help', value));
  else field.textContent = value;
  row.append(label, field);
  list.append(row);
}

function control(label, el, extra) {
  const wrapper = node('label');
  wrapper.append(node('span', '', label), el);
  if (extra) wrapper.append(node('small', 'help', extra));
  return wrapper;
}

function input({ value = '', placeholder = '', type = 'text', multiline = false } = {}) {
  const field = node(multiline ? 'textarea' : 'input');
  if (multiline) {
    field.rows = 3;
    if (type === 'password') field.classList.add('masked');
  } else {
    field.type = type;
  }
  field.autocomplete = 'off';
  field.spellcheck = false;
  field.placeholder = placeholder;
  field.value = value;
  return field;
}

function checkbox(title) {
  const check = node('input');
  check.type = 'checkbox';
  const label = node('label', 'check');
  label.append(check, node('span', '', title));
  return { check, label };
}

function detailsForm(root, entry) {
  const reference = input({ value: entry?.ref ?? 'jn://', placeholder: 'jn://team/service' });
  reference.required = true;
  const labels = input({
    multiline: true, placeholder: 'env=dev',
    value: Object.entries(entry?.labels ?? {}).map((pair) => pair.join('=')).join('\n'),
  });
  labels.rows = 2;
  const description = input({ value: entry?.description ?? '' });
  description.maxLength = 500;
  root.append(
    control('凭证引用', reference, '引用将用于查找和调用凭证。'),
    control('用途说明', description),
    control('标签', labels, '每行一个标签，例如 env=dev。'),
  );
  return () => ({ reference: reference.value, labels: labels.value.split('\n'), description: description.value });
}

function typePicker() {
  const select = node('select');
  for (const { id } of snapshot.types) select.add(new Option(typeNames[id], id));
  select.value = typeNames[currentTab] ? currentTab : 'api_token';
  return select;
}

function valueControl(spec, rotate) {
  const field = input({
    type: spec.secret ? 'password' : 'text',
    multiline: spec.multiline,
    placeholder: rotate ? '留空以保留原值' : '',
  });
  field.required = spec.required && !rotate;
  const title = fieldNames[spec.name] ?? spec.name;
  const label = spec.required && !rotate ? `${title}（必填）` : title;
  return { field, wrapper: control(label, field) };
}

function creationFields(root) {
  const typed = node('div', 'field-stack');
  const custom = node('div', 'field-stack');
  const type = typePicker();
  const heading = node('h3', 'field-heading', '凭证字段');
  const customRows = [];
  let templateInputs = [];

  function showTemplate() {
    const specs = snapshot.types.find(({ id }) => id === type.value).fields;
    typed.replaceChildren();
    templateInputs = specs.map((spec) => {
      const { field, wrapper } = valueControl(spec, false);
      typed.append(wrapper);
      return [spec.name, field];
    });
  }
  function addCustom(focus = true) {
    const row = node('div', 'field-row custom-field');
    const name = input({ placeholder: 'FIELD_NAME' });
    name.required = true;
    const value = input({ type: 'password', multiline: true });
    value.rows = 2;
    const { check, label } = checkbox('公开');
    check.addEventListener('change', () => { value.classList.toggle('masked', !check.checked); });
    const remove = button('移除', 'button secondary', () => {
      customRows.splice(customRows.indexOf(record), 1);
      row.remove();
    });
    const record = { name, value, check };
    customRows.push(record);
    row.append(control('字段名', name), control('值', value), label, remove);
    custom.append(row);
    if (focus) name.focus();
  }
  type.addEventListener('change', () => {
    showTemplate();
    if (!templateInputs.length && !customRows.length) addCustom(false);
  });
  root.append(control('凭证类型', type), heading, typed, custom,
    button('＋ 添加自定义字段', 'button secondary', () => addCustom()));
  showTemplate();
  if (!templateInputs.length) addCustom(false);
  return () => {
    const fields = Object.create(null);
    const publicFields = [];
    for (const [name, field] of templateInputs) if (field.value !== '') fields[name] = field.value;
    const names = new Set(templateInputs.map(([name]) => name));
    for (const { name, value, check } of customRows) {
      const key = name.value.trim();
      if (names.has(key)) throw new Error('同一个字段名称只能填写一次。');
      names.add(key);
      fields[key] = value.value;
      if (check.checked) publicFields.push(key);
    }
    return { ty: type.value, fields, public: publicFields };
  };
}

function rotationFields(root, entry) {
  const specs = new Map(snapshot.types.find(({ id }) => id === entry.type).fields
    .map((spec) => [spec.name, spec]));
  const names = new Set([...specs.keys(), ...Object.keys(entry.public), ...entry.secret_fields]);
  const inputs = [];
  root.append(node('p', 'help', '保留历史版本。只填写要替换的字段。'));
  if (entry.binary_fields.length) {
    root.append(node('p', 'help', '文件字段会沿用当前版本，可通过命令行替换。'));
  }
  for (const name of names) {
    if (entry.binary_fields.includes(name)) continue;
    const spec = specs.get(name) ?? { name, secret: entry.secret_fields.includes(name), multiline: true };
    const exists = Object.hasOwn(entry.public, name) || entry.secret_fields.includes(name);
    const { field, wrapper } = valueControl(spec, true);
    const row = node('div', 'field-row');
    row.append(wrapper);
    let remove;
    if (exists && !spec.required) {
      const { check, label } = checkbox('清空');
      check.setAttribute('aria-label', `清空 ${fieldNames[name] ?? name}`);
      check.addEventListener('change', () => { field.disabled = check.checked; });
      remove = check;
      row.append(label);
    }
    root.append(row);
    inputs.push({ name, field, remove });
  }
  return () => {
    const entries = inputs.filter(({ field, remove }) => field.value !== '' && !remove?.checked);
    return {
      fields: Object.fromEntries(entries.map(({ name, field }) => [name, field.value])),
      remove: inputs.filter(({ remove }) => remove?.checked).map(({ name }) => name),
    };
  };
}

function targetFor(entry) {
  return { id: entry.id, reference: entry.ref, version: entry.version, updated_at: entry.updated_at };
}

function renderAuthToggle() {
  const toggle = byId('auth-toggle');
  const ready = Boolean(snapshot);
  toggle.hidden = !ready;
  const unlocked = ready && Boolean(snapshot.auth?.unlocked);
  toggle.textContent = unlocked ? '锁定查看' : '验证查看';
  toggle.classList.toggle('unlocked', unlocked);
}

function setAuthError(text) {
  const el = byId('auth-error');
  el.textContent = text;
  el.hidden = !text;
}

function setAuthBusy(value) {
  authBusy = value;
  byId('auth-secret').disabled = value;
  byId('submit-auth').disabled = value;
  byId('cancel-auth').disabled = value;
  byId('close-auth').disabled = value;
  byId('auth-mode-system').disabled = value;
  byId('auth-mode-passphrase').disabled = value;
  byId('submit-auth').textContent = value ? '正在验证…' : '验证';
}

function applyAuthMode() {
  const systemAvailable = Boolean(snapshot?.auth?.system_auth_available);
  if (!systemAvailable) authMode = 'passphrase';
  byId('auth-modes').hidden = !systemAvailable;
  const systemTab = byId('auth-mode-system');
  const passphraseTab = byId('auth-mode-passphrase');
  systemTab.setAttribute('aria-selected', String(authMode === 'system'));
  passphraseTab.setAttribute('aria-selected', String(authMode === 'passphrase'));
  systemTab.tabIndex = authMode === 'system' ? 0 : -1;
  passphraseTab.tabIndex = authMode === 'passphrase' ? 0 : -1;
  const username = snapshot?.auth?.username;
  byId('auth-secret-label').textContent = authMode === 'system'
    ? (username ? `本机登录密码（用户 ${username}）` : '本机登录密码')
    : '凭证库主口令';
  byId('auth-secret').placeholder = authMode === 'system'
    ? '输入当前账户的登录密码'
    : '输入凭证库主口令';
}

function openAuthDialog(action, trigger) {
  if (action) authPending.push(action);
  const dialog = byId('auth-dialog');
  if (dialog.open) return;
  authTrigger = trigger ?? document.activeElement;
  authMode = snapshot?.auth?.system_auth_available ? 'system' : 'passphrase';
  byId('auth-secret').value = '';
  setAuthError('');
  setAuthBusy(false);
  applyAuthMode();
  dialog.showModal();
  byId('auth-secret').focus();
}

function switchAuthMode(mode) {
  if (authBusy) return;
  authMode = mode;
  setAuthError('');
  applyAuthMode();
  byId('auth-secret').value = '';
  byId('auth-secret').focus();
}

function promptAuth(retry, trigger) {
  if (snapshot) {
    if (!snapshot.auth) snapshot.auth = {};
    snapshot.auth.unlocked = false;
  }
  renderAuthToggle();
  openAuthDialog(retry, trigger ?? document.activeElement);
}

async function submitAuth(event) {
  event.preventDefault();
  if (authBusy) return;
  const input = byId('auth-secret');
  let secret = input.value;
  input.value = '';
  setAuthError('');
  setAuthBusy(true);
  let reply;
  try {
    reply = await call({ action: 'unlock', mode: authMode, secret });
  } catch {
    reply = { status: 'error', message: '无法完成验证，请稍后重试。' };
  }
  secret = '';
  if (reply?.status === 'ok') {
    if (snapshot) {
      if (!snapshot.auth) snapshot.auth = {};
      snapshot.auth.unlocked = true;
    }
    const callbacks = authPending.slice();
    authPending = [];
    setAuthBusy(false);
    setAuthError('');
    byId('auth-dialog').close();
    renderAuthToggle();
    for (const callback of callbacks) callback();
    return;
  }
  setAuthBusy(false);
  setAuthError(reply?.message || '验证未通过，请重试。');
  input.focus();
}

async function lockView() {
  const toggle = byId('auth-toggle');
  resetViewState();
  render();
  toggle.disabled = true;
  let reply;
  try {
    reply = await call({ action: 'lock' });
  } catch {
    reply = null;
  }
  toggle.disabled = false;
  if (reply?.status !== 'ok') {
    toast(reply?.message || '无法锁定查看权限，请稍后重试。');
    return;
  }
  if (snapshot) {
    if (!snapshot.auth) snapshot.auth = {};
    snapshot.auth.unlocked = false;
  }
  renderAuthToggle();
  toast('已锁定查看权限');
}

function openEditor(action, entry, entries = []) {
  const root = byId('form-body');
  root.replaceChildren();
  byId('unlock').hidden = true;
  byId('passphrase').value = '';
  byId('passphrase').required = false;
  editorError('');
  const target = entry && targetFor(entry);
  const [title, save] = titles[action];
  byId('editor-title').textContent = title;
  byId('save-editor').textContent = save;
  byId('save-editor').className = `button ${['delete', 'batch_delete', 'purge'].includes(action) ? 'danger' : 'primary'}`;
  let payload;
  if (action === 'create' || action === 'edit') {
    const details = detailsForm(root, entry);
    const fields = action === 'create' ? creationFields(root) : () => ({});
    payload = () => ({ details: details(), ...fields() });
  } else if (action === 'rotate') {
    root.append(node('p', 'confirmation-name', nameOf(entry)));
    payload = rotationFields(root, entry);
  } else if (entries.length) {
    const purge = action === 'purge';
    root.append(node('p', purge ? 'danger-description' : 'help', purge
      ? `将彻底删除以下 ${entries.length} 项凭证及其历史版本。删除后无法从回收站恢复。`
      : `将以下 ${entries.length} 项凭证移入回收站，可在 7 天内恢复。`));
    const list = node('ul', 'batch-confirmation');
    for (const item of entries) list.append(node('li', '', nameOf(item)));
    root.append(list);
    payload = () => ({ targets: entries.map(targetFor) });
  } else {
    root.append(node('p', 'confirmation-name', nameOf(entry)), node('p', action === 'delete' ? 'danger-description' : 'help',
      action === 'delete'
        ? '移入后，使用此引用的命令将无法找到凭证。你可以在 7 天内从回收站恢复。'
        : '恢复后，使用此引用的命令可以再次找到凭证。'));
    payload = () => ({});
  }
  modal = { action, target, payload, busy: false, trigger: document.activeElement };
  byId('editor').showModal();
  (root.querySelector('input') ?? byId('cancel-editor')).focus();
}

function editorError(text) {
  const el = byId('form-error');
  el.textContent = text;
  el.hidden = !text;
}

function busy(value) {
  modal.busy = value;
  byId('editor-fields').disabled = value;
  byId('passphrase').disabled = value;
  byId('close-editor').disabled = value;
  byId('cancel-editor').disabled = value;
  byId('save-editor').disabled = value;
  byId('save-editor').textContent = value ? '正在处理…' : titles[modal.action][1];
}

async function saveEditor(event) {
  event.preventDefault();
  if (modal.busy) return;
  editorError('');
  const passphrase = byId('passphrase');
  try {
    const data = modal.payload();
    busy(true);
    const replyPromise = call({
      action: modal.action, target: modal.target, ...data,
      passphrase: byId('unlock').hidden ? undefined : passphrase.value,
    });
    passphrase.value = '';
    const reply = await replyPromise;
    busy(false);
    if (reply.status === 'passphrase') {
      byId('unlock').hidden = false;
      passphrase.required = true;
      editorError(reply.message ?? '');
      passphrase.focus();
      return;
    }
    if (reply.status !== 'ok') {
      editorError(reply.message ?? '凭证库无法打开，请刷新后重试。');
      return;
    }
    const action = modal.action;
    const batch = action === 'batch_delete' || action === 'purge';
    byId('editor').close();
    if (action === 'restore' || (action === 'create' && data.ty !== currentTab)) {
      changeTab('all', false);
    }
    if (action === 'restore' || action === 'create' || action === 'edit') byId('search').value = '';
    detailOpen = !batch && action !== 'delete';
    await refresh(reply.data.id);
    const message = batch
      ? action === 'purge'
        ? `已彻底删除 ${reply.data.count} 项凭证`
        : `已将 ${reply.data.count} 项凭证移入回收站`
      : titles[action][2];
    toast(reply.data.warning ?? message);
    if (batch) (byId('select-all').disabled ? byId('search') : byId('select-all')).focus();
  } catch (error) {
    if (modal) busy(false);
    editorError(error instanceof Error && error.message === '同一个字段名称只能填写一次。'
      ? error.message : '无法完成保存，请检查凭证库后重试。');
  }
}

function changeTab(tab, update = true) {
  if ((currentTab === 'trash') !== (tab === 'trash')) byId('search').value = '';
  currentTab = tab;
  marked.clear();
  selected = undefined;
  detailOpen = false;
  resetViewState();
  byId('entries').parentElement.scrollTop = 0;
  if (update) render();
}

function navigateResults(event) {
  const results = Array.from(byId('entries').querySelectorAll('.entry'));
  if (!results.length || !['ArrowUp', 'ArrowDown', 'Enter'].includes(event.key)) return;
  const fromSearch = event.target === byId('search');
  if (!fromSearch && !event.target.matches('.entry')) return;
  const index = results.indexOf(event.target);
  if (event.key === 'Enter') {
    if (!fromSearch) return;
    (results.find((result) => result.getAttribute('aria-pressed') === 'true') ?? results[0]).click();
  } else if (fromSearch) {
    results[event.key === 'ArrowUp' ? results.length - 1 : 0].focus();
  } else {
    const offset = event.key === 'ArrowUp' ? -1 : 1;
    if (index === 0 && offset < 0) byId('search').focus();
    else results[Math.min(index + offset, results.length - 1)].focus();
  }
  event.preventDefault();
}

function workspaceShortcuts(event) {
  if (editor.open || authDialog.open || event.isComposing) return;
  const search = byId('search');
  const detail = byId('detail');
  if (event.key === 'Escape') {
    if (event.target === search && search.value) {
      event.preventDefault();
      search.value = '';
      render();
    } else if (detailOpen && detail.contains(document.activeElement)) {
      event.preventDefault();
      closeDetail();
    }
    return;
  }
  if (!event.ctrlKey || event.altKey || event.metaKey) return;
  const key = event.key.toLowerCase();
  if (key === 'f' && !event.shiftKey && !search.disabled) {
    event.preventDefault();
    if (!byId('list-panel').getClientRects().length) {
      detailOpen = false;
      render();
    }
    search.focus();
    search.select();
  } else if (key === 'c' && event.shiftKey) {
    const row = document.activeElement?.closest('.entry-row')
      ?? byId('entries').querySelector('.entry-row.selected');
    const copy = byId('list-panel').getClientRects().length
      ? row?.querySelector('.list-copy')
      : detail.querySelector('.detail-copy');
    if (copy?.getClientRects().length) {
      event.preventDefault();
      copy.click();
    }
  } else if (key === 'e' && !event.shiftKey && event.target !== search && currentTab !== 'trash') {
    document.activeElement?.closest('.entry-row')?.querySelector('.entry')?.click();
    const edit = detail.querySelector('.edit-entry');
    if (edit?.getClientRects().length) {
      event.preventDefault();
      edit.click();
    }
  }
}

const editor = byId('editor');
editor.addEventListener('cancel', (event) => { if (modal.busy) event.preventDefault(); });
editor.addEventListener('close', () => {
  if (editor.open) return;
  byId('form-body').replaceChildren();
  byId('passphrase').value = '';
  if (modal?.trigger?.isConnected) modal.trigger.focus();
  modal = undefined;
});
byId('editor-form').addEventListener('submit', saveEditor);
byId('cancel-editor').addEventListener('click', () => editor.close());
byId('close-editor').addEventListener('click', () => editor.close());
const authDialog = byId('auth-dialog');
authDialog.addEventListener('cancel', (event) => { if (authBusy) event.preventDefault(); });
authDialog.addEventListener('close', () => {
  if (authDialog.open) return;
  byId('auth-secret').value = '';
  setAuthError('');
  authPending = [];
  setAuthBusy(false);
  const trigger = authTrigger;
  authTrigger = null;
  if (trigger?.isConnected) trigger.focus();
});
byId('auth-form').addEventListener('submit', submitAuth);
byId('close-auth').addEventListener('click', () => authDialog.close());
byId('cancel-auth').addEventListener('click', () => authDialog.close());
byId('auth-mode-system').addEventListener('click', () => switchAuthMode('system'));
byId('auth-mode-passphrase').addEventListener('click', () => switchAuthMode('passphrase'));
byId('auth-modes').addEventListener('keydown', (event) => {
  if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
  event.preventDefault();
  const next = authMode === 'system' ? 'passphrase' : 'system';
  switchAuthMode(next);
  byId(next === 'system' ? 'auth-mode-system' : 'auth-mode-passphrase').focus();
});
byId('auth-toggle').addEventListener('click', () => {
  if (!snapshot) return;
  if (snapshot.auth?.unlocked) lockView();
  else openAuthDialog(undefined, byId('auth-toggle'));
});
byId('add').addEventListener('click', () => openEditor('create'));
byId('refresh').addEventListener('click', () => refresh());
byId('select-all').addEventListener('change', (event) => {
  marked.clear();
  if (event.target.checked) for (const entry of visibleEntries) marked.add(entry.id);
  updateSelection();
});
byId('clear-selection').addEventListener('click', () => {
  marked.clear();
  updateSelection();
  byId('select-all').focus();
});
byId('batch-action').addEventListener('click', () => {
  const entries = visibleEntries.filter((entry) => marked.has(entry.id));
  if (entries.length) openEditor(currentTab === 'trash' ? 'purge' : 'batch_delete', undefined, entries);
});
byId('search').addEventListener('input', () => {
  if (selected === null) selected = undefined;
  byId('entries').parentElement.scrollTop = 0;
  render();
});
byId('list-panel').addEventListener('keydown', navigateResults);
document.addEventListener('keydown', workspaceShortcuts);
byId('active-tab').addEventListener('click', () => changeTab('all'));
byId('trash-tab').addEventListener('click', () => changeTab('trash'));
refresh();
