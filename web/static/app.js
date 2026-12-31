import { apiRequest, uploadFileWithProgress } from './api.js';
import {
  escapeHtml,
  formatBytes,
  formatDate,
  baseName,
  isValidBucketName,
  canPreviewText,
  canPreviewImage,
  canPreviewPDF,
  copyText,
  showToast,
} from './utils.js';

const state = {
  user: null,
  s3PublicURL: 'http://localhost:9000',
  region: 'us-east-1',
  view: 'buckets', // buckets | explorer | keys | users | guide
  currentBucket: null,
  prefix: '',
  showVersions: false,
  drawerObject: null,
  drawerTab: 'details',
  uploads: [],
  uploadSeq: 1,
};

const el = (id) => document.getElementById(id);

function init() {
  el('login-form').addEventListener('submit', onLoginSubmit);
  el('logout-btn').addEventListener('click', onLogout);
  el('copy-sidebar-endpoint').addEventListener('click', async () => {
    await copyText(state.s3PublicURL);
    showToast('Endpoint S3 copiado');
  });

  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => {
      closeMobileSidebar();
      navigate(btn.dataset.view);
    });
  });

  el('mobile-open-sidebar').addEventListener('click', () => el('sidebar').classList.add('open'));
  el('mobile-close-sidebar').addEventListener('click', closeMobileSidebar);

  el('modal-close').addEventListener('click', closeModal);
  el('modal-backdrop').addEventListener('click', closeModal);

  el('drawer-close').addEventListener('click', closeDrawer);
  el('drawer-backdrop').addEventListener('click', closeDrawer);
  el('drawer-tab-details').addEventListener('click', () => switchDrawerTab('details'));
  el('drawer-tab-versions').addEventListener('click', () => switchDrawerTab('versions'));

  el('upload-tray-clear').addEventListener('click', () => {
    state.uploads = state.uploads.filter((u) => u.status === 'uploading');
    renderUploadTray();
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (!el('modal').classList.contains('hidden')) closeModal();
      else if (!el('object-drawer').classList.contains('hidden')) closeDrawer();
    }
  });

  bootstrapSession();
}

function closeMobileSidebar() {
  el('sidebar').classList.remove('open');
}

async function bootstrapSession() {
  try {
    const data = await apiRequest('/api/v1/auth/me');
    applySession(data);
    showApp();
    navigate('buckets');
  } catch {
    showLogin();
  }
}

function applySession(data) {
  state.user = data.user;
  state.s3PublicURL = data.s3_public_url || 'http://localhost:9000';
  state.region = data.region || 'us-east-1';

  el('sidebar-endpoint').textContent = state.s3PublicURL;
  el('user-name').textContent = state.user.username;
  el('user-role').textContent = state.user.role === 'admin' ? 'Administrador' : 'Usuário';
  el('user-avatar').textContent = (state.user.username || 'U').slice(0, 1).toUpperCase();

  if (state.user.role === 'admin') {
    el('nav-users').classList.remove('hidden');
  } else {
    el('nav-users').classList.add('hidden');
  }
}

function showLogin() {
  el('app-shell').classList.add('hidden');
  el('login-view').classList.remove('hidden');
  el('login-error').classList.add('hidden');
}

function showApp() {
  el('login-view').classList.add('hidden');
  el('app-shell').classList.remove('hidden');
}

async function onLoginSubmit(e) {
  e.preventDefault();
  const identifier = el('login-identifier').value.trim();
  const password = el('login-password').value;
  const errBox = el('login-error');
  const btn = el('login-submit');
  errBox.classList.add('hidden');
  btn.disabled = true;
  btn.textContent = 'Entrando...';

  try {
    const data = await apiRequest('/api/v1/auth/login', {
      method: 'POST',
      body: { identifier, password },
    });
    el('login-password').value = '';
    applySession(data);
    showApp();
    navigate('buckets');
  } catch (err) {
    errBox.textContent = err.message || 'Falha ao autenticar';
    errBox.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Acessar console';
  }
}

async function onLogout() {
  try {
    await apiRequest('/api/v1/auth/logout', { method: 'POST' });
  } catch {}
  state.user = null;
  state.currentBucket = null;
  closeDrawer();
  closeModal();
  showLogin();
}

function navigate(view, opts = {}) {
  state.view = view;
  document.querySelectorAll('.nav-item').forEach((btn) => {
    const active = btn.dataset.view === (view === 'explorer' ? 'buckets' : view);
    btn.classList.toggle('active', active);
  });

  if (view === 'buckets') {
    state.currentBucket = null;
    state.prefix = '';
    state.showVersions = false;
    renderBucketsView();
  } else if (view === 'explorer') {
    if (opts.bucket) state.currentBucket = opts.bucket;
    if (opts.prefix !== undefined) state.prefix = opts.prefix;
    renderExplorerView();
  } else if (view === 'keys') {
    renderKeysView();
  } else if (view === 'users') {
    renderUsersView();
  } else if (view === 'guide') {
    renderGuideView();
  }
}

function setTopbar(crumb, actionsHtml = '') {
  el('topbar-breadcrumb').textContent = crumb;
  el('topbar-actions').innerHTML = actionsHtml;
}

/* ==================== BUCKETS ==================== */

async function renderBucketsView() {
  setTopbar('Buckets', `<button id="btn-new-bucket-top" type="button" class="btn btn-primary btn-sm">Novo bucket</button>`);
  el('btn-new-bucket-top').addEventListener('click', openCreateBucketModal);

  const main = el('main-content');
  main.innerHTML = `<div class="empty-state"><p>Carregando buckets...</p></div>`;

  try {
    const [stats, bucketsRes] = await Promise.all([
      apiRequest('/api/v1/stats'),
      apiRequest('/api/v1/buckets'),
    ]);
    const buckets = bucketsRes.buckets || [];

    const userTile = state.user.role === 'admin'
      ? `<div class="stat-tile"><div class="stat-label">Usuários</div><div class="stat-value">${stats.user_count ?? 1}</div></div>`
      : '';

    const rowsHtml = buckets.length === 0
      ? `<tr><td colspan="6">
          <div class="empty-state">
            <h3>Nenhum bucket criado ainda</h3>
            <p>Crie seu primeiro bucket S3 para começar a enviar arquivos e gerar links assinados.</p>
            <button id="btn-empty-create-bucket" type="button" class="btn btn-primary">Criar primeiro bucket</button>
          </div>
        </td></tr>`
      : buckets.map((b) => {
          const visBadge = b.is_public
            ? `<span class="badge badge-success">Público</span>`
            : `<span class="badge badge-neutral">Privado</span>`;
          const verBadge = b.versioning_status === 'Enabled'
            ? `<span class="badge badge-accent">Ativo</span>`
            : b.versioning_status === 'Suspended'
              ? `<span class="badge badge-warning">Suspenso</span>`
              : `<span class="badge badge-neutral">Desativado</span>`;
          return `
            <tr>
              <td>
                <button type="button" class="cell-link" data-open-bucket="${escapeHtml(b.name)}">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="hsl(208, 86%, 38%)" stroke-width="1.9"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4.03 3 9 3s9-1.34 9-3V5"/></svg>
                  <span>${escapeHtml(b.name)}</span>
                </button>
              </td>
              <td>${visBadge}</td>
              <td>${verBadge}</td>
              <td class="cell-mono">${b.object_count}</td>
              <td class="cell-mono">${formatBytes(b.total_size)}</td>
              <td class="col-right">
                <div class="row-actions">
                  <button type="button" class="btn btn-secondary btn-sm" data-open-bucket="${escapeHtml(b.name)}">Abrir</button>
                  <button type="button" class="btn btn-danger-ghost btn-sm" data-delete-bucket="${escapeHtml(b.name)}">Excluir</button>
                </div>
              </td>
            </tr>`;
        }).join('');

    main.innerHTML = `
      <div class="page-head">
        <div>
          <h1 class="page-title">Buckets</h1>
          <p class="page-desc">Contêineres compatíveis com a API Amazon S3 (${escapeHtml(state.region)}).</p>
        </div>
      </div>

      <section class="stats-strip" aria-label="Resumo do armazenamento">
        <div class="stat-tile"><div class="stat-label">Buckets</div><div class="stat-value">${stats.bucket_count}</div></div>
        <div class="stat-tile"><div class="stat-label">Objetos ativos</div><div class="stat-value">${stats.object_count}</div></div>
        <div class="stat-tile"><div class="stat-label">Espaço utilizado</div><div class="stat-value">${formatBytes(stats.total_size)}</div></div>
        <div class="stat-tile"><div class="stat-label">Chaves S3</div><div class="stat-value">${stats.access_key_count}</div></div>
        ${userTile}
      </section>

      <section class="panel">
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Nome</th>
                <th>Visibilidade</th>
                <th>Versionamento</th>
                <th>Objetos</th>
                <th>Tamanho</th>
                <th class="col-right">Ações</th>
              </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
      </section>
    `;

    const emptyBtn = el('btn-empty-create-bucket');
    if (emptyBtn) emptyBtn.addEventListener('click', openCreateBucketModal);

    main.querySelectorAll('[data-open-bucket]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const name = btn.dataset.openBucket;
        const found = buckets.find((x) => x.name === name);
        navigate('explorer', { bucket: found || { name }, prefix: '' });
      });
    });
    main.querySelectorAll('[data-delete-bucket]').forEach((btn) => {
      btn.addEventListener('click', () => openDeleteBucketModal(btn.dataset.deleteBucket));
    });
  } catch (err) {
    main.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message)}</div>`;
  }
}

function openCreateBucketModal() {
  openModal('Novo bucket', `
    <div id="create-bucket-err" class="inline-alert inline-alert-danger hidden"></div>
    <form id="create-bucket-form" class="form-stack">
      <label class="field">
        <span class="field-label">Nome do bucket</span>
        <input id="bucket-name-input" type="text" class="input" placeholder="meus-arquivos-prod" required />
        <span id="bucket-name-hint" class="field-hint">3 a 63 caracteres: letras minúsculas, números, pontos ou hífens.</span>
      </label>
      <label class="checkbox-row">
        <input id="bucket-public-input" type="checkbox" />
        <span><strong>Bucket público (leitura)</strong><br><span class="field-hint">Permite download anônimo via GET/HEAD e listagem pública na API S3.</span></span>
      </label>
      <label class="checkbox-row">
        <input id="bucket-versioning-input" type="checkbox" />
        <span><strong>Ativar versionamento</strong><br><span class="field-hint">Mantém histórico de versões anteriores e protege contra exclusões acidentais.</span></span>
      </label>
      <div class="modal-actions">
        <button id="cancel-create-bucket" type="button" class="btn btn-secondary">Cancelar</button>
        <button id="submit-create-bucket" type="submit" class="btn btn-primary">Criar bucket</button>
      </div>
    </form>
  `);

  const nameInput = el('bucket-name-input');
  const hint = el('bucket-name-hint');
  nameInput.focus();
  nameInput.addEventListener('input', () => {
    const val = nameInput.value.trim();
    if (!val) {
      hint.textContent = '3 a 63 caracteres: letras minúsculas, números, pontos ou hífens.';
      hint.style.color = '';
      return;
    }
    if (isValidBucketName(val)) {
      hint.textContent = 'Nome válido para S3.';
      hint.style.color = 'var(--success)';
    } else {
      hint.textContent = 'Use apenas letras minúsculas, números, pontos ou hífens (sem ".." ou formato IP).';
      hint.style.color = 'var(--danger)';
    }
  });

  el('cancel-create-bucket').addEventListener('click', closeModal);
  el('create-bucket-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = nameInput.value.trim();
    const errBox = el('create-bucket-err');
    errBox.classList.add('hidden');
    if (!isValidBucketName(name)) {
      errBox.textContent = 'Nome de bucket inválido pelas regras S3.';
      errBox.classList.remove('hidden');
      return;
    }
    const submit = el('submit-create-bucket');
    submit.disabled = true;
    try {
      const created = await apiRequest('/api/v1/buckets', {
        method: 'POST',
        body: {
          name,
          is_public: el('bucket-public-input').checked,
          versioning_status: el('bucket-versioning-input').checked ? 'Enabled' : 'Unversioned',
        },
      });
      closeModal();
      showToast(`Bucket "${created.name}" criado`);
      renderBucketsView();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
      submit.disabled = false;
    }
  });
}

function openDeleteBucketModal(name) {
  openModal(`Excluir bucket "${name}"`, `
    <div id="del-bucket-err" class="inline-alert inline-alert-danger hidden"></div>
    <p style="margin-top:0;color:var(--text-secondary);">Esta ação remove o bucket da sua conta.</p>
    <label class="checkbox-row">
      <input id="del-bucket-force" type="checkbox" />
      <span><strong>Forçar exclusão com conteúdo</strong><br><span class="field-hint">Apaga permanentemente todos os objetos, versões e uploads em andamento dentro deste bucket.</span></span>
    </label>
    <div class="modal-actions">
      <button id="cancel-del-bucket" type="button" class="btn btn-secondary">Cancelar</button>
      <button id="confirm-del-bucket" type="button" class="btn btn-danger">Excluir bucket</button>
    </div>
  `);
  el('cancel-del-bucket').addEventListener('click', closeModal);
  el('confirm-del-bucket').addEventListener('click', async () => {
    const force = el('del-bucket-force').checked;
    const btn = el('confirm-del-bucket');
    const errBox = el('del-bucket-err');
    errBox.classList.add('hidden');
    btn.disabled = true;
    try {
      await apiRequest(`/api/v1/buckets/${encodeURIComponent(name)}${force ? '?force=true' : ''}`, { method: 'DELETE' });
      closeModal();
      showToast(`Bucket "${name}" excluído`);
      renderBucketsView();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
      btn.disabled = false;
    }
  });
}

/* ==================== BUCKET EXPLORER ==================== */

async function renderExplorerView() {
  const bucketName = state.currentBucket?.name;
  if (!bucketName) {
    navigate('buckets');
    return;
  }

  setTopbar(`Buckets / ${bucketName}`, `
    <button id="btn-back-buckets" type="button" class="btn btn-secondary btn-sm">Voltar</button>
    <button id="btn-bucket-settings" type="button" class="btn btn-secondary btn-sm">Configurações</button>
    <button id="btn-new-folder" type="button" class="btn btn-secondary btn-sm">Nova pasta</button>
    <button id="btn-upload-files" type="button" class="btn btn-primary btn-sm">Enviar arquivos</button>
    <input id="file-input-hidden" type="file" multiple class="hidden" />
  `);
  el('btn-back-buckets').addEventListener('click', () => navigate('buckets'));
  el('btn-bucket-settings').addEventListener('click', openBucketSettingsModal);
  el('btn-new-folder').addEventListener('click', openCreateFolderModal);
  el('btn-upload-files').addEventListener('click', () => el('file-input-hidden').click());
  el('file-input-hidden').addEventListener('change', (e) => {
    if (e.target.files?.length) {
      enqueueUploads(Array.from(e.target.files));
      e.target.value = '';
    }
  });

  const main = el('main-content');
  main.innerHTML = `<div class="empty-state"><p>Carregando objetos...</p></div>`;

  try {
    const bucket = await apiRequest(`/api/v1/buckets/${encodeURIComponent(bucketName)}`);
    state.currentBucket = bucket;

    const listResp = state.showVersions
      ? await apiRequest(`/api/v1/buckets/${encodeURIComponent(bucketName)}/versions?prefix=${encodeURIComponent(state.prefix)}&delimiter=/`)
      : await apiRequest(`/api/v1/buckets/${encodeURIComponent(bucketName)}/objects?prefix=${encodeURIComponent(state.prefix)}&delimiter=/`);

    const visBadge = bucket.is_public
      ? `<span class="badge badge-success">Público</span>`
      : `<span class="badge badge-neutral">Privado</span>`;
    const verBadge = bucket.versioning_status === 'Enabled'
      ? `<span class="badge badge-accent">Versionamento ativo</span>`
      : bucket.versioning_status === 'Suspended'
        ? `<span class="badge badge-warning">Versionamento suspenso</span>`
        : `<span class="badge badge-neutral">Sem versionamento</span>`;

    const breadcrumbs = buildBreadcrumbs(bucket.name, state.prefix);
    const tableBody = state.showVersions
      ? buildVersionsTableRows(listResp)
      : buildObjectsTableRows(listResp);

    main.innerHTML = `
      <div class="page-head">
        <div>
          <h1 class="page-title">${escapeHtml(bucket.name)}</h1>
          <p class="page-desc" style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:6px;">
            ${visBadge} ${verBadge}
            <span class="cell-mono">${bucket.object_count} ${bucket.object_count === 1 ? 'objeto' : 'objetos'} · ${formatBytes(bucket.total_size)}</span>
          </p>
        </div>
      </div>

      <div id="drop-zone" class="drop-hint">
        <div class="drop-hint-text">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="hsl(208, 86%, 38%)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
          <span>Arraste e solte arquivos aqui para enviar para <code style="font-family:var(--font-mono);color:var(--text);">/${escapeHtml(state.prefix)}</code> (multipart automático ≥ 5 MB).</span>
        </div>
        <button id="btn-drop-select" type="button" class="btn btn-secondary btn-sm">Selecionar arquivos</button>
      </div>

      <section class="panel">
        <div class="panel-toolbar">
          <div class="breadcrumbs">${breadcrumbs}</div>
          <div class="toolbar-group">
            <label class="toggle-label">
              <input id="toggle-show-versions" type="checkbox" ${state.showVersions ? 'checked' : ''} />
              <span>Mostrar versões</span>
            </label>
          </div>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Chave / Nome</th>
                ${state.showVersions ? '<th>Versão</th>' : ''}
                <th>Tamanho</th>
                <th>Modificado em</th>
                <th class="col-right">Ações</th>
              </tr>
            </thead>
            <tbody>${tableBody}</tbody>
          </table>
        </div>
      </section>
    `;

    el('btn-drop-select').addEventListener('click', () => el('file-input-hidden').click());
    el('toggle-show-versions').addEventListener('change', (e) => {
      state.showVersions = e.target.checked;
      renderExplorerView();
    });

    const dz = el('drop-zone');
    ['dragenter', 'dragover'].forEach((ev) => {
      dz.addEventListener(ev, (e) => {
        e.preventDefault();
        dz.classList.add('drag-active');
      });
    });
    ['dragleave', 'drop'].forEach((ev) => {
      dz.addEventListener(ev, (e) => {
        e.preventDefault();
        dz.classList.remove('drag-active');
      });
    });
    dz.addEventListener('drop', (e) => {
      if (e.dataTransfer?.files?.length) {
        enqueueUploads(Array.from(e.dataTransfer.files));
      }
    });

    main.querySelectorAll('[data-prefix]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.prefix = btn.dataset.prefix;
        renderExplorerView();
      });
    });

    main.querySelectorAll('[data-inspect-key]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.dataset.inspectKey;
        const vid = btn.dataset.inspectVersion || '';
        const list = state.showVersions ? (listResp.versions || []) : (listResp.objects || []);
        const obj = list.find((o) => o.key === key && (!vid || o.version_id === vid));
        if (obj) openObjectDrawer(obj);
      });
    });

    main.querySelectorAll('[data-download-key]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.dataset.downloadKey;
        const vid = btn.dataset.downloadVersion || '';
        const url = `/api/v1/buckets/${encodeURIComponent(bucket.name)}/objects/download?key=${encodeURIComponent(key)}${vid ? `&versionId=${encodeURIComponent(vid)}` : ''}`;
        window.open(url, '_blank');
      });
    });

    main.querySelectorAll('[data-delete-key]').forEach((btn) => {
      btn.addEventListener('click', () => {
        deleteObjectAction(btn.dataset.deleteKey, btn.dataset.deleteVersion || '');
      });
    });
  } catch (err) {
    main.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message)}</div>`;
  }
}

function buildBreadcrumbs(bucketName, prefix) {
  let html = `<button type="button" class="crumb-btn ${prefix === '' ? 'current' : ''}" data-prefix="">${escapeHtml(bucketName)}</button>`;
  if (!prefix) return html;
  const parts = prefix.split('/').filter(Boolean);
  let acc = '';
  parts.forEach((p, idx) => {
    acc += p + '/';
    const isLast = idx === parts.length - 1;
    html += `<span class="crumb-sep">/</span><button type="button" class="crumb-btn ${isLast ? 'current' : ''}" data-prefix="${escapeHtml(acc)}">${escapeHtml(p)}</button>`;
  });
  return html;
}

function buildObjectsTableRows(resp) {
  const prefixes = resp.common_prefixes || [];
  const objects = (resp.objects || []).filter((o) => !(o.key === state.prefix && o.size === 0));
  if (prefixes.length === 0 && objects.length === 0) {
    return `<tr><td colspan="4"><div class="empty-state"><h3>Esta pasta está vazia</h3><p>Arraste arquivos acima ou clique em "Enviar arquivos".</p></div></td></tr>`;
  }
  const folderRows = prefixes.map((cp) => {
    const label = baseName(cp) + '/';
    return `
      <tr>
        <td>
          <button type="button" class="cell-link" data-prefix="${escapeHtml(cp)}">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="hsl(208, 70%, 90%)" stroke="hsl(208, 86%, 38%)" stroke-width="1.8"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
            <span>${escapeHtml(label)}</span>
          </button>
        </td>
        <td class="cell-mono">—</td>
        <td class="cell-mono">—</td>
        <td class="col-right">
          <button type="button" class="btn btn-secondary btn-sm" data-prefix="${escapeHtml(cp)}">Abrir</button>
        </td>
      </tr>`;
  }).join('');

  const objRows = objects.map((obj) => {
    const label = obj.key.startsWith(state.prefix) ? obj.key.slice(state.prefix.length) : obj.key;
    return `
      <tr>
        <td>
          <button type="button" class="cell-link" data-inspect-key="${escapeHtml(obj.key)}">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
            <span>${escapeHtml(label)}</span>
          </button>
        </td>
        <td class="cell-mono">${formatBytes(obj.size)}</td>
        <td class="cell-mono">${formatDate(obj.created_at)}</td>
        <td class="col-right">
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-sm" data-inspect-key="${escapeHtml(obj.key)}">Detalhes</button>
            <button type="button" class="btn btn-secondary btn-sm" data-download-key="${escapeHtml(obj.key)}">Baixar</button>
            <button type="button" class="btn btn-danger-ghost btn-sm" data-delete-key="${escapeHtml(obj.key)}">Excluir</button>
          </div>
        </td>
      </tr>`;
  }).join('');

  return folderRows + objRows;
}

function buildVersionsTableRows(resp) {
  const prefixes = resp.common_prefixes || [];
  const entries = [
    ...(resp.versions || []).map((v) => ({ ...v, kind: 'version' })),
    ...(resp.delete_markers || []).map((d) => ({ ...d, kind: 'delete_marker' })),
  ].sort((a, b) => {
    if (a.key !== b.key) return a.key < b.key ? -1 : 1;
    return new Date(b.created_at) - new Date(a.created_at);
  });

  if (prefixes.length === 0 && entries.length === 0) {
    return `<tr><td colspan="5"><div class="empty-state"><h3>Nenhuma versão encontrada</h3><p>Este prefixo ainda não possui histórico.</p></div></td></tr>`;
  }

  const folderRows = prefixes.map((cp) => `
    <tr>
      <td><button type="button" class="cell-link" data-prefix="${escapeHtml(cp)}">${escapeHtml(baseName(cp) + '/')}</button></td>
      <td class="cell-mono">—</td>
      <td class="cell-mono">—</td>
      <td class="cell-mono">—</td>
      <td class="col-right"><button type="button" class="btn btn-secondary btn-sm" data-prefix="${escapeHtml(cp)}">Abrir</button></td>
    </tr>`).join('');

  const itemRows = entries.map((item) => {
    const label = item.key.startsWith(state.prefix) ? item.key.slice(state.prefix.length) : item.key;
    const isDM = item.kind === 'delete_marker' || item.is_delete_marker;
    const badge = isDM
      ? `<span class="badge badge-danger">Delete Marker</span>`
      : item.is_latest
        ? `<span class="badge badge-success">Atual</span>`
        : `<span class="badge badge-neutral">Anterior</span>`;
    return `
      <tr>
        <td>
          ${isDM
            ? `<span class="cell-primary" style="color:var(--text-muted);">${escapeHtml(label)}</span>`
            : `<button type="button" class="cell-link" data-inspect-key="${escapeHtml(item.key)}" data-inspect-version="${escapeHtml(item.version_id)}">${escapeHtml(label)}</button>`}
        </td>
        <td>${badge} <code class="cell-mono">${escapeHtml(item.version_id.slice(0, 10))}</code></td>
        <td class="cell-mono">${isDM ? '—' : formatBytes(item.size)}</td>
        <td class="cell-mono">${formatDate(item.created_at)}</td>
        <td class="col-right">
          <div class="row-actions">
            ${!isDM ? `<button type="button" class="btn btn-secondary btn-sm" data-download-key="${escapeHtml(item.key)}" data-download-version="${escapeHtml(item.version_id)}">Baixar</button>` : ''}
            <button type="button" class="btn btn-danger-ghost btn-sm" data-delete-key="${escapeHtml(item.key)}" data-delete-version="${escapeHtml(item.version_id)}">Remover versão</button>
          </div>
        </td>
      </tr>`;
  }).join('');

  return folderRows + itemRows;
}

function openBucketSettingsModal() {
  const b = state.currentBucket;
  openModal(`Configurações — ${b.name}`, `
    <div id="settings-err" class="inline-alert inline-alert-danger hidden"></div>
    <form id="bucket-settings-form" class="form-stack">
      <label class="field">
        <span class="field-label">Visibilidade do bucket</span>
        <select id="settings-visibility" class="select">
          <option value="private" ${!b.is_public ? 'selected' : ''}>Privado (somente autenticado)</option>
          <option value="public" ${b.is_public ? 'selected' : ''}>Público (leitura anônima liberada)</option>
        </select>
      </label>
      <label class="field">
        <span class="field-label">Versionamento de objetos</span>
        <select id="settings-versioning" class="select">
          ${b.versioning_status === 'Unversioned' ? '<option value="Unversioned" selected>Desativado (nunca habilitado)</option>' : ''}
          <option value="Enabled" ${b.versioning_status === 'Enabled' ? 'selected' : ''}>Ativo (Enabled)</option>
          <option value="Suspended" ${b.versioning_status === 'Suspended' ? 'selected' : ''}>Suspenso (Suspended)</option>
        </select>
        <span class="field-hint">Após ativado, o versionamento só pode alternar entre Ativo e Suspenso (padrão S3).</span>
      </label>
      <div class="modal-actions">
        <button id="cancel-settings" type="button" class="btn btn-secondary">Cancelar</button>
        <button id="save-settings" type="submit" class="btn btn-primary">Salvar alterações</button>
      </div>
    </form>
  `);
  el('cancel-settings').addEventListener('click', closeModal);
  el('bucket-settings-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errBox = el('settings-err');
    errBox.classList.add('hidden');
    const isPublic = el('settings-visibility').value === 'public';
    const ver = el('settings-versioning').value;
    const payload = { is_public: isPublic };
    if (ver === 'Enabled' || ver === 'Suspended') {
      payload.versioning_status = ver;
    }
    try {
      state.currentBucket = await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}`, {
        method: 'PATCH',
        body: payload,
      });
      closeModal();
      showToast('Configurações do bucket atualizadas');
      renderExplorerView();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
    }
  });
}

function openCreateFolderModal() {
  openModal('Nova pasta', `
    <form id="folder-form" class="form-stack">
      <label class="field">
        <span class="field-label">Nome da pasta</span>
        <input id="folder-name-input" type="text" class="input" placeholder="relatorios/2026" required />
        <span class="field-hint">Será criada em <code style="font-family:var(--font-mono);">/${escapeHtml(state.prefix)}</code> como prefixo S3.</span>
      </label>
      <div class="modal-actions">
        <button id="cancel-folder" type="button" class="btn btn-secondary">Cancelar</button>
        <button id="submit-folder" type="submit" class="btn btn-primary">Criar pasta</button>
      </div>
    </form>
  `);
  el('folder-name-input').focus();
  el('cancel-folder').addEventListener('click', closeModal);
  el('folder-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const raw = el('folder-name-input').value.trim().replace(/^\/+/, '');
    if (!raw) return;
    try {
      await apiRequest(`/api/v1/buckets/${encodeURIComponent(state.currentBucket.name)}/objects/folder`, {
        method: 'POST',
        body: { path: state.prefix + raw },
      });
      closeModal();
      showToast('Pasta criada');
      renderExplorerView();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });
}

async function enqueueUploads(files) {
  const bucketName = state.currentBucket.name;
  const prefix = state.prefix;
  const tasks = files.map((file) => {
    const item = {
      id: state.uploadSeq++,
      name: file.name,
      size: file.size,
      progress: 0,
      status: 'uploading',
      error: '',
    };
    state.uploads.unshift(item);
    return { item, file, key: prefix + file.name };
  });
  renderUploadTray();

  for (const t of tasks) {
    try {
      await uploadFileWithProgress(bucketName, t.key, t.file, (pct) => {
        t.item.progress = pct;
        renderUploadTray();
      });
      t.item.progress = 100;
      t.item.status = 'done';
    } catch (err) {
      t.item.status = 'error';
      t.item.error = err.message;
      showToast(`Erro ao enviar ${t.item.name}: ${err.message}`, 'error');
    }
    renderUploadTray();
  }
  showToast(tasks.length === 1 ? 'Upload concluído' : `${tasks.length} uploads processados`);
  if (state.view === 'explorer' && state.currentBucket?.name === bucketName) {
    renderExplorerView();
  }
}

function renderUploadTray() {
  const tray = el('upload-tray');
  if (state.uploads.length === 0) {
    tray.classList.add('hidden');
    return;
  }
  tray.classList.remove('hidden');
  const active = state.uploads.filter((u) => u.status === 'uploading').length;
  el('upload-tray-title').textContent = active > 0 ? `Enviando (${active})...` : `Uploads (${state.uploads.length})`;
  el('upload-tray-list').innerHTML = state.uploads.map((u) => `
    <div class="upload-item">
      <div class="upload-item-row">
        <span class="upload-name" title="${escapeHtml(u.name)}">${escapeHtml(u.name)}</span>
        <span class="cell-mono">${u.status === 'error' ? 'Erro' : `${u.progress}%`}</span>
      </div>
      <div class="progress-track">
        <div class="progress-fill ${u.status}" style="width:${u.progress}%"></div>
      </div>
      ${u.error ? `<div style="color:var(--danger);font-size:11.5px;margin-top:4px;">${escapeHtml(u.error)}</div>` : ''}
    </div>
  `).join('');
}

async function deleteObjectAction(key, versionId = '') {
  const msg = versionId
    ? `Excluir permanentemente a versão "${versionId.slice(0, 12)}" de "${key}"?`
    : `Excluir o objeto "${key}"?`;
  if (!window.confirm(msg)) return;
  try {
    const q = `key=${encodeURIComponent(key)}${versionId ? `&versionId=${encodeURIComponent(versionId)}` : ''}`;
    const res = await apiRequest(`/api/v1/buckets/${encodeURIComponent(state.currentBucket.name)}/objects?${q}`, { method: 'DELETE' });
    showToast(res.delete_marker_created ? 'Delete Marker criado (versionamento ativo)' : 'Objeto excluído');
    if (state.drawerObject?.key === key && (!versionId || state.drawerObject?.version_id === versionId)) {
      closeDrawer();
    }
    renderExplorerView();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

/* ==================== OBJECT DRAWER ==================== */

function openObjectDrawer(obj) {
  state.drawerObject = obj;
  state.drawerTab = 'details';
  el('drawer-title').textContent = baseName(obj.key);
  el('drawer-subtitle').textContent = obj.key;
  el('drawer-backdrop').classList.remove('hidden');
  el('object-drawer').classList.remove('hidden');
  switchDrawerTab('details');
}

function closeDrawer() {
  el('drawer-backdrop').classList.add('hidden');
  el('object-drawer').classList.add('hidden');
  state.drawerObject = null;
}

function switchDrawerTab(tab) {
  state.drawerTab = tab;
  el('drawer-tab-details').classList.toggle('active', tab === 'details');
  el('drawer-tab-versions').classList.toggle('active', tab === 'versions');
  if (tab === 'details') renderDrawerDetails();
  else renderDrawerVersions();
}

async function renderDrawerDetails() {
  const obj = state.drawerObject;
  const bucketName = state.currentBucket.name;
  const body = el('drawer-body');
  const dlUrl = `/api/v1/buckets/${encodeURIComponent(bucketName)}/objects/download?key=${encodeURIComponent(obj.key)}&versionId=${encodeURIComponent(obj.version_id)}`;
  const inlineUrl = `${dlUrl}&inline=1`;

  let previewHtml = '';
  if (canPreviewImage(obj.content_type, obj.key)) {
    previewHtml = `<div class="preview-box"><img src="${inlineUrl}" alt="${escapeHtml(obj.key)}" /></div>`;
  } else if (canPreviewPDF(obj.content_type, obj.key)) {
    previewHtml = `<div class="preview-box"><iframe src="${inlineUrl}" title="${escapeHtml(obj.key)}"></iframe></div>`;
  } else if (canPreviewText(obj.content_type, obj.key) && obj.size <= 512 * 1024) {
    previewHtml = `<div class="preview-box"><pre id="text-preview-slot">Carregando prévia...</pre></div>`;
  }

  const publicUrlHtml = state.currentBucket.is_public
    ? `<div class="inline-alert inline-alert-info" style="word-break:break-all;">
        <strong>URL pública:</strong> <a href="${escapeHtml(state.s3PublicURL + '/' + bucketName + '/' + obj.key)}" target="_blank" rel="noopener">${escapeHtml(state.s3PublicURL + '/' + bucketName + '/' + obj.key)}</a>
      </div>`
    : '';

  body.innerHTML = `
    ${previewHtml}
    ${publicUrlHtml}

    <div class="meta-grid">
      <div class="meta-key">Chave</div><div class="meta-val cell-mono">${escapeHtml(obj.key)}</div>
      <div class="meta-key">Tamanho</div><div class="meta-val cell-mono">${formatBytes(obj.size)} (${obj.size} B)</div>
      <div class="meta-key">Tipo MIME</div><div class="meta-val cell-mono">${escapeHtml(obj.content_type)}</div>
      <div class="meta-key">ETag</div><div class="meta-val cell-mono">${escapeHtml(obj.etag)}</div>
      <div class="meta-key">Versão</div><div class="meta-val cell-mono">${escapeHtml(obj.version_id)}</div>
      <div class="meta-key">Criado em</div><div class="meta-val">${formatDate(obj.created_at)}</div>
    </div>

    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:18px;">
      <a href="${dlUrl}" class="btn btn-primary btn-sm" style="text-decoration:none;">Baixar arquivo</a>
      <button id="drawer-delete-btn" type="button" class="btn btn-danger-ghost btn-sm">Excluir</button>
    </div>

    <hr class="section-divider" />
    <h3 class="section-heading">Gerar Presigned URL</h3>
    <div class="form-stack">
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
        <label class="field">
          <span class="field-label">Operação</span>
          <select id="presign-method" class="select">
            <option value="GET">GET (Download)</option>
            <option value="PUT">PUT (Upload)</option>
          </select>
        </label>
        <label class="field">
          <span class="field-label">Expiração</span>
          <select id="presign-expires" class="select">
            <option value="300">5 minutos</option>
            <option value="900" selected>15 minutos</option>
            <option value="3600">1 hora</option>
            <option value="86400">24 horas</option>
            <option value="604800">7 dias</option>
          </select>
        </label>
      </div>
      <button id="btn-generate-presign" type="button" class="btn btn-secondary">Gerar link temporário assinado</button>
      <div id="presign-output"></div>
    </div>
  `;

  el('drawer-delete-btn').addEventListener('click', () => deleteObjectAction(obj.key));

  const textSlot = el('text-preview-slot');
  if (textSlot) {
    try {
      const resp = await fetch(inlineUrl, { credentials: 'same-origin' });
      if (resp.ok) {
        const text = await resp.text();
        textSlot.textContent = text.slice(0, 20000);
      } else {
        textSlot.textContent = 'Não foi possível carregar a prévia.';
      }
    } catch {
      textSlot.textContent = 'Erro ao carregar a prévia.';
    }
  }

  el('btn-generate-presign').addEventListener('click', async () => {
    const out = el('presign-output');
    out.innerHTML = '';
    try {
      const method = el('presign-method').value;
      const expires_seconds = Number(el('presign-expires').value);
      const res = await apiRequest(`/api/v1/buckets/${encodeURIComponent(bucketName)}/objects/presign`, {
        method: 'POST',
        body: {
          key: obj.key,
          method,
          expires_seconds,
          version_id: method === 'GET' ? obj.version_id : '',
        },
      });
      out.innerHTML = `
        <div class="presign-result">
          <div class="secret-box">
            <code id="presign-url-text">${escapeHtml(res.url)}</code>
            <button id="btn-copy-presign" type="button" class="btn btn-secondary btn-sm">Copiar</button>
          </div>
          <span class="field-hint">Expira em ${formatDate(res.expires_at)} (${escapeHtml(res.method)}).</span>
        </div>
      `;
      el('btn-copy-presign').addEventListener('click', async () => {
        await copyText(res.url);
        showToast('Presigned URL copiada');
      });
    } catch (err) {
      out.innerHTML = `<div class="inline-alert inline-alert-warning" style="margin-top:8px;">${escapeHtml(err.message)}</div>`;
    }
  });
}

async function renderDrawerVersions() {
  const obj = state.drawerObject;
  const bucketName = state.currentBucket.name;
  const body = el('drawer-body');
  body.innerHTML = `<p style="color:var(--text-secondary);">Carregando histórico...</p>`;

  try {
    const resp = await apiRequest(`/api/v1/buckets/${encodeURIComponent(bucketName)}/versions?prefix=${encodeURIComponent(obj.key)}`);
    const entries = [
      ...(resp.versions || []).filter((v) => v.key === obj.key).map((v) => ({ ...v, isDM: false })),
      ...(resp.delete_markers || []).filter((d) => d.key === obj.key).map((d) => ({ ...d, isDM: true })),
    ].sort((a, b) => new Date(b.created_at) - new Date(a.created_at));

    if (entries.length === 0) {
      body.innerHTML = `<p style="color:var(--text-secondary);">Sem versões registradas.</p>`;
      return;
    }

    body.innerHTML = entries.map((v) => {
      const badge = v.isDM
        ? `<span class="badge badge-danger">Delete Marker</span>`
        : v.is_latest
          ? `<span class="badge badge-success">Versão Atual</span>`
          : `<span class="badge badge-neutral">Versão Anterior</span>`;
      const dlUrl = `/api/v1/buckets/${encodeURIComponent(bucketName)}/objects/download?key=${encodeURIComponent(obj.key)}&versionId=${encodeURIComponent(v.version_id)}`;
      return `
        <div class="version-row">
          <div class="version-row-top">
            ${badge}
            <span class="cell-mono">${formatDate(v.created_at)}</span>
          </div>
          <div class="cell-mono">ID: ${escapeHtml(v.version_id)}</div>
          ${!v.isDM ? `<div class="cell-mono" style="margin-top:2px;">Tamanho: ${formatBytes(v.size)} · ETag: ${escapeHtml(v.etag)}</div>` : ''}
          <div class="version-actions">
            ${!v.isDM ? `<a href="${dlUrl}" class="btn btn-secondary btn-sm" style="text-decoration:none;">Baixar</a>` : ''}
            ${!v.isDM && !v.is_latest ? `<button type="button" class="btn btn-secondary btn-sm" data-restore-vid="${escapeHtml(v.version_id)}">Restaurar</button>` : ''}
            <button type="button" class="btn btn-danger-ghost btn-sm" data-del-vid="${escapeHtml(v.version_id)}">Excluir definitivamente</button>
          </div>
        </div>
      `;
    }).join('');

    body.querySelectorAll('[data-restore-vid]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiRequest(`/api/v1/buckets/${encodeURIComponent(bucketName)}/objects/restore`, {
            method: 'POST',
            body: { key: obj.key, version_id: btn.dataset.restoreVid },
          });
          showToast('Versão restaurada como atual');
          renderDrawerVersions();
          renderExplorerView();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });

    body.querySelectorAll('[data-del-vid]').forEach((btn) => {
      btn.addEventListener('click', () => deleteObjectAction(obj.key, btn.dataset.delVid));
    });
  } catch (err) {
    body.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message)}</div>`;
  }
}

/* ==================== ACCESS KEYS ==================== */

async function renderKeysView() {
  setTopbar('Chaves de Acesso', `<button id="btn-new-key" type="button" class="btn btn-primary btn-sm">Nova chave S3</button>`);
  el('btn-new-key').addEventListener('click', openCreateKeyModal);

  const main = el('main-content');
  main.innerHTML = `<div class="empty-state"><p>Carregando chaves...</p></div>`;

  try {
    const resp = await apiRequest('/api/v1/access-keys');
    const keys = resp.access_keys || [];

    const rowsHtml = keys.length === 0
      ? `<tr><td colspan="6"><div class="empty-state"><h3>Nenhuma chave S3 gerada</h3><p>Gere um par Access Key / Secret Key para conectar AWS CLI, rclone ou SDKs.</p><button id="btn-empty-new-key" type="button" class="btn btn-primary">Criar chave de acesso</button></div></td></tr>`
      : keys.map((k) => `
          <tr>
            <td class="cell-primary">${escapeHtml(k.name || 'Sem descrição')}</td>
            <td class="cell-mono">${escapeHtml(k.access_key_id)}</td>
            <td>${escapeHtml(k.username || state.user.username)}</td>
            <td>${k.is_active ? '<span class="badge badge-success">Ativa</span>' : '<span class="badge badge-neutral">Inativa</span>'}</td>
            <td class="cell-mono">${k.last_used_at ? formatDate(k.last_used_at) : 'Nunca'}</td>
            <td class="col-right">
              <div class="row-actions">
                <button type="button" class="btn btn-secondary btn-sm" data-toggle-key="${escapeHtml(k.id)}" data-active="${k.is_active ? '0' : '1'}">${k.is_active ? 'Desativar' : 'Ativar'}</button>
                <button type="button" class="btn btn-danger-ghost btn-sm" data-delete-key-id="${escapeHtml(k.id)}">Revogar</button>
              </div>
            </td>
          </tr>
        `).join('');

    main.innerHTML = `
      <div class="page-head">
        <div>
          <h1 class="page-title">Chaves de Acesso S3</h1>
          <p class="page-desc">Credenciais compatíveis com AWS Signature V4. A Secret Key é exibida apenas uma vez na criação.</p>
        </div>
      </div>

      <section class="panel">
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Descrição</th>
                <th>Access Key ID</th>
                <th>Usuário</th>
                <th>Status</th>
                <th>Último uso</th>
                <th class="col-right">Ações</th>
              </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
      </section>
    `;

    const emptyBtn = el('btn-empty-new-key');
    if (emptyBtn) emptyBtn.addEventListener('click', openCreateKeyModal);

    main.querySelectorAll('[data-toggle-key]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiRequest(`/api/v1/access-keys/${btn.dataset.toggleKey}`, {
            method: 'PATCH',
            body: { is_active: btn.dataset.active === '1' },
          });
          showToast('Status da chave atualizado');
          renderKeysView();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });

    main.querySelectorAll('[data-delete-key-id]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (!window.confirm('Revogar permanentemente esta chave de acesso?')) return;
        try {
          await apiRequest(`/api/v1/access-keys/${btn.dataset.deleteKeyId}`, { method: 'DELETE' });
          showToast('Chave revogada');
          renderKeysView();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });
  } catch (err) {
    main.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message)}</div>`;
  }
}

function openCreateKeyModal() {
  openModal('Nova chave de acesso S3', `
    <form id="create-key-form" class="form-stack">
      <label class="field">
        <span class="field-label">Descrição da chave</span>
        <input id="key-name-input" type="text" class="input" placeholder="Ex.: CLI notebook, Backup servidor" required />
      </label>
      <div class="modal-actions">
        <button id="cancel-create-key" type="button" class="btn btn-secondary">Cancelar</button>
        <button id="submit-create-key" type="submit" class="btn btn-primary">Gerar credenciais</button>
      </div>
    </form>
  `);
  el('key-name-input').focus();
  el('cancel-create-key').addEventListener('click', closeModal);
  el('create-key-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = el('key-name-input').value.trim();
    try {
      const res = await apiRequest('/api/v1/access-keys', { method: 'POST', body: { name } });
      const ak = res.access_key.access_key_id;
      const sk = res.secret_access_key;
      const cliSnippet = `aws configure set aws_access_key_id ${ak}\naws configure set aws_secret_access_key ${sk}\naws configure set region ${state.region}\naws --endpoint-url ${state.s3PublicURL} s3 ls`;

      openModal('Credenciais geradas', `
        <div class="inline-alert inline-alert-warning">
          <strong>Guarde a Secret Access Key agora.</strong> Por segurança, ela não poderá ser visualizada novamente depois que você fechar esta janela.
        </div>
        <div class="form-stack">
          <div class="field">
            <span class="field-label">Access Key ID</span>
            <div class="secret-box">
              <code id="created-ak">${escapeHtml(ak)}</code>
              <button id="copy-ak" type="button" class="btn btn-secondary btn-sm">Copiar</button>
            </div>
          </div>
          <div class="field">
            <span class="field-label">Secret Access Key</span>
            <div class="secret-box">
              <code id="created-sk">${escapeHtml(sk)}</code>
              <button id="copy-sk" type="button" class="btn btn-secondary btn-sm">Copiar</button>
            </div>
          </div>
          <div class="field">
            <span class="field-label">Configuração rápida (AWS CLI)</span>
            <pre class="code-block" style="border-radius:var(--radius-sm);">${escapeHtml(cliSnippet)}</pre>
          </div>
          <div class="modal-actions">
            <button id="copy-cli-snippet" type="button" class="btn btn-secondary">Copiar comando</button>
            <button id="done-create-key" type="button" class="btn btn-primary">Já salvei as chaves</button>
          </div>
        </div>
      `);
      el('copy-ak').addEventListener('click', async () => { await copyText(ak); showToast('Access Key copiada'); });
      el('copy-sk').addEventListener('click', async () => { await copyText(sk); showToast('Secret Key copiada'); });
      el('copy-cli-snippet').addEventListener('click', async () => { await copyText(cliSnippet); showToast('Snippet copiado'); });
      el('done-create-key').addEventListener('click', () => { closeModal(); renderKeysView(); });
    } catch (err) {
      showToast(err.message, 'error');
    }
  });
}

/* ==================== USERS (ADMIN) ==================== */

async function renderUsersView() {
  setTopbar('Usuários', `<button id="btn-new-user" type="button" class="btn btn-primary btn-sm">Novo usuário</button>`);
  el('btn-new-user').addEventListener('click', openCreateUserModal);

  const main = el('main-content');
  main.innerHTML = `<div class="empty-state"><p>Carregando usuários...</p></div>`;

  try {
    const resp = await apiRequest('/api/v1/users');
    const users = resp.users || [];

    const rowsHtml = users.map((u) => `
      <tr>
        <td class="cell-primary">${escapeHtml(u.username)}</td>
        <td class="cell-mono">${escapeHtml(u.email)}</td>
        <td>${u.role === 'admin' ? '<span class="badge badge-accent">Admin</span>' : '<span class="badge badge-neutral">Usuário</span>'}</td>
        <td>${u.is_active ? '<span class="badge badge-success">Ativo</span>' : '<span class="badge badge-danger">Desativado</span>'}</td>
        <td class="cell-mono">${formatDate(u.created_at)}</td>
        <td class="col-right">
          <div class="row-actions">
            ${u.id !== state.user.id ? `
              <button type="button" class="btn btn-secondary btn-sm" data-toggle-user="${escapeHtml(u.id)}" data-active="${u.is_active ? '0' : '1'}">${u.is_active ? 'Desativar' : 'Ativar'}</button>
              <button type="button" class="btn btn-danger-ghost btn-sm" data-delete-user="${escapeHtml(u.id)}">Excluir</button>
            ` : `<span class="field-hint">Você</span>`}
          </div>
        </td>
      </tr>
    `).join('');

    main.innerHTML = `
      <div class="page-head">
        <div>
          <h1 class="page-title">Usuários</h1>
          <p class="page-desc">Cada usuário controla seus próprios buckets e chaves de acesso S3.</p>
        </div>
      </div>

      <section class="panel">
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Usuário</th>
                <th>E-mail</th>
                <th>Perfil</th>
                <th>Status</th>
                <th>Criado em</th>
                <th class="col-right">Ações</th>
              </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
      </section>
    `;

    main.querySelectorAll('[data-toggle-user]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiRequest(`/api/v1/users/${btn.dataset.toggleUser}`, {
            method: 'PATCH',
            body: { is_active: btn.dataset.active === '1' },
          });
          showToast('Status do usuário atualizado');
          renderUsersView();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });
    main.querySelectorAll('[data-delete-user]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (!window.confirm('Excluir este usuário permanentemente?')) return;
        try {
          await apiRequest(`/api/v1/users/${btn.dataset.deleteUser}`, { method: 'DELETE' });
          showToast('Usuário excluído');
          renderUsersView();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });
  } catch (err) {
    main.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message)}</div>`;
  }
}

function openCreateUserModal() {
  openModal('Novo usuário', `
    <div id="user-form-err" class="inline-alert inline-alert-danger hidden"></div>
    <form id="create-user-form" class="form-stack">
      <label class="field">
        <span class="field-label">Usuário</span>
        <input id="new-user-name" type="text" class="input" placeholder="joao" required />
      </label>
      <label class="field">
        <span class="field-label">E-mail</span>
        <input id="new-user-email" type="email" class="input" placeholder="joao@empresa.com" required />
      </label>
      <label class="field">
        <span class="field-label">Senha</span>
        <input id="new-user-password" type="password" class="input" minlength="6" required />
      </label>
      <label class="field">
        <span class="field-label">Perfil</span>
        <select id="new-user-role" class="select">
          <option value="user" selected>Usuário</option>
          <option value="admin">Administrador</option>
        </select>
      </label>
      <div class="modal-actions">
        <button id="cancel-new-user" type="button" class="btn btn-secondary">Cancelar</button>
        <button id="submit-new-user" type="submit" class="btn btn-primary">Criar usuário</button>
      </div>
    </form>
  `);
  el('new-user-name').focus();
  el('cancel-new-user').addEventListener('click', closeModal);
  el('create-user-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errBox = el('user-form-err');
    errBox.classList.add('hidden');
    try {
      await apiRequest('/api/v1/users', {
        method: 'POST',
        body: {
          username: el('new-user-name').value.trim(),
          email: el('new-user-email').value.trim(),
          password: el('new-user-password').value,
          role: el('new-user-role').value,
        },
      });
      closeModal();
      showToast('Usuário criado');
      renderUsersView();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
    }
  });
}

/* ==================== S3 GUIDE ==================== */

function renderGuideView() {
  setTopbar('Guia S3 / CLI');
  const ep = state.s3PublicURL;
  const region = state.region;

  const snippets = [
    {
      title: 'AWS CLI',
      code: `# Configure suas credenciais (criadas em Chaves de Acesso)
export AWS_ACCESS_KEY_ID="SUA_ACCESS_KEY"
export AWS_SECRET_ACCESS_KEY="SUA_SECRET_KEY"
export AWS_DEFAULT_REGION="${region}"

# Listar buckets, criar bucket e enviar arquivo
aws --endpoint-url ${ep} s3 ls
aws --endpoint-url ${ep} s3 mb s3://meu-bucket
aws --endpoint-url ${ep} s3 cp arquivo.pdf s3://meu-bucket/docs/arquivo.pdf

# Gerar URL pré-assinada válida por 1 hora
aws --endpoint-url ${ep} s3 presign s3://meu-bucket/docs/arquivo.pdf --expires-in 3600`,
    },
    {
      title: 'Go (aws-sdk-go-v2)',
      code: `cfg, err := config.LoadDefaultConfig(ctx,
    config.WithRegion("${region}"),
    config.WithCredentialsProvider(
        credentials.NewStaticCredentialsProvider("SUA_ACCESS_KEY", "SUA_SECRET_KEY", ""),
    ),
)
client := s3.NewFromConfig(cfg, func(o *s3.Options) {
    o.BaseEndpoint = aws.String("${ep}")
    o.UsePathStyle = true
})`,
    },
    {
      title: 'Python (boto3)',
      code: `import boto3

s3 = boto3.client(
    "s3",
    endpoint_url="${ep}",
    aws_access_key_id="SUA_ACCESS_KEY",
    aws_secret_access_key="SUA_SECRET_KEY",
    region_name="${region}",
)

s3.upload_file("foto.png", "meu-bucket", "imagens/foto.png")
url = s3.generate_presigned_url(
    "get_object",
    Params={"Bucket": "meu-bucket", "Key": "imagens/foto.png"},
    ExpiresIn=900,
)`,
    },
    {
      title: 'Node.js (@aws-sdk/client-s3)',
      code: `import { S3Client, PutObjectCommand } from "@aws-sdk/client-s3";

const s3 = new S3Client({
  region: "${region}",
  endpoint: "${ep}",
  forcePathStyle: true,
  credentials: {
    accessKeyId: "SUA_ACCESS_KEY",
    secretAccessKey: "SUA_SECRET_KEY",
  },
});

await s3.send(new PutObjectCommand({
  Bucket: "meu-bucket",
  Key: "hello.txt",
  Body: "Olá Kloud!",
}));`,
    },
    {
      title: 'rclone',
      code: `[kloud]
type = s3
provider = Other
access_key_id = SUA_ACCESS_KEY
secret_access_key = SUA_SECRET_KEY
region = ${region}
endpoint = ${ep}
force_path_style = true`,
    },
  ];

  const main = el('main-content');
  main.innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">Guia de Conexão S3</h1>
        <p class="page-desc">Endpoint ativo: <code style="font-family:var(--font-mono);color:var(--text);">${escapeHtml(ep)}</code> · Estilo path-style habilitado por padrão.</p>
      </div>
    </div>
    ${snippets.map((s, idx) => `
      <section class="code-card">
        <div class="code-card-head">
          <span class="code-card-title">${escapeHtml(s.title)}</span>
          <button type="button" class="btn btn-secondary btn-sm" data-copy-snippet="${idx}">Copiar</button>
        </div>
        <pre class="code-block">${escapeHtml(s.code)}</pre>
      </section>
    `).join('')}
  `;

  main.querySelectorAll('[data-copy-snippet]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const idx = Number(btn.dataset.copySnippet);
      await copyText(snippets[idx].code);
      showToast(`${snippets[idx].title} copiado`);
    });
  });
}

/* ==================== MODAL HELPERS ==================== */

function openModal(title, bodyHtml) {
  el('modal-title').textContent = title;
  el('modal-body').innerHTML = bodyHtml;
  el('modal-backdrop').classList.remove('hidden');
  el('modal').classList.remove('hidden');
}

function closeModal() {
  el('modal-backdrop').classList.add('hidden');
  el('modal').classList.add('hidden');
  el('modal-body').innerHTML = '';
}

init();
