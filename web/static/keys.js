import { apiRequest } from './api.js';
import { escapeHtml, formatDate, copyText, showToast } from './utils.js';

const el = (id) => document.getElementById(id);

function keyScopeBadges(k) {
  const permMap = {
    read: ['Leitura', 'badge-neutral'],
    write: ['Escrita', 'badge-warning'],
    readwrite: ['Leitura/Escrita', 'badge-accent'],
  };
  const [label, cls] = permMap[k.permissions] || permMap.readwrite;
  let html = `<span class="badge ${cls}">${label}</span>`;
  if (k.allowed_buckets && k.allowed_buckets.length > 0) {
    html += ` <span class="badge badge-neutral" title="Buckets permitidos">${escapeHtml(k.allowed_buckets.join(', '))}</span>`;
  }
  if (k.allowed_prefix) {
    html += ` <span class="badge badge-neutral" title="Prefixo permitido">${escapeHtml(k.allowed_prefix)}*</span>`;
  }
  if (k.expires_at) {
    const expired = new Date(k.expires_at) < new Date();
    html += ` <span class="badge ${expired ? 'badge-danger' : 'badge-warning'}">${expired ? 'Expirada' : 'Exp: ' + formatDate(k.expires_at)}</span>`;
  }
  return html;
}

export async function renderKeysView(main, ctx) {
  const { state, setTopbar, openModal, closeModal } = ctx;
  const openCreate = () => openCreateKeyModal(main, ctx);

  setTopbar('Chaves de Acesso', `<button id="btn-new-key" type="button" class="btn btn-primary btn-sm">Nova chave S3</button>`);
  el('btn-new-key').addEventListener('click', openCreate);

  main.innerHTML = `<div class="empty-state"><p>Carregando chaves...</p></div>`;

  try {
    const resp = await apiRequest('/api/v1/access-keys');
    const keys = resp.access_keys || [];

    const rowsHtml = keys.length === 0
      ? `<tr><td colspan="7"><div class="empty-state"><h3>Nenhuma chave S3 gerada</h3><p>Gere um par Access Key / Secret Key para conectar AWS CLI, rclone ou SDKs.</p><button id="btn-empty-new-key" type="button" class="btn btn-primary">Criar chave de acesso</button></div></td></tr>`
      : keys.map((k) => `
          <tr>
            <td class="cell-primary">${escapeHtml(k.name || 'Sem descrição')}</td>
            <td class="cell-mono">${escapeHtml(k.access_key_id)}</td>
            <td>${keyScopeBadges(k)}</td>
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
          <p class="page-desc">Credenciais compatíveis com AWS Signature V4 com suporte a escopo por bucket, prefixo, permissão e expiração.</p>
        </div>
      </div>

      <section class="panel">
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Descrição</th>
                <th>Access Key ID</th>
                <th>Escopo</th>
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
    if (emptyBtn) emptyBtn.addEventListener('click', openCreate);

    main.querySelectorAll('[data-toggle-key]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiRequest(`/api/v1/access-keys/${btn.dataset.toggleKey}`, {
            method: 'PATCH',
            body: { is_active: btn.dataset.active === '1' },
          });
          showToast('Status da chave atualizado');
          renderKeysView(main, ctx);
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
          renderKeysView(main, ctx);
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });
  } catch (err) {
    main.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message)}</div>`;
  }
}

function openCreateKeyModal(main, ctx) {
  const { state, openModal, closeModal } = ctx;
  openModal('Nova chave de acesso S3', `
    <div id="create-key-err" class="inline-alert inline-alert-danger hidden"></div>
    <form id="create-key-form" class="form-stack">
      <label class="field">
        <span class="field-label">Descrição da chave</span>
        <input id="key-name-input" type="text" class="input" placeholder="Ex.: CLI notebook, Backup servidor" required />
      </label>
      <div class="config-grid">
        <label class="field">
          <span class="field-label">Permissões</span>
          <select id="key-perm-input" class="select">
            <option value="readwrite" selected>Leitura e Escrita (readwrite)</option>
            <option value="read">Somente Leitura (read)</option>
            <option value="write">Somente Escrita (write)</option>
          </select>
        </label>
        <label class="field">
          <span class="field-label">Expira em dias (0 = nunca)</span>
          <input id="key-expdays-input" type="number" min="0" value="0" class="input" />
        </label>
      </div>
      <label class="field">
        <span class="field-label">Buckets permitidos (CSV, vazio = todos)</span>
        <input id="key-buckets-input" type="text" class="input" placeholder="ex: backups, logs" />
      </label>
      <label class="field">
        <span class="field-label">Prefixo permitido (opcional)</span>
        <input id="key-prefix-input" type="text" class="input" placeholder="ex: equipe-a/" />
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
    const errBox = el('create-key-err');
    errBox.classList.add('hidden');
    const name = el('key-name-input').value.trim();
    const rawBuckets = el('key-buckets-input').value.trim();
    const allowed_buckets = rawBuckets ? rawBuckets.split(',').map((s) => s.trim()).filter(Boolean) : [];
    const allowed_prefix = el('key-prefix-input').value.trim();
    const permissions = el('key-perm-input').value;
    const expires_days = Number(el('key-expdays-input').value) || 0;
    try {
      const res = await apiRequest('/api/v1/access-keys', {
        method: 'POST',
        body: { name, allowed_buckets, allowed_prefix, permissions, expires_days },
      });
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
      el('done-create-key').addEventListener('click', () => { closeModal(); renderKeysView(main, ctx); });
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
    }
  });
}
