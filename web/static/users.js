import { apiRequest } from './api.js';
import { escapeHtml, formatBytes, showToast } from './utils.js';

const GB = 1024 * 1024 * 1024;
const el = (id) => document.getElementById(id);

export async function renderUsersView(main, ctx) {
  const { state, setTopbar, openModal, closeModal } = ctx;
  const openCreate = () => openCreateUserModal(main, ctx);

  setTopbar('Usuários', `<button id="btn-new-user" type="button" class="btn btn-primary btn-sm">Novo usuário</button>`);
  el('btn-new-user').addEventListener('click', openCreate);

  main.innerHTML = `<div class="empty-state"><p>Carregando usuários...</p></div>`;

  try {
    const resp = await apiRequest('/api/v1/users');
    const users = resp.users || [];

    const rowsHtml = users.map((u) => {
      const quotaLabel = u.quota_bytes > 0 ? `${formatBytes(u.used_bytes)} / ${formatBytes(u.quota_bytes)}` : `${formatBytes(u.used_bytes)} (ilimitado)`;
      return `
        <tr>
          <td class="cell-primary">${escapeHtml(u.username)}</td>
          <td class="cell-mono">${escapeHtml(u.email)}</td>
          <td>${u.role === 'admin' ? '<span class="badge badge-accent">Admin</span>' : '<span class="badge badge-neutral">Usuário</span>'}</td>
          <td class="cell-mono">${quotaLabel}</td>
          <td>${u.is_active ? '<span class="badge badge-success">Ativo</span>' : '<span class="badge badge-danger">Desativado</span>'}</td>
          <td class="col-right">
            <div class="row-actions">
              <button type="button" class="btn btn-secondary btn-sm" data-quota-user="${escapeHtml(u.id)}" data-quota-val="${u.quota_bytes || 0}" data-quota-name="${escapeHtml(u.username)}">Cota</button>
              ${u.id !== state.user.id ? `
                <button type="button" class="btn btn-secondary btn-sm" data-toggle-user="${escapeHtml(u.id)}" data-active="${u.is_active ? '0' : '1'}">${u.is_active ? 'Desativar' : 'Ativar'}</button>
                <button type="button" class="btn btn-danger-ghost btn-sm" data-delete-user="${escapeHtml(u.id)}">Excluir</button>
              ` : `<span class="field-hint">Você</span>`}
            </div>
          </td>
        </tr>
      `;
    }).join('');

    main.innerHTML = `
      <div class="page-head">
        <div>
          <h1 class="page-title">Usuários</h1>
          <p class="page-desc">Cada usuário controla seus próprios buckets, cotas de espaço e chaves de acesso S3.</p>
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
                <th>Uso / Cota</th>
                <th>Status</th>
                <th class="col-right">Ações</th>
              </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
      </section>
    `;

    main.querySelectorAll('[data-quota-user]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const uid = btn.dataset.quotaUser;
        const currentGB = (Number(btn.dataset.quotaVal) || 0) / GB;
        openModal(`Cota de armazenamento — ${btn.dataset.quotaName}`, `
          <form id="user-quota-form" class="form-stack">
            <label class="field">
              <span class="field-label">Limite em GB (0 = ilimitado)</span>
              <input id="edit-user-quota-gb" type="number" min="0" step="0.1" value="${currentGB ? currentGB.toFixed(2) : '0'}" class="input" required />
            </label>
            <div class="modal-actions">
              <button id="cancel-user-quota" type="button" class="btn btn-secondary">Cancelar</button>
              <button id="save-user-quota" type="submit" class="btn btn-primary">Salvar cota</button>
            </div>
          </form>
        `);
        el('cancel-user-quota').addEventListener('click', closeModal);
        el('user-quota-form').addEventListener('submit', async (e) => {
          e.preventDefault();
          const gb = Number(el('edit-user-quota-gb').value) || 0;
          try {
            await apiRequest(`/api/v1/users/${uid}`, { method: 'PATCH', body: { quota_bytes: Math.round(gb * GB) } });
            closeModal();
            showToast('Cota atualizada');
            renderUsersView(main, ctx);
          } catch (err) {
            showToast(err.message, 'error');
          }
        });
      });
    });

    main.querySelectorAll('[data-toggle-user]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiRequest(`/api/v1/users/${btn.dataset.toggleUser}`, {
            method: 'PATCH',
            body: { is_active: btn.dataset.active === '1' },
          });
          showToast('Status do usuário atualizado');
          renderUsersView(main, ctx);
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
          renderUsersView(main, ctx);
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });
  } catch (err) {
    main.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message)}</div>`;
  }
}

function openCreateUserModal(main, ctx) {
  const { openModal, closeModal } = ctx;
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
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
        <label class="field">
          <span class="field-label">Perfil</span>
          <select id="new-user-role" class="select">
            <option value="user" selected>Usuário</option>
            <option value="admin">Administrador</option>
          </select>
        </label>
        <label class="field">
          <span class="field-label">Cota em GB (0 = ilimit.)</span>
          <input id="new-user-quota" type="number" min="0" step="0.1" value="0" class="input" />
        </label>
      </div>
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
          quota_bytes: Math.round((Number(el('new-user-quota').value) || 0) * GB),
        },
      });
      closeModal();
      showToast('Usuário criado');
      renderUsersView(main, ctx);
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
    }
  });
}
