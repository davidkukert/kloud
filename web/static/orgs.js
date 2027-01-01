import { apiRequest } from './api.js';
import { escapeHtml, formatBytes, formatDate, copyText, showToast } from './utils.js';

const ROLE_LABELS = {
  owner: 'Proprietário',
  admin: 'Admin',
  developer: 'Desenvolvedor',
  billing: 'Financeiro',
  viewer: 'Leitura',
};

function roleBadgeClass(role) {
  if (role === 'owner' || role === 'admin') return 'badge-accent';
  return 'badge-neutral';
}

export function openCreateOrgModal({ onCreated, openModal, closeModal }) {
  openModal(
    'Nova Organização',
    `<form id="create-org-form" class="form-stack">
      <div id="create-org-err" class="inline-alert inline-alert-danger hidden"></div>
      <label class="field">
        <span class="field-label">Nome da organização</span>
        <input id="new-org-name" type="text" class="input" placeholder="Ex.: Acme Cloud" minlength="2" maxlength="80" required autofocus />
      </label>
      <label class="field">
        <span class="field-label">Slug (opcional)</span>
        <input id="new-org-slug" type="text" class="input" placeholder="acme-cloud" />
        <span class="field-hint">Identificador único em letras minúsculas e hífens.</span>
      </label>
      <div class="modal-actions">
        <button type="button" class="btn btn-secondary" id="new-org-cancel">Cancelar</button>
        <button type="submit" class="btn btn-primary" id="new-org-submit">Criar organização</button>
      </div>
    </form>`
  );
  document.getElementById('new-org-cancel')?.addEventListener('click', closeModal);
  document.getElementById('create-org-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = document.getElementById('create-org-err');
    errEl.classList.add('hidden');
    const name = document.getElementById('new-org-name').value.trim();
    const slug = document.getElementById('new-org-slug').value.trim();
    try {
      const org = await apiRequest('/api/v1/orgs', {
        method: 'POST',
        body: { name, slug },
      });
      closeModal();
      showToast(`Organização "${org.name}" criada`);
      if (onCreated) await onCreated(org);
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    }
  });
}

export async function renderOrgView(container, ctx, lastInvite = null) {
  const { state, refreshOrgs, setActiveOrg, openModal, closeModal } = ctx;
  const activeId = state.activeOrgId || state.user?.id;
  if (!activeId) {
    container.innerHTML = `<div class="panel empty-state">Nenhuma organização selecionada.</div>`;
    return;
  }

  container.innerHTML = `<div class="panel" style="padding:28px;color:var(--text-muted);">Carregando organização...</div>`;
  let data;
  try {
    data = await apiRequest(`/api/v1/orgs/${encodeURIComponent(activeId)}`);
  } catch (err) {
    container.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message)}</div>`;
    return;
  }

  const org = data.org;
  const members = data.members || [];
  const invites = data.invites || [];
  const isPlatformAdmin = state.user?.role === 'admin';
  const canManageMembers = !org.is_personal && (isPlatformAdmin || org.role === 'owner' || org.role === 'admin');
  const canManageOrg = isPlatformAdmin || org.role === 'owner';

  container.innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">${escapeHtml(org.name)}</h1>
        <p class="page-desc">
          <span class="badge ${org.is_personal ? 'badge-neutral' : 'badge-accent'}">${org.is_personal ? 'Pessoal' : 'Equipe'}</span>
          <span class="badge ${roleBadgeClass(org.role)}">${escapeHtml(ROLE_LABELS[org.role] || org.role)}</span>
          <code class="mono-subtle" style="margin-left:6px;">${escapeHtml(org.slug)}</code>
        </p>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <button id="org-new-btn" type="button" class="btn btn-secondary">Nova organização</button>
        ${canManageOrg && !org.is_personal ? `<button id="org-delete-btn" type="button" class="btn btn-danger">Excluir org</button>` : ''}
      </div>
    </div>

    <div class="stats-strip">
      <div class="stat-tile">
        <span class="stat-label">Membros</span>
        <span class="stat-value">${org.member_count || members.length}</span>
      </div>
      <div class="stat-tile">
        <span class="stat-label">Buckets</span>
        <span class="stat-value">${org.bucket_count || 0}</span>
      </div>
      <div class="stat-tile">
        <span class="stat-label">Uso atual</span>
        <span class="stat-value">${formatBytes(org.used_bytes || 0)}</span>
      </div>
      <div class="stat-tile">
        <span class="stat-label">Cota da org</span>
        <span class="stat-value">${org.quota_bytes > 0 ? formatBytes(org.quota_bytes) : 'Ilimitada'}</span>
      </div>
    </div>

    ${canManageOrg ? `
      <section class="panel" style="margin-bottom:18px;">
        <div class="panel-head"><h2 class="panel-title">Configurações da organização</h2></div>
        <form id="org-rename-form" class="inline-form-row">
          <label class="field" style="flex:1;min-width:220px;">
            <span class="field-label">Nome exibido</span>
            <input id="org-rename-input" type="text" class="input" value="${escapeHtml(org.name)}" minlength="2" maxlength="80" required />
          </label>
          <button type="submit" class="btn btn-primary">Salvar nome</button>
        </form>
      </section>
    ` : ''}

    <section class="panel" style="margin-bottom:18px;">
      <div class="panel-head">
        <h2 class="panel-title">Membros da equipe</h2>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Usuário</th>
              <th>E-mail</th>
              <th>Papel (RBAC)</th>
              <th>Ingresso</th>
              <th style="text-align:right;">Ações</th>
            </tr>
          </thead>
          <tbody>
            ${members.map((m) => `
              <tr>
                <td><strong>${escapeHtml(m.username)}</strong>${m.user_id === state.user.id ? ' <span class="badge badge-neutral">você</span>' : ''}</td>
                <td class="mono-subtle">${escapeHtml(m.email)}</td>
                <td>
                  ${canManageMembers ? `
                    <select class="input input-sm org-member-role" data-uid="${escapeHtml(m.user_id)}" style="max-width:155px;">
                      ${['owner', 'admin', 'developer', 'billing', 'viewer'].map((r) =>
                        `<option value="${r}" ${m.role === r ? 'selected' : ''}>${escapeHtml(ROLE_LABELS[r])}</option>`
                      ).join('')}
                    </select>
                  ` : `<span class="badge ${roleBadgeClass(m.role)}">${escapeHtml(ROLE_LABELS[m.role] || m.role)}</span>`}
                </td>
                <td class="mono-subtle">${formatDate(m.joined_at)}</td>
                <td style="text-align:right;">
                  ${(!org.is_personal && (canManageMembers || m.user_id === state.user.id)) ? `
                    <button type="button" class="btn btn-secondary btn-sm org-member-remove" data-uid="${escapeHtml(m.user_id)}" data-self="${m.user_id === state.user.id ? '1' : '0'}">
                      ${m.user_id === state.user.id ? 'Sair' : 'Remover'}
                    </button>
                  ` : '—'}
                </td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    </section>

    ${canManageMembers ? `
      <section class="panel">
        <div class="panel-head"><h2 class="panel-title">Convidar membro</h2></div>
        <form id="org-invite-form" class="inline-form-row" style="margin-bottom:16px;">
          <label class="field" style="flex:1;min-width:220px;">
            <span class="field-label">E-mail</span>
            <input id="org-invite-email" type="email" class="input" placeholder="dev@empresa.com.br" required />
          </label>
          <label class="field" style="min-width:170px;">
            <span class="field-label">Papel</span>
            <select id="org-invite-role" class="input">
              <option value="developer">Desenvolvedor (Buckets &amp; Objetos)</option>
              <option value="viewer">Leitura (Somente consulta)</option>
              <option value="billing">Financeiro (Uso &amp; Faturas)</option>
              <option value="admin">Admin (Total exceto org)</option>
            </select>
          </label>
          <button type="submit" class="btn btn-primary">Enviar convite</button>
        </form>
        <div id="org-invite-result" class="${lastInvite ? '' : 'hidden'}" style="margin-bottom:16px;">
          ${lastInvite ? `
            <div class="dns-box">
              <div class="copy-line">
                <span class="dns-type">LINK</span>
                <code class="dns-val">${escapeHtml(lastInvite.url)}</code>
                <button id="copy-invite-url-btn" type="button" class="btn btn-secondary btn-sm">Copiar</button>
                <button id="dismiss-invite-url-btn" type="button" class="btn btn-secondary btn-sm">Fechar</button>
              </div>
              <p class="field-hint" style="margin:6px 0 0;">Convite criado para <strong>${escapeHtml(lastInvite.email)}</strong>. Compartilhe este link caso o SMTP não esteja configurado.</p>
            </div>
          ` : ''}
        </div>

        ${invites.length > 0 ? `
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>E-mail convidado</th>
                  <th>Papel</th>
                  <th>Expira em</th>
                  <th style="text-align:right;">Ações</th>
                </tr>
              </thead>
              <tbody>
                ${invites.map((inv) => `
                  <tr>
                    <td>${escapeHtml(inv.email)}</td>
                    <td><span class="badge badge-neutral">${escapeHtml(ROLE_LABELS[inv.role] || inv.role)}</span></td>
                    <td class="mono-subtle">${formatDate(inv.expires_at)}</td>
                    <td style="text-align:right;">
                      <button type="button" class="btn btn-secondary btn-sm org-invite-revoke" data-id="${escapeHtml(inv.id)}">Revogar</button>
                    </td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        ` : `<p class="field-hint" style="margin:0;">Nenhum convite pendente.</p>`}
      </section>
    ` : ''}
  `;

  document.getElementById('org-new-btn')?.addEventListener('click', () => {
    openCreateOrgModal({
      openModal,
      closeModal,
      onCreated: async (created) => {
        await refreshOrgs();
        await setActiveOrg(created.id);
      },
    });
  });

  document.getElementById('org-rename-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = document.getElementById('org-rename-input').value.trim();
    try {
      await apiRequest(`/api/v1/orgs/${encodeURIComponent(org.id)}`, { method: 'PATCH', body: { name } });
      showToast('Nome da organização atualizado');
      await refreshOrgs();
      renderOrgView(container, ctx);
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.getElementById('org-delete-btn')?.addEventListener('click', async () => {
    if (!confirm(`Excluir permanentemente a organização "${org.name}"?`)) return;
    try {
      await apiRequest(`/api/v1/orgs/${encodeURIComponent(org.id)}`, { method: 'DELETE' });
      showToast('Organização removida');
      await refreshOrgs();
      await setActiveOrg(state.user.id);
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  container.querySelectorAll('.org-member-role').forEach((sel) => {
    sel.addEventListener('change', async () => {
      try {
        await apiRequest(`/api/v1/orgs/${encodeURIComponent(org.id)}/members/${encodeURIComponent(sel.dataset.uid)}`, {
          method: 'PATCH',
          body: { role: sel.value },
        });
        showToast('Papel atualizado');
        renderOrgView(container, ctx);
      } catch (err) {
        showToast(err.message, 'error');
        renderOrgView(container, ctx);
      }
    });
  });

  container.querySelectorAll('.org-member-remove').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const isSelf = btn.dataset.self === '1';
      if (!confirm(isSelf ? 'Sair desta organização?' : 'Remover este membro da organização?')) return;
      try {
        await apiRequest(`/api/v1/orgs/${encodeURIComponent(org.id)}/members/${encodeURIComponent(btn.dataset.uid)}`, {
          method: 'DELETE',
        });
        showToast(isSelf ? 'Você saiu da organização' : 'Membro removido');
        if (isSelf) {
          await refreshOrgs();
          await setActiveOrg(state.user.id);
        } else {
          renderOrgView(container, ctx);
        }
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });

  document.getElementById('copy-invite-url-btn')?.addEventListener('click', async () => {
    if (lastInvite?.url) {
      await copyText(lastInvite.url);
      showToast('Link de convite copiado');
    }
  });
  document.getElementById('dismiss-invite-url-btn')?.addEventListener('click', () => {
    renderOrgView(container, ctx, null);
  });

  document.getElementById('org-invite-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const email = document.getElementById('org-invite-email').value.trim();
    const role = document.getElementById('org-invite-role').value;
    try {
      const res = await apiRequest(`/api/v1/orgs/${encodeURIComponent(org.id)}/invites`, {
        method: 'POST',
        body: { email, role },
      });
      showToast('Convite gerado e enviado por e-mail');
      await renderOrgView(container, ctx, { url: res.accept_url, email });
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  container.querySelectorAll('.org-invite-revoke').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        await apiRequest(`/api/v1/orgs/${encodeURIComponent(org.id)}/invites/${encodeURIComponent(btn.dataset.id)}`, {
          method: 'DELETE',
        });
        showToast('Convite revogado');
        renderOrgView(container, ctx);
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });
}
