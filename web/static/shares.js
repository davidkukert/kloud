import { apiRequest } from './api.js';
import { escapeHtml, formatDate, copyText, showToast } from './utils.js';

export async function renderSharesView(main, ctx) {
  const { setTopbar } = ctx;
  setTopbar('Compartilhamentos');
  main.innerHTML = `<div class="empty-state"><p>Carregando links compartilhados...</p></div>`;

  try {
    const res = await apiRequest('/api/v1/shares');
    const shares = res.shares || [];

    const rowsHtml = shares.length === 0
      ? `<tr><td colspan="6"><div class="empty-state"><h3>Nenhum link curto criado</h3><p>Abra um arquivo dentro de qualquer bucket para criar um link amigável <code>/s/&lt;slug&gt;</code> com senha, expiração e limite de downloads.</p></div></td></tr>`
      : shares.map((s) => {
          const prot = s.has_password
            ? '<span class="badge badge-lock">Com senha</span>'
            : '<span class="badge badge-success">Livre</span>';
          const dlLimit = s.max_downloads > 0 ? `${s.download_count} / ${s.max_downloads}` : `${s.download_count} / ∞`;
          const exp = s.expires_at ? formatDate(s.expires_at) : 'Nunca';
          return `
            <tr>
              <td class="cell-mono"><a href="${escapeHtml(s.url)}" target="_blank" rel="noopener" style="color:var(--accent);text-decoration:none;">/s/${escapeHtml(s.slug)}</a></td>
              <td class="cell-mono">${escapeHtml(s.bucket_name || '')}/${escapeHtml(s.object_key)}</td>
              <td>${prot}</td>
              <td class="cell-mono">${dlLimit}</td>
              <td class="cell-mono">${exp}</td>
              <td class="col-right">
                <div class="row-actions">
                  <button type="button" class="btn btn-secondary btn-sm" data-copy-share="${escapeHtml(s.url)}">Copiar link</button>
                  <a href="${escapeHtml(s.url)}" target="_blank" rel="noopener" class="btn btn-secondary btn-sm" style="text-decoration:none;">Abrir</a>
                  <button type="button" class="btn btn-danger-ghost btn-sm" data-del-share="${escapeHtml(s.id)}">Revogar</button>
                </div>
              </td>
            </tr>`;
        }).join('');

    main.innerHTML = `
      <div class="page-head">
        <div>
          <h1 class="page-title">Compartilhamentos</h1>
          <p class="page-desc">Links curtos amigáveis (<code>/s/&lt;slug&gt;</code>) com proteção opcional por senha, limite de downloads e expiração.</p>
        </div>
      </div>
      <section class="panel">
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Slug / Link</th>
                <th>Bucket / Objeto</th>
                <th>Proteção</th>
                <th>Downloads</th>
                <th>Expira em</th>
                <th class="col-right">Ações</th>
              </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
      </section>
    `;

    main.querySelectorAll('[data-copy-share]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await copyText(btn.dataset.copyShare);
        showToast('Link copiado');
      });
    });
    main.querySelectorAll('[data-del-share]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (!window.confirm('Revogar este link de compartilhamento?')) return;
        try {
          await apiRequest(`/api/v1/shares/${btn.dataset.delShare}`, { method: 'DELETE' });
          showToast('Link revogado');
          renderSharesView(main, ctx);
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });
  } catch (err) {
    main.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message)}</div>`;
  }
}
