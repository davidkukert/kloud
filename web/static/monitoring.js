import { apiRequest } from './api.js';
import { escapeHtml, formatBytes, formatDate, showToast } from './utils.js';

const el = (id) => document.getElementById(id);

export async function renderMonitoringView(main, ctx) {
  const { state, setTopbar } = ctx;
  setTopbar('Monitoramento', `
    <a href="/metrics" target="_blank" rel="noopener" class="btn btn-secondary btn-sm" style="text-decoration:none;">Abrir /metrics</a>
    <button id="btn-run-scrub" type="button" class="btn btn-secondary btn-sm">Verificar Integridade (Scrub)</button>
    <button id="btn-run-lifecycle" type="button" class="btn btn-secondary btn-sm">Executar Lifecycle</button>
    <button id="btn-run-gc" type="button" class="btn btn-primary btn-sm">Executar GC</button>
  `);
  el('btn-run-scrub').addEventListener('click', async () => {
    const btn = el('btn-run-scrub');
    btn.disabled = true;
    btn.textContent = 'Verificando...';
    try {
      const rep = await apiRequest('/api/v1/admin/maintenance/scrub', { method: 'POST' });
      const issues = (rep.corrupted || 0) + (rep.missing || 0);
      showToast(`Scrub: ${rep.verified}/${rep.checked} íntegros${issues > 0 ? ` (${rep.corrupted} corrompidos, ${rep.missing} ausentes)` : ''}`, issues > 0 ? 'error' : 'default');
      renderMonitoringView(main, ctx);
    } catch (err) {
      showToast(err.message, 'error');
      btn.disabled = false;
      btn.textContent = 'Verificar Integridade (Scrub)';
    }
  });
  el('btn-run-lifecycle').addEventListener('click', async () => {
    try {
      const rep = await apiRequest('/api/v1/admin/maintenance/lifecycle', { method: 'POST' });
      showToast(`Lifecycle: ${rep.expired_objects} expirados, ${rep.expired_noncurrent} versões, ${rep.aborted_multipart_uploads} multiparts`);
      renderMonitoringView(main, ctx);
    } catch (err) {
      showToast(err.message, 'error');
    }
  });
  el('btn-run-gc').addEventListener('click', async () => {
    try {
      const rep = await apiRequest('/api/v1/admin/maintenance/gc', { method: 'POST' });
      showToast(`GC: ${rep.orphan_blobs_removed} blobs removidos (${formatBytes(rep.reclaimed_bytes)})`);
      renderMonitoringView(main, ctx);
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  main.innerHTML = `<div class="empty-state"><p>Carregando métricas e auditoria...</p></div>`;

  try {
    const q = new URLSearchParams({ limit: '50' });
    if (state.auditFilter.source) q.set('source', state.auditFilter.source);
    if (state.auditFilter.bucket) q.set('bucket', state.auditFilter.bucket);
    if (state.auditFilter.action) q.set('action', state.auditFilter.action);

    const [health, auditRes] = await Promise.all([
      apiRequest('/api/v1/admin/system/health'),
      apiRequest(`/api/v1/audit-logs?${q.toString()}`),
    ]);
    const disk = health.disk || { total_bytes: 0, free_bytes: 0, used_bytes: 0, used_pct: 0 };
    const stats = health.stats || {};
    const logs = auditRes.logs || [];
    const pct = Math.round(disk.used_pct || 0);
    const barCls = pct >= 90 ? 'danger' : pct >= 75 ? 'warn' : '';
    const ls = health.last_scrub;
    const scrubTile = ls
      ? `<div class="stat-tile">
          <div class="stat-label">Último Scrub</div>
          <div class="stat-value" style="color:${(ls.corrupted + ls.missing) > 0 ? 'var(--danger)' : 'var(--success)'};">${ls.verified}/${ls.checked}</div>
          <span class="field-hint">${ls.corrupted || 0} corrompidos · ${ls.missing || 0} ausentes · ${formatDate(ls.ran_at)}</span>
        </div>`
      : `<div class="stat-tile">
          <div class="stat-label">Último Scrub</div>
          <div class="stat-value" style="font-size:16px;color:var(--text-muted);">Não executado</div>
          <span class="field-hint">Valide SHA-256 de todos os blobs</span>
        </div>`;

    const auditRows = logs.length === 0
      ? `<tr><td colspan="6"><div class="empty-state"><p>Nenhum evento registrado para os filtros atuais.</p></div></td></tr>`
      : logs.map((l) => {
          const stBadge = l.status_code >= 400
            ? `<span class="badge badge-danger">${l.status_code}</span>`
            : `<span class="badge badge-success">${l.status_code}</span>`;
          return `
            <tr>
              <td class="cell-mono">${formatDate(l.created_at)}</td>
              <td><span class="badge badge-neutral">${escapeHtml(l.source)}</span></td>
              <td class="cell-primary">${escapeHtml(l.actor_username)}</td>
              <td class="cell-mono">${escapeHtml(l.action)}</td>
              <td class="cell-mono">${escapeHtml(l.bucket_name || '—')}${l.object_key ? '/' + escapeHtml(l.object_key) : ''}</td>
              <td class="col-right">${stBadge}</td>
            </tr>`;
        }).join('');

    main.innerHTML = `
      <div class="page-head">
        <div>
          <h1 class="page-title">Monitoramento &amp; Auditoria</h1>
          <p class="page-desc">Capacidade do disco, estatísticas em tempo real, integridade, manutenção e trilha de auditoria.</p>
        </div>
      </div>

      <section class="stats-strip">
        <div class="stat-tile">
          <div class="stat-label">Uso do Disco</div>
          <div class="stat-value">${pct}%</div>
          <div class="quota-track"><div class="quota-fill ${barCls}" style="width:${pct}%"></div></div>
          <span class="field-hint">${formatBytes(disk.used_bytes)} / ${formatBytes(disk.total_bytes)} (${formatBytes(disk.free_bytes)} livres)</span>
        </div>
        <div class="stat-tile"><div class="stat-label">Buckets / Objetos</div><div class="stat-value">${stats.bucket_count ?? 0} / ${stats.object_count ?? 0}</div></div>
        <div class="stat-tile"><div class="stat-label">Versões Totais</div><div class="stat-value">${stats.version_count ?? 0}</div></div>
        <div class="stat-tile"><div class="stat-label">Dados Armazenados</div><div class="stat-value">${formatBytes(stats.total_size ?? 0)}</div></div>
        ${scrubTile}
      </section>

      <section class="panel">
        <div class="panel-toolbar">
          <strong style="font-size:13.5px;">Trilha de Auditoria</strong>
          <form id="audit-filter-form" class="filter-row">
            <select id="audit-source" class="select select-sm">
              <option value="" ${!state.auditFilter.source ? 'selected' : ''}>Todas origens</option>
              <option value="s3" ${state.auditFilter.source === 's3' ? 'selected' : ''}>S3 API</option>
              <option value="console" ${state.auditFilter.source === 'console' ? 'selected' : ''}>Console</option>
              <option value="lifecycle" ${state.auditFilter.source === 'lifecycle' ? 'selected' : ''}>Lifecycle</option>
              <option value="billing" ${state.auditFilter.source === 'billing' ? 'selected' : ''}>Cobrança</option>
            </select>
            <input id="audit-bucket" type="text" class="search-input" style="min-width:140px;" placeholder="Bucket" value="${escapeHtml(state.auditFilter.bucket)}" />
            <input id="audit-action" type="text" class="search-input" style="min-width:140px;" placeholder="Ação" value="${escapeHtml(state.auditFilter.action)}" />
            <button id="audit-apply" type="submit" class="btn btn-secondary btn-sm">Filtrar</button>
          </form>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Data/Hora</th>
                <th>Origem</th>
                <th>Usuário</th>
                <th>Ação</th>
                <th>Alvo</th>
                <th class="col-right">Status</th>
              </tr>
            </thead>
            <tbody>${auditRows}</tbody>
          </table>
        </div>
      </section>
    `;

    el('audit-filter-form').addEventListener('submit', (e) => {
      e.preventDefault();
      state.auditFilter = {
        source: el('audit-source').value,
        bucket: el('audit-bucket').value.trim(),
        action: el('audit-action').value.trim(),
      };
      renderMonitoringView(main, ctx);
    });
  } catch (err) {
    main.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message)}</div>`;
  }
}
