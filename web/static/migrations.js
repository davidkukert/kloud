import { apiRequest } from './api.js';
import { escapeHtml, formatBytes, formatDate, showToast } from './utils.js';

const PRESETS = [
  { id: 's3', label: 'AWS S3', endpoint: '', region: 'us-east-1', pathStyle: false },
  { id: 'r2', label: 'Cloudflare R2', endpoint: 'https://<account>.r2.cloudflarestorage.com', region: 'auto', pathStyle: true },
  { id: 'minio', label: 'MinIO', endpoint: 'http://localhost:9000', region: 'us-east-1', pathStyle: true },
  { id: 'spaces', label: 'DO Spaces', endpoint: 'https://nyc3.digitaloceanspaces.com', region: 'nyc3', pathStyle: false },
  { id: 'b2', label: 'Backblaze B2', endpoint: 'https://s3.us-west-004.backblazeb2.com', region: 'us-west-004', pathStyle: true },
  { id: 'custom', label: 'Custom S3', endpoint: '', region: 'us-east-1', pathStyle: true },
];

const STATUS_META = {
  pending: { label: 'Na fila', cls: 'badge-neutral' },
  running: { label: 'Migrando', cls: 'badge-accent' },
  completed: { label: 'Concluída', cls: 'badge-accent' },
  failed: { label: 'Falhou', cls: 'badge-danger' },
  canceled: { label: 'Cancelada', cls: 'badge-neutral' },
};

let migPollTimer = null;
let migSession = 0;

function clearMigPollTimer() {
  if (migPollTimer) {
    clearInterval(migPollTimer);
    migPollTimer = null;
  }
}

export function stopMigrationsPolling() {
  migSession++;
  clearMigPollTimer();
}

export async function renderMigrationsView(container, ctx) {
  stopMigrationsPolling();
  const session = migSession;
  const { openModal, closeModal } = ctx;

  const draw = async () => {
    if (session !== migSession) return;
    let data;
    try {
      data = await apiRequest('/api/v1/migrations');
    } catch (err) {
      if (session !== migSession) return;
      container.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message)}</div>`;
      clearMigPollTimer();
      return;
    }
    if (session !== migSession) return;
    const jobs = data.migrations || [];
    const hasActive = jobs.some((j) => j.status === 'pending' || j.status === 'running');

    container.innerHTML = `
      <div class="page-head">
        <div>
          <h1 class="page-title">Migrações S3 / R2 / MinIO</h1>
          <p class="page-desc">Importe buckets externos diretamente para o Kloud em segundo plano com barra de progresso.</p>
        </div>
        <button id="new-migration-btn" type="button" class="btn btn-primary">Nova migração</button>
      </div>

      ${jobs.length === 0 ? `
        <section class="panel empty-state">
          <p style="margin:0 0 12px;color:var(--text-secondary);">Nenhuma migração executada nesta organização ainda.</p>
          <button id="empty-migration-btn" type="button" class="btn btn-secondary">Importar bucket externo</button>
        </section>
      ` : `
        <div class="panel">
          <div class="mig-list">
            ${jobs.map((j) => {
              const st = STATUS_META[j.status] || { label: j.status, cls: 'badge-neutral' };
              const done = j.copied_objects + j.skipped_objects + j.failed_objects;
              const pct = j.total_objects > 0 ? Math.min(100, Math.round((done / j.total_objects) * 100)) : (j.status === 'completed' ? 100 : 0);
              const presetLabel = PRESETS.find((p) => p.id === j.provider_preset)?.label || j.provider_preset;
              return `
                <article class="mig-card">
                  <div class="mig-card-top">
                    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                      <strong>${escapeHtml(j.source_bucket)} → ${escapeHtml(j.dest_bucket_name)}</strong>
                      <span class="badge ${st.cls}">${escapeHtml(st.label)}</span>
                      <span class="badge badge-neutral">${escapeHtml(presetLabel)}</span>
                      ${j.dry_run ? `<span class="badge badge-neutral">Simulação</span>` : ''}
                    </div>
                    <div style="display:flex;gap:8px;">
                      ${(j.status === 'pending' || j.status === 'running') ? `
                        <button type="button" class="btn btn-secondary btn-sm mig-cancel-btn" data-id="${escapeHtml(j.id)}">Cancelar</button>
                      ` : `
                        <button type="button" class="btn btn-secondary btn-sm mig-del-btn" data-id="${escapeHtml(j.id)}">Excluir</button>
                      `}
                    </div>
                  </div>
                  <div class="progress-bar" aria-label="Progresso ${pct}%">
                    <div class="progress-fill" style="width:${pct}%"></div>
                  </div>
                  <div class="mig-meta">
                    <span><strong>${pct}%</strong> · ${j.copied_objects} copiados · ${j.skipped_objects} ignorados · ${j.failed_objects} falhas</span>
                    <span class="mono-subtle">${formatBytes(j.copied_bytes)} / ${formatBytes(j.total_bytes)} · ${formatDate(j.created_at)}</span>
                  </div>
                  ${j.current_key ? `<div class="mono-subtle" style="margin-top:4px;">Atual: ${escapeHtml(j.current_key)}</div>` : ''}
                  ${j.last_error ? `<div class="inline-alert inline-alert-danger" style="margin-top:8px;">${escapeHtml(j.last_error)}</div>` : ''}
                </article>
              `;
            }).join('')}
          </div>
        </div>
      `}
    `;

    const openNew = () => openNewMigrationModal({ openModal, closeModal, onCreated: () => renderMigrationsView(container, ctx) });
    document.getElementById('new-migration-btn')?.addEventListener('click', openNew);
    document.getElementById('empty-migration-btn')?.addEventListener('click', openNew);

    container.querySelectorAll('.mig-cancel-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiRequest(`/api/v1/migrations/${encodeURIComponent(btn.dataset.id)}/cancel`, { method: 'POST' });
          showToast('Cancelamento solicitado');
          draw();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });

    container.querySelectorAll('.mig-del-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (!confirm('Remover registro desta migração?')) return;
        try {
          await apiRequest(`/api/v1/migrations/${encodeURIComponent(btn.dataset.id)}`, { method: 'DELETE' });
          showToast('Registro removido');
          draw();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });

    if (hasActive && !migPollTimer && session === migSession) {
      migPollTimer = setInterval(draw, 1500);
    } else if (!hasActive) {
      clearMigPollTimer();
    }
  };

  await draw();
}

async function openNewMigrationModal({ openModal, closeModal, onCreated }) {
  let buckets = [];
  try {
    const res = await apiRequest('/api/v1/buckets');
    buckets = res.buckets || [];
  } catch {}

  let selectedPreset = 's3';

  openModal(
    'Nova Migração de Bucket',
    `<form id="new-mig-form" class="form-stack">
      <div id="mig-err" class="inline-alert inline-alert-danger hidden"></div>
      <div id="mig-test-ok" class="inline-alert inline-alert-accent hidden"></div>

      <div>
        <span class="field-label" style="display:block;margin-bottom:6px;">Provedor de origem</span>
        <div class="preset-grid" id="mig-preset-grid">
          ${PRESETS.map((p) => `<button type="button" class="preset-btn ${p.id === selectedPreset ? 'active' : ''}" data-preset="${p.id}">${escapeHtml(p.label)}</button>`).join('')}
        </div>
      </div>

      <div class="form-grid-2">
        <label class="field">
          <span class="field-label">Endpoint S3</span>
          <input id="mig-endpoint" type="text" class="input" placeholder="https://s3.amazonaws.com (opcional AWS)" />
        </label>
        <label class="field">
          <span class="field-label">Região</span>
          <input id="mig-region" type="text" class="input" value="us-east-1" />
        </label>
      </div>

      <div class="form-grid-2">
        <label class="field">
          <span class="field-label">Bucket de origem</span>
          <input id="mig-src-bucket" type="text" class="input" placeholder="meu-bucket-origem" required />
        </label>
        <label class="field">
          <span class="field-label">Prefixo origem (opcional)</span>
          <input id="mig-src-prefix" type="text" class="input" placeholder="backups/" />
        </label>
      </div>

      <div class="form-grid-2">
        <label class="field">
          <span class="field-label">Access Key ID (origem)</span>
          <input id="mig-access-key" type="text" class="input" required autocomplete="off" />
        </label>
        <label class="field">
          <span class="field-label">Secret Access Key (origem)</span>
          <input id="mig-secret-key" type="password" class="input" required autocomplete="off" />
        </label>
      </div>

      <div class="form-grid-2">
        <label class="field">
          <span class="field-label">Bucket de destino (Kloud)</span>
          <select id="mig-dst-bucket" class="input" required>
            ${buckets.length > 0
              ? buckets.map((b) => `<option value="${escapeHtml(b.name)}">${escapeHtml(b.name)}</option>`).join('')
              : `<option value="">Crie um bucket primeiro</option>`}
          </select>
        </label>
        <label class="field">
          <span class="field-label">Prefixo destino (opcional)</span>
          <input id="mig-dst-prefix" type="text" class="input" placeholder="importado/" />
        </label>
      </div>

      <div class="checkbox-grid">
        <label class="check-row"><input id="mig-path-style" type="checkbox" /> <span>Usar Path-Style</span></label>
        <label class="check-row"><input id="mig-overwrite" type="checkbox" /> <span>Sobrescrever existentes</span></label>
        <label class="check-row"><input id="mig-meta" type="checkbox" checked /> <span>Preservar metadados</span></label>
        <label class="check-row"><input id="mig-tags" type="checkbox" /> <span>Preservar tags</span></label>
        <label class="check-row"><input id="mig-dry-run" type="checkbox" /> <span>Modo simulação (Dry Run)</span></label>
      </div>

      <div class="modal-actions">
        <button type="button" class="btn btn-secondary" id="mig-test-btn">Testar conexão</button>
        <button type="button" class="btn btn-secondary" id="mig-cancel-btn">Cancelar</button>
        <button type="submit" class="btn btn-primary" id="mig-start-btn" ${buckets.length === 0 ? 'disabled' : ''}>Iniciar migração</button>
      </div>
    </form>`,
    true
  );

  document.querySelectorAll('#mig-preset-grid .preset-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      selectedPreset = btn.dataset.preset;
      document.querySelectorAll('#mig-preset-grid .preset-btn').forEach((b) => b.classList.toggle('active', b === btn));
      const p = PRESETS.find((x) => x.id === selectedPreset);
      if (p) {
        document.getElementById('mig-endpoint').value = p.endpoint;
        document.getElementById('mig-region').value = p.region;
        document.getElementById('mig-path-style').checked = p.pathStyle;
      }
    });
  });

  document.getElementById('mig-cancel-btn')?.addEventListener('click', closeModal);

  const readPayload = () => ({
    provider_preset: selectedPreset,
    source_endpoint: document.getElementById('mig-endpoint').value.trim(),
    source_region: document.getElementById('mig-region').value.trim(),
    source_bucket: document.getElementById('mig-src-bucket').value.trim(),
    source_prefix: document.getElementById('mig-src-prefix').value.trim(),
    source_access_key: document.getElementById('mig-access-key').value.trim(),
    source_secret_key: document.getElementById('mig-secret-key').value,
    dest_bucket: document.getElementById('mig-dst-bucket').value,
    dest_prefix: document.getElementById('mig-dst-prefix').value.trim(),
    use_path_style: document.getElementById('mig-path-style').checked,
    overwrite_existing: document.getElementById('mig-overwrite').checked,
    preserve_metadata: document.getElementById('mig-meta').checked,
    preserve_tags: document.getElementById('mig-tags').checked,
    dry_run: document.getElementById('mig-dry-run').checked,
  });

  document.getElementById('mig-test-btn')?.addEventListener('click', async () => {
    const errEl = document.getElementById('mig-err');
    const okEl = document.getElementById('mig-test-ok');
    errEl.classList.add('hidden');
    okEl.classList.add('hidden');
    const p = readPayload();
    try {
      const res = await apiRequest('/api/v1/migrations/test', {
        method: 'POST',
        body: {
          provider_preset: p.provider_preset,
          source_endpoint: p.source_endpoint,
          source_region: p.source_region,
          source_bucket: p.source_bucket,
          source_prefix: p.source_prefix,
          source_access_key: p.source_access_key,
          source_secret_key: p.source_secret_key,
          use_path_style: p.use_path_style,
        },
      });
      const sample = res.sample_keys?.length ? ` Exemplos: ${res.sample_keys.join(', ')}` : ' Bucket vazio ou prefixo sem objetos.';
      okEl.textContent = `Conexão OK! (${res.sample_count} encontrados${res.truncated ? '+' : ''}).${sample}`;
      okEl.classList.remove('hidden');
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    }
  });

  document.getElementById('new-mig-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = document.getElementById('mig-err');
    errEl.classList.add('hidden');
    try {
      await apiRequest('/api/v1/migrations', { method: 'POST', body: readPayload() });
      closeModal();
      showToast('Migração iniciada em segundo plano');
      if (onCreated) onCreated();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    }
  });
}
