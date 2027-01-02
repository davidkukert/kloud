import { apiRequest } from './api.js';
import { escapeHtml, formatBytes, formatDate, copyText, showToast } from './utils.js';

const PAGE_SIZE = 50;

const searchState = {
  q: '',
  bucket: '',
  tag: '',
  contentType: '',
  sizePreset: '',
  compression: '',
  sse: '',
  sort: 'newest',
  offset: 0,
};

function sizePresetBounds(preset) {
  const MB = 1024 * 1024;
  switch (preset) {
    case 'lt1m':
      return { min: null, max: MB };
    case '1m_10m':
      return { min: MB, max: 10 * MB };
    case 'gt10m':
      return { min: 10 * MB, max: null };
    case 'gt100m':
      return { min: 100 * MB, max: null };
    default:
      return { min: null, max: null };
  }
}

function renderTagChips(tags) {
  const entries = Object.entries(tags || {});
  if (entries.length === 0) return '<span class="mono-subtle">—</span>';
  return entries
    .map(([k, v]) => {
      const expr = v !== '' ? `${k}=${v}` : k;
      return `<button type="button" class="badge badge-neutral" style="cursor:pointer;border:none;margin:1px 2px;" data-filter-tag="${escapeHtml(expr)}" title="Filtrar por tag ${escapeHtml(expr)}">${escapeHtml(expr)}</button>`;
    })
    .join('');
}

function renderObjectFlags(obj) {
  let out = '';
  if (obj.sse_algorithm === 'AES256') {
    out += ` <span class="badge badge-accent" style="font-size:10px;padding:1px 5px;">AES256</span>`;
  }
  if (obj.compression === 'zstd') {
    out += ` <span class="badge badge-comp" style="font-size:10px;padding:1px 5px;">zstd</span>`;
  }
  if (obj.legal_hold) {
    out += ` <span class="badge badge-lock" style="font-size:10px;padding:1px 5px;">Hold</span>`;
  }
  return out;
}

export async function renderSearchView(main, ctx) {
  const { setTopbar, openBucketAtKey } = ctx;
  setTopbar('Busca Global');

  main.innerHTML = `<div class="empty-state"><p>Carregando busca global...</p></div>`;

  let buckets = [];
  try {
    const bRes = await apiRequest('/api/v1/buckets');
    buckets = bRes.buckets || [];
  } catch (err) {
    main.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message)}</div>`;
    return;
  }

  main.innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">Busca Global de Objetos &amp; Tags</h1>
        <p class="page-desc">Pesquise arquivos em todos os buckets da organização ativa por nome, prefixo, tags (<code>chave=valor</code>), tipo MIME, tamanho, criptografia ou compressão.</p>
      </div>
    </div>

    <section class="panel" style="padding:14px;margin-bottom:16px;">
      <form id="global-search-form" class="form-stack" style="gap:10px;">
        <div class="config-grid" style="grid-template-columns:repeat(auto-fit, minmax(180px, 1fr));">
          <label class="field" style="grid-column:span 2;">
            <span class="field-label">Nome ou caminho do objeto</span>
            <input id="gsearch-q" type="text" class="input" placeholder="Ex.: relatorio, .pdf, invoices/2026" value="${escapeHtml(searchState.q)}" />
          </label>
          <label class="field">
            <span class="field-label">Tags (chave=valor ou chave, CSV)</span>
            <input id="gsearch-tag" type="text" class="input" placeholder="Ex.: env=prod, team=infra" value="${escapeHtml(searchState.tag)}" />
          </label>
          <label class="field">
            <span class="field-label">Bucket</span>
            <select id="gsearch-bucket" class="select">
              <option value="">Todos os buckets (${buckets.length})</option>
              ${buckets.map((b) => `<option value="${escapeHtml(b.name)}" ${searchState.bucket === b.name ? 'selected' : ''}>${escapeHtml(b.name)}</option>`).join('')}
            </select>
          </label>
        </div>

        <div class="config-grid" style="grid-template-columns:repeat(auto-fit, minmax(150px, 1fr));">
          <label class="field">
            <span class="field-label">Tipo de arquivo (MIME)</span>
            <select id="gsearch-mime" class="select select-sm">
              <option value="" ${!searchState.contentType ? 'selected' : ''}>Todos os tipos</option>
              <option value="image/" ${searchState.contentType === 'image/' ? 'selected' : ''}>Imagens (image/*)</option>
              <option value="application/pdf" ${searchState.contentType === 'application/pdf' ? 'selected' : ''}>PDF</option>
              <option value="video/" ${searchState.contentType === 'video/' ? 'selected' : ''}>Vídeos (video/*)</option>
              <option value="audio/" ${searchState.contentType === 'audio/' ? 'selected' : ''}>Áudio (audio/*)</option>
              <option value="text/" ${searchState.contentType === 'text/' ? 'selected' : ''}>Texto (text/*)</option>
              <option value="application/json" ${searchState.contentType === 'application/json' ? 'selected' : ''}>JSON</option>
              <option value="zip" ${searchState.contentType === 'zip' ? 'selected' : ''}>Compactados (zip)</option>
            </select>
          </label>
          <label class="field">
            <span class="field-label">Tamanho</span>
            <select id="gsearch-size" class="select select-sm">
              <option value="" ${!searchState.sizePreset ? 'selected' : ''}>Qualquer tamanho</option>
              <option value="lt1m" ${searchState.sizePreset === 'lt1m' ? 'selected' : ''}>Até 1 MB</option>
              <option value="1m_10m" ${searchState.sizePreset === '1m_10m' ? 'selected' : ''}>1 MB a 10 MB</option>
              <option value="gt10m" ${searchState.sizePreset === 'gt10m' ? 'selected' : ''}>Acima de 10 MB</option>
              <option value="gt100m" ${searchState.sizePreset === 'gt100m' ? 'selected' : ''}>Acima de 100 MB</option>
            </select>
          </label>
          <label class="field">
            <span class="field-label">Criptografia</span>
            <select id="gsearch-sse" class="select select-sm">
              <option value="" ${!searchState.sse ? 'selected' : ''}>Todas</option>
              <option value="AES256" ${searchState.sse === 'AES256' ? 'selected' : ''}>SSE-S3 (AES256)</option>
              <option value="none" ${searchState.sse === 'none' ? 'selected' : ''}>Sem SSE</option>
            </select>
          </label>
          <label class="field">
            <span class="field-label">Compressão</span>
            <select id="gsearch-comp" class="select select-sm">
              <option value="" ${!searchState.compression ? 'selected' : ''}>Todas</option>
              <option value="zstd" ${searchState.compression === 'zstd' ? 'selected' : ''}>zstd</option>
              <option value="none" ${searchState.compression === 'none' ? 'selected' : ''}>Sem compressão</option>
            </select>
          </label>
          <label class="field">
            <span class="field-label">Ordenar por</span>
            <select id="gsearch-sort" class="select select-sm">
              <option value="newest" ${searchState.sort === 'newest' ? 'selected' : ''}>Mais recentes</option>
              <option value="oldest" ${searchState.sort === 'oldest' ? 'selected' : ''}>Mais antigos</option>
              <option value="largest" ${searchState.sort === 'largest' ? 'selected' : ''}>Maior tamanho</option>
              <option value="smallest" ${searchState.sort === 'smallest' ? 'selected' : ''}>Menor tamanho</option>
              <option value="key" ${searchState.sort === 'key' ? 'selected' : ''}>Chave (A–Z)</option>
            </select>
          </label>
        </div>

        <div style="display:flex;justify-content:flex-end;gap:8px;flex-wrap:wrap;">
          <button id="gsearch-clear" type="button" class="btn btn-secondary btn-sm">Limpar filtros</button>
          <button id="gsearch-submit" type="submit" class="btn btn-primary btn-sm">Buscar</button>
        </div>
      </form>
    </section>

    <section class="panel">
      <div class="panel-toolbar" style="flex-wrap:wrap;gap:8px;">
        <strong id="gsearch-summary" style="font-size:13.5px;">Resultados</strong>
        <div id="gsearch-pager" style="display:flex;gap:6px;align-items:center;"></div>
      </div>
      <div id="gsearch-results">
        <div class="empty-state"><p>Buscando objetos...</p></div>
      </div>
    </section>
  `;

  const el = (id) => document.getElementById(id);

  const readForm = (resetOffset = true) => {
    searchState.q = (el('gsearch-q')?.value || '').trim();
    searchState.bucket = el('gsearch-bucket')?.value || '';
    searchState.tag = (el('gsearch-tag')?.value || '').trim();
    searchState.contentType = el('gsearch-mime')?.value || '';
    searchState.sizePreset = el('gsearch-size')?.value || '';
    searchState.sse = el('gsearch-sse')?.value || '';
    searchState.compression = el('gsearch-comp')?.value || '';
    searchState.sort = el('gsearch-sort')?.value || 'newest';
    if (resetOffset) searchState.offset = 0;
  };

  const runSearch = async () => {
    const resultsBox = el('gsearch-results');
    const summaryEl = el('gsearch-summary');
    const pagerEl = el('gsearch-pager');
    if (!resultsBox) return;

    const qs = new URLSearchParams({
      limit: String(PAGE_SIZE),
      offset: String(searchState.offset),
      sort: searchState.sort || 'newest',
    });
    if (searchState.q) qs.set('q', searchState.q);
    if (searchState.bucket) qs.set('bucket', searchState.bucket);
    if (searchState.contentType) qs.set('content_type', searchState.contentType);
    if (searchState.sse) qs.set('sse', searchState.sse);
    if (searchState.compression) qs.set('compression', searchState.compression);
    if (searchState.tag) {
      searchState.tag
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .forEach((t) => qs.append('tag', t));
    }
    const bounds = sizePresetBounds(searchState.sizePreset);
    if (bounds.min !== null) qs.set('min_size', String(bounds.min));
    if (bounds.max !== null) qs.set('max_size', String(bounds.max));

    try {
      const res = await apiRequest(`/api/v1/objects/search?${qs.toString()}`);
      const items = res.items || [];
      const total = Number(res.total || 0);
      const start = total === 0 ? 0 : searchState.offset + 1;
      const end = Math.min(searchState.offset + items.length, total);

      summaryEl.textContent = total === 0
        ? 'Nenhum objeto encontrado'
        : `Exibindo ${start}–${end} de ${total} objeto(s)`;

      const hasPrev = searchState.offset > 0;
      const hasNext = searchState.offset + items.length < total;
      pagerEl.innerHTML = total > PAGE_SIZE ? `
        <button id="gsearch-prev" type="button" class="btn btn-secondary btn-sm" ${hasPrev ? '' : 'disabled'}>Anterior</button>
        <button id="gsearch-next" type="button" class="btn btn-secondary btn-sm" ${hasNext ? '' : 'disabled'}>Próxima</button>
      ` : '';
      el('gsearch-prev')?.addEventListener('click', () => {
        searchState.offset = Math.max(0, searchState.offset - PAGE_SIZE);
        runSearch();
      });
      el('gsearch-next')?.addEventListener('click', () => {
        searchState.offset += PAGE_SIZE;
        runSearch();
      });

      if (items.length === 0) {
        resultsBox.innerHTML = `<div class="empty-state"><h3>Nenhum objeto corresponde aos filtros</h3><p>Tente ajustar o termo de busca, remover uma tag ou selecionar todos os buckets.</p></div>`;
        return;
      }

      resultsBox.innerHTML = `
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Bucket</th>
                <th>Chave / Objeto</th>
                <th>Tags</th>
                <th>Tipo</th>
                <th>Tamanho</th>
                <th>Modificado</th>
                <th class="col-right">Ações</th>
              </tr>
            </thead>
            <tbody>
              ${items.map((it) => {
                const dlUrl = `/api/v1/buckets/${encodeURIComponent(it.bucket_name)}/objects/download?key=${encodeURIComponent(it.key)}`;
                return `
                  <tr>
                    <td><span class="badge badge-neutral">${escapeHtml(it.bucket_name)}</span></td>
                    <td class="cell-mono" style="word-break:break-all;">
                      <button type="button" class="btn-link" style="text-align:left;font-family:var(--font-mono);" data-open-bucket="${escapeHtml(it.bucket_name)}" data-open-key="${escapeHtml(it.key)}">${escapeHtml(it.key)}</button>
                      ${renderObjectFlags(it)}
                    </td>
                    <td>${renderTagChips(it.tags)}</td>
                    <td class="mono-subtle">${escapeHtml(it.content_type || 'application/octet-stream')}</td>
                    <td class="cell-mono" style="white-space:nowrap;">${formatBytes(it.size)}</td>
                    <td class="cell-mono" style="white-space:nowrap;">${formatDate(it.created_at)}</td>
                    <td class="col-right" style="white-space:nowrap;">
                      <div class="row-actions">
                        <button type="button" class="btn btn-secondary btn-sm" data-open-bucket="${escapeHtml(it.bucket_name)}" data-open-key="${escapeHtml(it.key)}">Abrir</button>
                        <a href="${escapeHtml(dlUrl)}" class="btn btn-secondary btn-sm" style="text-decoration:none;">Baixar</a>
                        <button type="button" class="btn btn-secondary btn-sm" data-copy-s3="${escapeHtml(`s3://${it.bucket_name}/${it.key}`)}">Copiar URI</button>
                      </div>
                    </td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        </div>
      `;

      resultsBox.querySelectorAll('[data-open-bucket]').forEach((btn) => {
        btn.addEventListener('click', () => {
          openBucketAtKey(btn.dataset.openBucket, btn.dataset.openKey);
        });
      });
      resultsBox.querySelectorAll('[data-copy-s3]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          await copyText(btn.dataset.copyS3);
          showToast('URI S3 copiada');
        });
      });
      resultsBox.querySelectorAll('[data-filter-tag]').forEach((btn) => {
        btn.addEventListener('click', () => {
          el('gsearch-tag').value = btn.dataset.filterTag;
          readForm(true);
          runSearch();
        });
      });
    } catch (err) {
      resultsBox.innerHTML = `<div class="inline-alert inline-alert-danger" style="margin:12px;">${escapeHtml(err.message)}</div>`;
    }
  };

  el('global-search-form').addEventListener('submit', (e) => {
    e.preventDefault();
    readForm(true);
    runSearch();
  });
  ['gsearch-bucket', 'gsearch-mime', 'gsearch-size', 'gsearch-sse', 'gsearch-comp', 'gsearch-sort'].forEach((id) => {
    el(id)?.addEventListener('change', () => {
      readForm(true);
      runSearch();
    });
  });
  el('gsearch-clear').addEventListener('click', () => {
    searchState.q = '';
    searchState.bucket = '';
    searchState.tag = '';
    searchState.contentType = '';
    searchState.sizePreset = '';
    searchState.compression = '';
    searchState.sse = '';
    searchState.sort = 'newest';
    searchState.offset = 0;
    renderSearchView(main, ctx);
  });

  el('gsearch-q')?.focus();
  await runSearch();
}
