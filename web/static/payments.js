import { apiRequest } from './api.js';
import { escapeHtml, formatBRL, formatDate, copyText, showToast } from './utils.js';

export function openInvoicePaymentModal({ invoice, provider, openModal, closeModal, onPaid }) {
  let activeMethod = provider === 'stripe' ? 'card' : 'pix';
  let pollTimer = null;
  let loadSeq = 0;

  const stopPolling = () => {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  };

  const renderBody = (tx, provName, loading = false, errMsg = '') => {
    const isSandbox = provName === 'simulated';
    const supportsPix = provName === 'simulated' || provName === 'asaas';
    const body = document.getElementById('modal-body');
    if (!body) return;

    let content = '';
    if (errMsg) {
      content = `<div class="inline-alert inline-alert-danger">${escapeHtml(errMsg)}</div>`;
    } else if (loading) {
      content = `<div style="padding:28px;text-align:center;color:var(--text-muted);">Gerando cobrança ${activeMethod === 'pix' ? 'Pix' : 'Cartão'}...</div>`;
    } else if (tx) {
      if (tx.status === 'paid') {
        stopPolling();
        content = `
          <div class="inline-alert inline-alert-accent" style="margin-bottom:14px;">
            Pagamento confirmado automaticamente! A fatura <strong>${escapeHtml(invoice.invoice_number)}</strong> foi quitada.
          </div>
          <div class="modal-actions">
            <button type="button" class="btn btn-primary" id="pay-done-btn">Concluir</button>
          </div>
        `;
      } else if (activeMethod === 'pix') {
        const safeQr = typeof tx.pix_qr_code === 'string' && /^(data:image\/(png|svg\+xml);base64,|https:\/\/)/i.test(tx.pix_qr_code.trim())
          ? tx.pix_qr_code.trim()
          : '';
        content = `
          <div class="pix-box">
            ${safeQr ? `<img src="${escapeHtml(safeQr)}" alt="QR Code Pix" class="pix-qr" />` : ''}
            <div class="pix-details">
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
                <span class="badge badge-accent">Pix Copia e Cola</span>
                ${isSandbox ? `<span class="badge badge-neutral">Modo Sandbox</span>` : ''}
              </div>
              <div class="copy-line" style="margin-bottom:10px;">
                <code class="dns-val">${escapeHtml(tx.pix_copy_paste || '')}</code>
                <button type="button" class="btn btn-secondary btn-sm" id="copy-pix-code-btn">Copiar</button>
              </div>
              <p class="field-hint" style="margin:0 0 12px;">
                Valor: <strong>${formatBRL(tx.amount_cents)}</strong>
                ${tx.expires_at ? ` · Expira em ${formatDate(tx.expires_at)}` : ''}
              </p>
              ${isSandbox ? `
                <button type="button" class="btn btn-primary" id="simulate-pay-btn">Simular pagamento aprovado</button>
              ` : `<p class="field-hint" style="margin:0;">Aguardando confirmação automática do banco via webhook...</p>`}
            </div>
          </div>
        `;
      } else {
        const safeCheckoutUrl = typeof tx.checkout_url === 'string' && /^https?:\/\//i.test(tx.checkout_url.trim())
          ? tx.checkout_url.trim()
          : '';
        content = `
          <div class="panel" style="padding:18px;">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
              <span class="badge badge-accent">Cartão de Crédito</span>
              ${isSandbox ? `<span class="badge badge-neutral">Modo Sandbox</span>` : ''}
            </div>
            <p class="field-hint" style="margin:0 0 14px;">
              Total a pagar: <strong>${formatBRL(tx.amount_cents)}</strong> (${escapeHtml(invoice.invoice_number)}).
            </p>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              ${!isSandbox && safeCheckoutUrl ? `
                <a href="${escapeHtml(safeCheckoutUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-primary" style="text-decoration:none;">Abrir Checkout Seguro</a>
              ` : ''}
              ${isSandbox ? `
                <button type="button" class="btn btn-primary" id="simulate-pay-btn">Simular pagamento aprovado</button>
              ` : ''}
            </div>
          </div>
        `;
      }
    }

    body.innerHTML = `
      <div id="pay-invoice-root">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:14px;flex-wrap:wrap;">
          <div>
            <strong style="font-size:15px;">${escapeHtml(invoice.invoice_number)}</strong>
            <span class="mono-subtle" style="margin-left:8px;">${escapeHtml(invoice.plan_name)}</span>
          </div>
          <span class="stat-value" style="font-size:20px;">${formatBRL(invoice.total_cents)}</span>
        </div>
        <div class="modal-tabs" style="margin-bottom:16px;">
          ${supportsPix ? `<button type="button" class="tab-btn ${activeMethod === 'pix' ? 'active' : ''}" id="pay-tab-pix">Pix</button>` : ''}
          <button type="button" class="tab-btn ${activeMethod === 'card' ? 'active' : ''}" id="pay-tab-card">Cartão de crédito</button>
        </div>
        ${content}
      </div>
    `;

    document.getElementById('pay-tab-pix')?.addEventListener('click', () => {
      if (activeMethod !== 'pix') {
        activeMethod = 'pix';
        loadCharge();
      }
    });
    document.getElementById('pay-tab-card')?.addEventListener('click', () => {
      if (activeMethod !== 'card') {
        activeMethod = 'card';
        loadCharge();
      }
    });
    document.getElementById('copy-pix-code-btn')?.addEventListener('click', async () => {
      await copyText(tx.pix_copy_paste || '');
      showToast('Código Pix copiado');
    });
    document.getElementById('simulate-pay-btn')?.addEventListener('click', async (ev) => {
      ev.currentTarget.disabled = true;
      ev.currentTarget.textContent = 'Confirmando...';
      try {
        const res = await apiRequest(`/api/v1/billing/payments/${encodeURIComponent(tx.id)}/simulate-confirm`, {
          method: 'POST',
        });
        showToast('Pagamento aprovado e fatura baixada!');
        renderBody(res.transaction, provName, false, '');
        if (onPaid) await onPaid();
      } catch (err) {
        showToast(err.message, 'error');
        renderBody(tx, provName, false, err.message);
      }
    });
    document.getElementById('pay-done-btn')?.addEventListener('click', () => {
      stopPolling();
      closeModal();
    });
  };

  const loadCharge = async () => {
    const seq = ++loadSeq;
    stopPolling();
    renderBody(null, provider || 'simulated', true, '');
    try {
      const res = await apiRequest(`/api/v1/billing/invoices/${encodeURIComponent(invoice.id)}/pay`, {
        method: 'POST',
        body: { method: activeMethod },
      });
      if (seq !== loadSeq || !document.getElementById('pay-invoice-root')) return;
      const provName = res.provider || provider || 'simulated';
      renderBody(res.transaction, provName, false, '');
      if (res.transaction?.status === 'pending') {
        stopPolling();
        pollTimer = setInterval(async () => {
          if (seq !== loadSeq || !document.getElementById('pay-invoice-root')) {
            stopPolling();
            return;
          }
          try {
            const inv = await apiRequest(`/api/v1/billing/invoices/${encodeURIComponent(invoice.id)}`);
            if (seq !== loadSeq || !document.getElementById('pay-invoice-root')) {
              stopPolling();
              return;
            }
            if (inv.status === 'paid') {
              stopPolling();
              showToast('Pagamento confirmado!');
              renderBody({ ...res.transaction, status: 'paid' }, provName, false, '');
              if (onPaid) await onPaid();
            }
          } catch {}
        }, 4000);
      }
    } catch (err) {
      if (seq !== loadSeq || !document.getElementById('pay-invoice-root')) return;
      renderBody(null, provider || 'simulated', false, err.message);
    }
  };

  if (provider === 'stripe') {
    activeMethod = 'card';
  }
  openModal(`Pagar Fatura — ${invoice.invoice_number}`, '', true);
  loadCharge();
}
