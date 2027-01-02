import { apiRequest, uploadFileWithProgress, setActiveOrgId, getActiveOrgId } from './api.js';
import {
  escapeHtml,
  formatBytes,
  formatBRL,
  formatDate,
  baseName,
  isValidBucketName,
  canPreviewText,
  canPreviewImage,
  canPreviewPDF,
  canPreviewVideo,
  canPreviewAudio,
  copyText,
  showToast,
} from './utils.js';
import { renderOrgView, openCreateOrgModal } from './orgs.js';
import { openInvoicePaymentModal } from './payments.js';
import { renderMigrationsView, stopMigrationsPolling } from './migrations.js';

const GB = 1024 * 1024 * 1024;

const state = {
  user: null,
  orgs: [],
  activeOrgId: localStorage.getItem('kloud-org-id') || '',
  paymentProvider: 'simulated',
  signupEnabled: true,
  oidcOnly: false,
  oidcProviderName: 'SSO',
  authMode: 'login', // login | register | forgot | reset
  resetToken: '',
  pendingInviteToken: '',
  verifyBannerDismissed: false,
  lastUnverifiedEmail: '',
  s3PublicURL: 'http://localhost:9000',
  consolePublicURL: window.location.origin,
  region: 'us-east-1',
  websiteDomain: '',
  view: 'buckets', // buckets | explorer | migrations | org | billing | shares | keys | users | monitoring | guide
  billingTab: 'overview', // overview | invoices | plans | admin
  billingMonth: new Date().toISOString().slice(0, 7),
  viewMode: localStorage.getItem('kloud-view-mode') || 'list', // list | grid
  currentBucket: null,
  prefix: '',
  searchQuery: '',
  selectedKeys: new Set(),
  showVersions: false,
  drawerObject: null,
  drawerTab: 'details',
  uploads: [],
  uploadSeq: 1,
  uploadAutoCloseTimer: null,
  uploadHovering: false,
  auditFilter: { source: '', bucket: '', action: '' },
};

const el = (id) => document.getElementById(id);

function applyTheme(theme) {
  const isDark = theme !== 'light';
  document.documentElement.setAttribute('data-theme', isDark ? 'dark' : 'light');
  localStorage.setItem('kloud-theme', isDark ? 'dark' : 'light');
  const lbl = el('theme-toggle-label');
  if (lbl) lbl.textContent = isDark ? 'Modo claro' : 'Modo escuro';
  const meta = el('meta-theme-color');
  if (meta) meta.setAttribute('content', isDark ? '#111111' : '#f6f6f6');
  const icon = el('theme-toggle-icon');
  if (icon) {
    icon.innerHTML = isDark
      ? '<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>'
      : '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>';
  }
}

function init() {
  applyTheme(localStorage.getItem('kloud-theme') || 'dark');

  el('login-form').addEventListener('submit', onLoginSubmit);
  el('register-form')?.addEventListener('submit', onRegisterSubmit);
  el('forgot-form')?.addEventListener('submit', onForgotSubmit);
  el('reset-form')?.addEventListener('submit', onResetSubmit);
  el('auth-tab-login')?.addEventListener('click', () => setAuthMode('login'));
  el('auth-tab-register')?.addEventListener('click', () => setAuthMode('register'));
  el('show-forgot-btn')?.addEventListener('click', () => setAuthMode('forgot'));
  el('back-to-login-from-forgot')?.addEventListener('click', () => setAuthMode('login'));
  el('back-to-login-from-reset')?.addEventListener('click', () => {
    state.resetToken = '';
    cleanQueryParams(['reset_token']);
    setAuthMode('login');
  });
  el('resend-verify-link')?.addEventListener('click', async () => {
    const email = state.lastUnverifiedEmail || el('login-identifier').value.trim();
    if (!email) return;
    try {
      const res = await apiRequest('/api/v1/auth/resend-verification', {
        method: 'POST',
        body: { email },
      });
      showAuthInfo(res.message || 'Novo link de confirmação enviado.');
    } catch (err) {
      showAuthError(err.message);
    }
  });

  el('org-switcher')?.addEventListener('change', (e) => {
    if (e.target.value) setActiveOrg(e.target.value);
  });
  el('new-org-btn')?.addEventListener('click', () => {
    openCreateOrgModal({
      openModal,
      closeModal,
      onCreated: async (org) => {
        await refreshOrgs();
        await setActiveOrg(org.id);
      },
    });
  });

  el('banner-resend-verify-btn')?.addEventListener('click', async () => {
    try {
      const res = await apiRequest('/api/v1/auth/resend-verification', {
        method: 'POST',
        body: { email: state.user?.email || '' },
      });
      showToast(res.message || 'Link de confirmação reenviado');
    } catch (err) {
      showToast(err.message, 'error');
    }
  });
  el('banner-dismiss-verify-btn')?.addEventListener('click', () => {
    state.verifyBannerDismissed = true;
    el('email-verify-banner')?.classList.add('hidden');
  });

  el('logout-btn').addEventListener('click', onLogout);
  el('theme-toggle-btn').addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme');
    applyTheme(cur === 'dark' ? 'light' : 'dark');
  });
  el('security-2fa-btn').addEventListener('click', open2FAModal);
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

  const tray = el('upload-tray');
  tray.addEventListener('mouseenter', () => {
    state.uploadHovering = true;
    clearUploadAutoClose();
  });
  tray.addEventListener('mouseleave', () => {
    state.uploadHovering = false;
    maybeScheduleUploadAutoClose();
  });
  el('upload-tray-clear').addEventListener('click', () => {
    state.uploads = state.uploads.filter((u) => u.status === 'uploading');
    clearUploadAutoClose();
    renderUploadTray();
  });
  el('upload-tray-close').addEventListener('click', () => {
    state.uploads = state.uploads.filter((u) => u.status === 'uploading');
    clearUploadAutoClose();
    renderUploadTray();
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (!el('modal').classList.contains('hidden')) closeModal();
      else if (!el('object-drawer').classList.contains('hidden')) closeDrawer();
      return;
    }
    const tag = (e.target?.tagName || '').toLowerCase();
    const typing = tag === 'input' || tag === 'textarea' || tag === 'select' || e.target?.isContentEditable;
    const modalOpen = !el('modal').classList.contains('hidden');
    if (typing || modalOpen || e.ctrlKey || e.metaKey || e.altKey) return;
    if (state.view !== 'explorer') return;

    if (e.key === '/') {
      const search = el('explorer-search');
      if (search) {
        e.preventDefault();
        search.focus();
      }
    } else if (e.key.toLowerCase() === 'u') {
      const inp = el('file-input-hidden');
      if (inp) {
        e.preventDefault();
        inp.click();
      }
    } else if (e.key.toLowerCase() === 'n') {
      e.preventDefault();
      openCreateFolderModal();
    } else if (e.key.toLowerCase() === 'g') {
      e.preventDefault();
      state.viewMode = state.viewMode === 'grid' ? 'list' : 'grid';
      localStorage.setItem('kloud-view-mode', state.viewMode);
      renderExplorerView();
    }
  });

  bootstrapSession();
}

function cleanQueryParams(names) {
  const url = new URL(window.location.href);
  let changed = false;
  names.forEach((n) => {
    if (url.searchParams.has(n)) {
      url.searchParams.delete(n);
      changed = true;
    }
  });
  if (changed) {
    window.history.replaceState({}, '', url.pathname + (url.search ? url.search : '') + url.hash);
  }
}

function showAuthError(msg) {
  const errBox = el('login-error');
  const infoBox = el('login-info');
  if (infoBox) infoBox.classList.add('hidden');
  if (errBox) {
    errBox.textContent = msg;
    errBox.classList.remove('hidden');
  }
}

function showAuthInfo(msg) {
  const errBox = el('login-error');
  const infoBox = el('login-info');
  if (errBox) errBox.classList.add('hidden');
  if (infoBox) {
    infoBox.textContent = msg;
    infoBox.classList.remove('hidden');
  }
}

function setAuthMode(mode) {
  state.authMode = mode;
  el('login-error')?.classList.add('hidden');
  el('login-info')?.classList.add('hidden');
  el('resend-verify-link')?.classList.add('hidden');

  const showTabs = state.signupEnabled && (mode === 'login' || mode === 'register');
  el('auth-tabs')?.classList.toggle('hidden', !showTabs);
  el('auth-tab-login')?.classList.toggle('active', mode === 'login');
  el('auth-tab-register')?.classList.toggle('active', mode === 'register');

  el('login-form')?.classList.toggle('hidden', mode !== 'login');
  el('register-form')?.classList.toggle('hidden', mode !== 'register');
  el('forgot-form')?.classList.toggle('hidden', mode !== 'forgot');
  el('reset-form')?.classList.toggle('hidden', mode !== 'reset');
  el('login-sso-wrap')?.classList.toggle('hidden', mode !== 'login' || !el('login-sso-btn')?.dataset.enabled);

  const heading = el('login-heading');
  const sub = el('login-subtitle');
  if (heading && sub) {
    if (mode === 'register') {
      heading.textContent = 'Criar sua conta';
      sub.textContent = 'Provisione buckets compatíveis com S3 em segundos no plano gratuito.';
    } else if (mode === 'forgot') {
      heading.textContent = 'Recuperar senha';
      sub.textContent = 'Informe seu e-mail cadastrado para receber um link seguro de redefinição.';
    } else if (mode === 'reset') {
      heading.textContent = 'Definir nova senha';
      sub.textContent = 'Escolha uma nova senha com pelo menos 8 caracteres para acessar o console.';
    } else {
      heading.textContent = 'Entrar no Console';
      sub.textContent = 'Gerencie buckets, objetos, versões e chaves de acesso da sua nuvem S3.';
    }
  }
}

function clearUploadAutoClose() {
  if (state.uploadAutoCloseTimer) {
    clearTimeout(state.uploadAutoCloseTimer);
    state.uploadAutoCloseTimer = null;
  }
}

function maybeScheduleUploadAutoClose() {
  clearUploadAutoClose();
  if (state.uploads.length === 0 || state.uploadHovering) return;
  const allDoneNoError = state.uploads.every((u) => u.status === 'done');
  if (allDoneNoError) {
    state.uploadAutoCloseTimer = setTimeout(() => {
      if (!state.uploadHovering && state.uploads.every((u) => u.status === 'done')) {
        state.uploads = [];
        renderUploadTray();
      }
    }, 4000);
  }
}

function closeMobileSidebar() {
  el('sidebar').classList.remove('open');
}

async function acceptPendingInviteIfAny() {
  if (!state.pendingInviteToken) return;
  const token = state.pendingInviteToken;
  state.pendingInviteToken = '';
  cleanQueryParams(['invite_token']);
  try {
    const res = await apiRequest('/api/v1/orgs/invites/accept', {
      method: 'POST',
      body: { token },
    });
    const orgId = res.org?.id || res.org_id || '';
    showToast(`Convite aceito! Você entrou em ${res.org?.name || 'nova organização'}.`);
    await refreshOrgs();
    if (orgId) {
      state.activeOrgId = orgId;
      localStorage.setItem('kloud-org-id', orgId);
      setActiveOrgId(orgId);
      populateOrgSwitcher();
    }
  } catch (err) {
    showToast(err.message || 'Falha ao aceitar convite', 'error');
  }
}

async function bootstrapSession() {
  const params = new URLSearchParams(window.location.search);
  const verifyToken = params.get('verify_token');
  const resetToken = params.get('reset_token');
  const inviteToken = params.get('invite_token');
  const requestedView = params.get('view');

  if (inviteToken) {
    state.pendingInviteToken = inviteToken;
  }

  let verifyMessage = '';
  let verifyErr = '';
  if (verifyToken) {
    cleanQueryParams(['verify_token']);
    try {
      await apiRequest('/api/v1/auth/verify-email', { method: 'POST', body: { token: verifyToken } });
      verifyMessage = 'E-mail confirmado com sucesso!';
    } catch (err) {
      verifyErr = err.message || 'Link de confirmação inválido ou expirado.';
    }
  }

  if (resetToken) {
    state.resetToken = resetToken;
    await showLogin('reset');
    return;
  }

  try {
    const data = await apiRequest('/api/v1/auth/me');
    applySession(data);
    await acceptPendingInviteIfAny();
    showApp();
    if (verifyMessage) showToast(verifyMessage);
    if (verifyErr) showToast(verifyErr, 'error');
    const initialView = ['buckets', 'migrations', 'org', 'billing', 'shares', 'keys', 'users', 'monitoring', 'guide'].includes(requestedView)
      ? requestedView
      : 'buckets';
    navigate(initialView);
  } catch {
    await showLogin('login');
    if (verifyMessage) showAuthInfo(verifyMessage);
    else if (verifyErr) showAuthError(verifyErr);
    else if (state.pendingInviteToken) {
      showAuthInfo(state.oidcOnly
        ? `Entre com ${state.oidcProviderName || 'SSO'} para aceitar o convite da organização.`
        : 'Entre ou crie sua conta para aceitar o convite da organização.');
    }
  }
}

function populateOrgSwitcher() {
  const sel = el('org-switcher');
  if (!sel) return;
  const orgs = state.orgs || [];
  if (orgs.length === 0 && state.user) {
    sel.innerHTML = `<option value="${escapeHtml(state.user.id)}">${escapeHtml(state.user.username)} (Pessoal)</option>`;
    sel.value = state.user.id;
    return;
  }
  sel.innerHTML = orgs.map((o) =>
    `<option value="${escapeHtml(o.id)}">${escapeHtml(o.name)} (${o.is_personal ? 'Pessoal' : 'Equipe'})</option>`
  ).join('');
  if (state.activeOrgId) {
    sel.value = state.activeOrgId;
  }
}

async function refreshOrgs() {
  try {
    const res = await apiRequest('/api/v1/orgs');
    state.orgs = res.orgs || [];
    if (!state.orgs.some((o) => o.id === state.activeOrgId)) {
      state.activeOrgId = state.orgs[0]?.id || state.user?.id || '';
      setActiveOrgId(state.activeOrgId);
      if (state.activeOrgId) localStorage.setItem('kloud-org-id', state.activeOrgId);
    }
    populateOrgSwitcher();
  } catch {}
}

async function setActiveOrg(orgId) {
  state.activeOrgId = orgId || state.user?.id || '';
  setActiveOrgId(state.activeOrgId);
  if (state.activeOrgId) {
    localStorage.setItem('kloud-org-id', state.activeOrgId);
  } else {
    localStorage.removeItem('kloud-org-id');
  }
  populateOrgSwitcher();
  state.currentBucket = null;
  state.prefix = '';
  state.selectedKeys.clear();
  closeDrawer();
  const nextView = state.view === 'explorer' ? 'buckets' : state.view;
  navigate(nextView);
}

function applySession(data) {
  state.user = data.user;
  state.s3PublicURL = data.s3_public_url || 'http://localhost:9000';
  state.consolePublicURL = data.console_public_url || window.location.origin;
  state.region = data.region || 'us-east-1';
  state.websiteDomain = data.website_domain || '';
  state.paymentProvider = data.payment_provider || state.paymentProvider || 'simulated';
  state.oidcOnly = !!data.oidc_only;
  state.oidcProviderName = data.oidc_provider_name || state.oidcProviderName || 'SSO';
  if (data.signup_enabled !== undefined) {
    state.signupEnabled = !!data.signup_enabled;
  }

  state.orgs = data.orgs || [];
  const stored = localStorage.getItem('kloud-org-id') || state.activeOrgId;
  if (stored && state.orgs.some((o) => o.id === stored)) {
    state.activeOrgId = stored;
  } else {
    state.activeOrgId = data.active_org_id || state.orgs[0]?.id || state.user.id;
  }
  setActiveOrgId(state.activeOrgId);
  if (state.activeOrgId) localStorage.setItem('kloud-org-id', state.activeOrgId);
  populateOrgSwitcher();

  const displayName = state.user.display_name || state.user.username || 'Usuário';
  el('sidebar-endpoint').textContent = state.s3PublicURL;
  el('user-name').textContent = displayName;
  el('user-role').textContent = state.user.role === 'admin' ? 'Administrador' : 'Usuário';
  el('user-avatar').textContent = displayName.slice(0, 1).toUpperCase();
  el('security-2fa-btn')?.classList.toggle('hidden', state.oidcOnly);

  const isAdmin = state.user.role === 'admin';
  el('nav-users').classList.toggle('hidden', !isAdmin);
  el('nav-monitoring').classList.toggle('hidden', !isAdmin);

  const showVerifyBanner = !state.oidcOnly && !state.user.email_verified && !state.verifyBannerDismissed;
  el('email-verify-banner')?.classList.toggle('hidden', !showVerifyBanner);
}

const SSO_ERROR_MESSAGES = {
  access_denied: 'O acesso foi negado ou cancelado no provedor de identidade.',
  invalid_state: 'Sessão de autenticação expirada ou inválida. Tente entrar novamente.',
  invalid_issuer: 'Resposta recebida de um emissor de identidade inválido.',
  discovery: 'Não foi possível contactar o provedor de identidade agora. Tente novamente em instantes.',
  token_exchange: 'Falha ao validar o código de autorização com o provedor de identidade.',
  id_token: 'O token de identidade retornado é inválido ou não pôde ser verificado.',
  nonce: 'Validação de segurança (nonce) falhou. Inicie o login novamente.',
  userinfo: 'Não foi possível carregar os dados do seu perfil no provedor de identidade.',
  account: 'Sua conta não está disponível ou foi desativada.',
  session: 'Não foi possível criar sua sessão local. Tente novamente.',
};

async function showLogin(initialMode = 'login') {
  el('app-shell').classList.add('hidden');
  el('login-view').classList.remove('hidden');
  el('login-totp-wrap').classList.add('hidden');
  el('login-totp').value = '';
  el('login-submit').textContent = 'Acessar console';

  const ssoBtn = el('login-sso-btn');
  const ssoOnlyWrap = el('login-sso-only-wrap');
  const ssoOnlyBtn = el('login-sso-only-btn');
  let oidcEnabled = false;
  state.oidcOnly = false;

  try {
    const prov = await apiRequest('/api/v1/auth/providers');
    state.signupEnabled = prov.signup_enabled !== false;
    state.paymentProvider = prov.payment_provider || 'simulated';
    oidcEnabled = !!prov.oidc_enabled;
    state.oidcOnly = !!prov.oidc_only;
    state.oidcProviderName = prov.oidc_provider_name || 'SSO';
  } catch {
    oidcEnabled = false;
    state.oidcOnly = false;
  }

  const oidcHref = state.pendingInviteToken
    ? `/api/v1/auth/oidc/login?return_to=${encodeURIComponent(`/?invite_token=${state.pendingInviteToken}`)}`
    : '/api/v1/auth/oidc/login';

  if (oidcEnabled) {
    ssoBtn.dataset.enabled = '1';
    ssoBtn.href = oidcHref;
    ssoBtn.textContent = `Entrar com ${state.oidcProviderName}`;
    if (ssoOnlyBtn) {
      ssoOnlyBtn.href = oidcHref;
      ssoOnlyBtn.textContent = `Entrar com ${state.oidcProviderName}`;
    }
  } else {
    ssoBtn.dataset.enabled = '';
    ssoBtn.href = '/api/v1/auth/oidc/login';
    if (ssoOnlyBtn) ssoOnlyBtn.href = '/api/v1/auth/oidc/login';
  }

  if (state.oidcOnly) {
    el('login-error')?.classList.add('hidden');
    el('login-info')?.classList.add('hidden');
    el('auth-tabs')?.classList.add('hidden');
    el('login-form')?.classList.add('hidden');
    el('register-form')?.classList.add('hidden');
    el('forgot-form')?.classList.add('hidden');
    el('reset-form')?.classList.add('hidden');
    el('login-sso-wrap')?.classList.add('hidden');
    ssoOnlyWrap?.classList.remove('hidden');
    const heading = el('login-heading');
    const sub = el('login-subtitle');
    if (heading) heading.textContent = 'Entrar no Console';
    if (sub) sub.textContent = `Acesso autenticado via ${state.oidcProviderName}.`;
  } else {
    ssoOnlyWrap?.classList.add('hidden');
    const mode = (initialMode === 'register' && !state.signupEnabled) ? 'login' : initialMode;
    setAuthMode(mode);
  }

  const params = new URLSearchParams(window.location.search);
  const ssoErr = params.get('sso_error');
  if (ssoErr) {
    showAuthError(SSO_ERROR_MESSAGES[ssoErr] || `Falha no login via ${state.oidcProviderName} (${ssoErr}).`);
  }
}

function showApp() {
  el('login-view').classList.add('hidden');
  el('app-shell').classList.remove('hidden');
}

async function onLoginSubmit(e) {
  e.preventDefault();
  const identifier = el('login-identifier').value.trim();
  const password = el('login-password').value;
  const totp_code = el('login-totp').value.trim();
  const errBox = el('login-error');
  const btn = el('login-submit');
  errBox.classList.add('hidden');
  el('login-info')?.classList.add('hidden');
  el('resend-verify-link')?.classList.add('hidden');
  btn.disabled = true;
  btn.textContent = 'Entrando...';

  try {
    const data = await apiRequest('/api/v1/auth/login', {
      method: 'POST',
      body: { identifier, password, totp_code },
    });
    if (data.mfa_required) {
      el('login-totp-wrap').classList.remove('hidden');
      el('login-totp').focus();
      btn.textContent = 'Validar código 2FA';
      btn.disabled = false;
      return;
    }
    el('login-password').value = '';
    el('login-totp').value = '';
    el('login-totp-wrap').classList.add('hidden');
    applySession(data);
    await acceptPendingInviteIfAny();
    showApp();
    navigate('buckets');
  } catch (err) {
    if (err.data?.code === 'email_not_verified') {
      state.lastUnverifiedEmail = err.data.email || identifier;
      el('resend-verify-link')?.classList.remove('hidden');
    }
    showAuthError(err.message || 'Falha ao autenticar');
    btn.textContent = el('login-totp-wrap').classList.contains('hidden') ? 'Acessar console' : 'Validar código 2FA';
  } finally {
    btn.disabled = false;
  }
}

async function onRegisterSubmit(e) {
  e.preventDefault();
  const btn = el('register-submit');
  el('login-error')?.classList.add('hidden');
  el('login-info')?.classList.add('hidden');
  btn.disabled = true;
  btn.textContent = 'Criando conta...';
  try {
    const data = await apiRequest('/api/v1/auth/register', {
      method: 'POST',
      body: {
        username: el('register-username').value.trim(),
        email: el('register-email').value.trim(),
        password: el('register-password').value,
      },
    });
    el('register-password').value = '';
    if (data.verification_required) {
      setAuthMode('login');
      showAuthInfo('Conta criada! Enviamos um link de confirmação para o seu e-mail.');
      return;
    }
    applySession(data);
    await acceptPendingInviteIfAny();
    showApp();
    showToast('Conta criada com sucesso! Bem-vindo ao Kloud.');
    navigate('buckets');
  } catch (err) {
    showAuthError(err.message || 'Falha ao criar conta');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Criar conta gratuita';
  }
}

async function onForgotSubmit(e) {
  e.preventDefault();
  const btn = el('forgot-submit');
  el('login-error')?.classList.add('hidden');
  el('login-info')?.classList.add('hidden');
  btn.disabled = true;
  btn.textContent = 'Enviando...';
  try {
    const res = await apiRequest('/api/v1/auth/forgot-password', {
      method: 'POST',
      body: { email: el('forgot-email').value.trim() },
    });
    showAuthInfo(res.message || 'Se o e-mail existir, enviamos um link de redefinição.');
  } catch (err) {
    showAuthError(err.message || 'Falha ao solicitar recuperação');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Enviar link de redefinição';
  }
}

async function onResetSubmit(e) {
  e.preventDefault();
  const btn = el('reset-submit');
  el('login-error')?.classList.add('hidden');
  el('login-info')?.classList.add('hidden');
  btn.disabled = true;
  btn.textContent = 'Salvando...';
  try {
    const res = await apiRequest('/api/v1/auth/reset-password', {
      method: 'POST',
      body: {
        token: state.resetToken,
        new_password: el('reset-password').value,
      },
    });
    el('reset-password').value = '';
    state.resetToken = '';
    cleanQueryParams(['reset_token']);
    setAuthMode('login');
    showAuthInfo(res.message || 'Senha redefinida com sucesso. Faça login novamente.');
  } catch (err) {
    showAuthError(err.message || 'Falha ao redefinir senha');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Salvar nova senha';
  }
}

async function onLogout() {
  let logoutURL = '';
  try {
    const res = await apiRequest('/api/v1/auth/logout', { method: 'POST' });
    logoutURL = res?.logout_url || '';
  } catch {}
  stopMigrationsPolling();
  setActiveOrgId('');
  localStorage.removeItem('kloud-org-id');
  state.user = null;
  state.orgs = [];
  state.activeOrgId = '';
  state.currentBucket = null;
  state.verifyBannerDismissed = false;
  closeDrawer();
  closeModal();
  if (logoutURL) {
    window.location.assign(logoutURL);
    return;
  }
  showLogin('login');
}

function open2FAModal() {
  const enabled = !!state.user?.totp_enabled;
  if (enabled) {
    openModal('Segurança — Autenticação 2FA', `
      <div id="mfa-err" class="inline-alert inline-alert-danger hidden"></div>
      <div class="inline-alert inline-alert-info">
        A autenticação em duas etapas (TOTP) está <strong>ativa</strong> na sua conta.
      </div>
      <form id="disable-2fa-form" class="form-stack">
        <label class="field">
          <span class="field-label">Confirme com sua senha atual (ou código 2FA)</span>
          <input id="disable-2fa-password" type="password" class="input" placeholder="Senha atual" />
        </label>
        <label class="field">
          <span class="field-label">Ou código 2FA (6 dígitos)</span>
          <input id="disable-2fa-code" type="text" inputmode="numeric" maxlength="6" class="input" placeholder="123456" />
        </label>
        <div class="modal-actions">
          <button id="cancel-2fa" type="button" class="btn btn-secondary">Fechar</button>
          <button id="btn-disable-2fa" type="submit" class="btn btn-danger">Desativar 2FA</button>
        </div>
      </form>
    `);
    el('cancel-2fa').addEventListener('click', closeModal);
    el('disable-2fa-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = el('mfa-err');
      errBox.classList.add('hidden');
      try {
        await apiRequest('/api/v1/auth/2fa/disable', {
          method: 'POST',
          body: {
            password: el('disable-2fa-password').value,
            code: el('disable-2fa-code').value.trim(),
          },
        });
        state.user.totp_enabled = false;
        closeModal();
        showToast('Autenticação 2FA desativada');
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove('hidden');
      }
    });
    return;
  }

  openModal('Segurança — Autenticação 2FA', `
    <div id="mfa-err" class="inline-alert inline-alert-danger hidden"></div>
    <p style="margin-top:0;color:var(--text-secondary);">Proteja o acesso ao console com códigos temporários (RFC 6238 TOTP) compatíveis com Google Authenticator, Authy, 1Password e Bitwarden.</p>
    <div id="mfa-setup-slot">
      <div class="modal-actions">
        <button id="cancel-2fa" type="button" class="btn btn-secondary">Fechar</button>
        <button id="btn-start-2fa" type="button" class="btn btn-primary">Configurar 2FA</button>
      </div>
    </div>
  `);
  el('cancel-2fa').addEventListener('click', closeModal);
  el('btn-start-2fa').addEventListener('click', async () => {
    const errBox = el('mfa-err');
    errBox.classList.add('hidden');
    try {
      const setup = await apiRequest('/api/v1/auth/2fa/setup', { method: 'POST' });
      el('mfa-setup-slot').innerHTML = `
        <div class="form-stack">
          <div class="field">
            <span class="field-label">1. Adicione esta chave secreta no seu aplicativo autenticador</span>
            <div class="totp-secret-box" id="totp-secret-val">${escapeHtml(setup.secret)}</div>
            <div style="display:flex;gap:8px;margin-top:6px;">
              <button id="btn-copy-totp-secret" type="button" class="btn btn-secondary btn-sm">Copiar chave</button>
              <button id="btn-copy-totp-uri" type="button" class="btn btn-secondary btn-sm">Copiar URI otpauth://</button>
            </div>
          </div>
          <form id="enable-2fa-form" class="form-stack">
            <label class="field">
              <span class="field-label">2. Digite o código de 6 dígitos gerado</span>
              <input id="enable-2fa-code" type="text" inputmode="numeric" maxlength="6" class="input" placeholder="123456" required autofocus />
            </label>
            <div class="modal-actions">
              <button id="cancel-2fa-2" type="button" class="btn btn-secondary">Cancelar</button>
              <button id="btn-enable-2fa" type="submit" class="btn btn-primary">Ativar 2FA</button>
            </div>
          </form>
        </div>
      `;
      el('btn-copy-totp-secret').addEventListener('click', async () => { await copyText(setup.secret); showToast('Chave copiada'); });
      el('btn-copy-totp-uri').addEventListener('click', async () => { await copyText(setup.otpauth_uri); showToast('URI otpauth:// copiada'); });
      el('cancel-2fa-2').addEventListener('click', closeModal);
      el('enable-2fa-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        errBox.classList.add('hidden');
        try {
          await apiRequest('/api/v1/auth/2fa/enable', {
            method: 'POST',
            body: { code: el('enable-2fa-code').value.trim() },
          });
          state.user.totp_enabled = true;
          closeModal();
          showToast('Autenticação 2FA ativada com sucesso');
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove('hidden');
        }
      });
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
    }
  });
}

function navigate(view, opts = {}) {
  if (view !== 'migrations') {
    stopMigrationsPolling();
  }
  state.view = view;
  document.querySelectorAll('.nav-item').forEach((btn) => {
    const active = btn.dataset.view === (view === 'explorer' ? 'buckets' : view);
    btn.classList.toggle('active', active);
  });

  if (view === 'buckets') {
    state.currentBucket = null;
    state.prefix = '';
    state.searchQuery = '';
    state.selectedKeys.clear();
    state.showVersions = false;
    renderBucketsView();
  } else if (view === 'explorer') {
    if (opts.bucket) state.currentBucket = opts.bucket;
    if (opts.prefix !== undefined) state.prefix = opts.prefix;
    state.selectedKeys.clear();
    renderExplorerView();
  } else if (view === 'migrations') {
    setTopbar('Migrações');
    renderMigrationsView(el('main-content'), { openModal, closeModal });
  } else if (view === 'org') {
    setTopbar('Equipe & Organização');
    renderOrgView(el('main-content'), { state, refreshOrgs, setActiveOrg, openModal, closeModal });
  } else if (view === 'billing') {
    renderBillingView();
  } else if (view === 'shares') {
    renderSharesView();
  } else if (view === 'keys') {
    renderKeysView();
  } else if (view === 'users') {
    renderUsersView();
  } else if (view === 'monitoring') {
    renderMonitoringView();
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
          const encBadge = b.default_encryption === 'AES256'
            ? ` <span class="badge badge-accent" title="Criptografia em disco SSE-S3">AES256</span>`
            : '';
          const compBadge = b.compression === 'zstd'
            ? ` <span class="badge badge-comp" title="Compressão zstd ativa">zstd</span>`
            : '';
          const lockBadge = b.object_lock_enabled
            ? ` <span class="badge badge-lock" title="Object Lock (WORM) ativo">Lock</span>`
            : '';
          const domBadge = b.custom_domain_count > 0
            ? ` <span class="badge badge-accent" title="Domínio(s) personalizado(s) verificado(s)">${b.custom_domain_count} ${b.custom_domain_count === 1 ? 'domínio' : 'domínios'}</span>`
            : '';
          const verBadge = b.versioning_status === 'Enabled'
            ? `<span class="badge badge-accent">Ativo</span>`
            : b.versioning_status === 'Suspended'
              ? `<span class="badge badge-warning">Suspenso</span>`
              : `<span class="badge badge-neutral">Desativado</span>`;
          const sizeLabel = b.quota_bytes > 0
            ? `${formatBytes(b.total_size)} / ${formatBytes(b.quota_bytes)}`
            : formatBytes(b.total_size);
          return `
            <tr>
              <td>
                <button type="button" class="cell-link" data-open-bucket="${escapeHtml(b.name)}">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="1.9"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4.03 3 9 3s9-1.34 9-3V5"/></svg>
                  <span>${escapeHtml(b.name)}</span>
                </button>
              </td>
              <td>${visBadge}${encBadge}${compBadge}${lockBadge}${domBadge}</td>
              <td>${verBadge}</td>
              <td class="cell-mono">${b.object_count}</td>
              <td class="cell-mono">${sizeLabel}</td>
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
                <th>Recursos / Visibilidade</th>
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
        state.searchQuery = '';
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
    <form id="create-bucket-form" class="form-stack" style="gap:10px;">
      <label class="field">
        <span class="field-label">Nome do bucket</span>
        <input id="bucket-name-input" type="text" class="input" placeholder="meus-arquivos-prod" required />
        <span id="bucket-name-hint" class="field-hint">3 a 63 caracteres: letras minúsculas, números, pontos ou hífens.</span>
      </label>
      <label class="field">
        <span class="field-label">Cota máxima em GB (0 = ilimitado)</span>
        <input id="bucket-quota-input" type="number" min="0" step="0.1" value="0" class="input" />
      </label>
      <label class="checkbox-row">
        <input id="bucket-public-input" type="checkbox" />
        <span><strong>Bucket público (leitura)</strong> — <span class="field-hint">GET/HEAD e listagem anônima via S3.</span></span>
      </label>
      <label class="checkbox-row">
        <input id="bucket-versioning-input" type="checkbox" />
        <span><strong>Ativar versionamento</strong> — <span class="field-hint">Mantém histórico e protege contra exclusão.</span></span>
      </label>
      <label class="checkbox-row">
        <input id="bucket-sse-input" type="checkbox" />
        <span><strong>SSE-S3 (AES256)</strong> — <span class="field-hint">Criptografia automática AES-256-GCM em disco.</span></span>
      </label>
      <label class="checkbox-row">
        <input id="bucket-zstd-input" type="checkbox" />
        <span><strong>Compressão transparente zstd</strong> — <span class="field-hint">Texto, JSON e logs (ignora JPEG/PNG/ZIP/MP4).</span></span>
      </label>
      <label class="checkbox-row">
        <input id="bucket-lock-input" type="checkbox" />
        <span><strong>Ativar Object Lock (WORM)</strong> — <span class="field-hint">Retenção imutável e Legal Hold (ativa versionamento).</span></span>
      </label>
      <div class="modal-actions" style="margin-top:10px;">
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
  el('bucket-lock-input').addEventListener('change', (e) => {
    if (e.target.checked) el('bucket-versioning-input').checked = true;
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
    const quotaGB = Number(el('bucket-quota-input').value) || 0;
    const submit = el('submit-create-bucket');
    submit.disabled = true;
    try {
      const created = await apiRequest('/api/v1/buckets', {
        method: 'POST',
        body: {
          name,
          is_public: el('bucket-public-input').checked,
          versioning_status: el('bucket-versioning-input').checked ? 'Enabled' : 'Unversioned',
          default_encryption: el('bucket-sse-input').checked ? 'AES256' : '',
          compression: el('bucket-zstd-input').checked ? 'zstd' : '',
          object_lock_enabled: el('bucket-lock-input').checked,
          quota_bytes: Math.round(quotaGB * GB),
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
    <button id="btn-upload-folder" type="button" class="btn btn-secondary btn-sm">Enviar pasta</button>
    <button id="btn-upload-files" type="button" class="btn btn-primary btn-sm">Enviar arquivos</button>
    <input id="file-input-hidden" type="file" multiple class="hidden" />
    <input id="folder-input-hidden" type="file" webkitdirectory directory multiple class="hidden" />
  `);
  el('btn-back-buckets').addEventListener('click', () => navigate('buckets'));
  el('btn-bucket-settings').addEventListener('click', () => openBucketSettingsModal('general'));
  el('btn-new-folder').addEventListener('click', openCreateFolderModal);
  el('btn-upload-files').addEventListener('click', () => el('file-input-hidden').click());
  el('btn-upload-folder').addEventListener('click', () => el('folder-input-hidden').click());
  el('file-input-hidden').addEventListener('change', (e) => {
    if (e.target.files?.length) {
      enqueueUploads(Array.from(e.target.files));
      e.target.value = '';
    }
  });
  el('folder-input-hidden').addEventListener('change', (e) => {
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

    let listResp;
    if (state.showVersions) {
      listResp = await apiRequest(`/api/v1/buckets/${encodeURIComponent(bucketName)}/versions?prefix=${encodeURIComponent(state.prefix)}&delimiter=/`);
    } else if (state.searchQuery) {
      listResp = await apiRequest(`/api/v1/buckets/${encodeURIComponent(bucketName)}/objects?prefix=${encodeURIComponent(state.prefix)}&search=${encodeURIComponent(state.searchQuery)}`);
    } else {
      listResp = await apiRequest(`/api/v1/buckets/${encodeURIComponent(bucketName)}/objects?prefix=${encodeURIComponent(state.prefix)}&delimiter=/`);
    }

    const visBadge = bucket.is_public
      ? `<span class="badge badge-success">Público</span>`
      : `<span class="badge badge-neutral">Privado</span>`;
    const verBadge = bucket.versioning_status === 'Enabled'
      ? `<span class="badge badge-accent">Versionamento ativo</span>`
      : bucket.versioning_status === 'Suspended'
        ? `<span class="badge badge-warning">Versionamento suspenso</span>`
        : `<span class="badge badge-neutral">Sem versionamento</span>`;
    const encBadge = bucket.default_encryption === 'AES256'
      ? `<span class="badge badge-accent">SSE-S3 AES256</span>`
      : '';
    const compBadge = bucket.compression === 'zstd'
      ? `<span class="badge badge-comp">Compressão zstd</span>`
      : '';
    const lockBadge = bucket.object_lock_enabled
      ? `<span class="badge badge-lock">Object Lock</span>`
      : '';

    let quotaHtml = '';
    if (bucket.quota_bytes > 0) {
      const pct = Math.min(100, Math.round((bucket.total_size / bucket.quota_bytes) * 100));
      const cls = pct >= 90 ? 'danger' : pct >= 70 ? 'warn' : '';
      quotaHtml = `
        <div class="quota-meter">
          <span class="field-hint">Cota: ${formatBytes(bucket.total_size)} de ${formatBytes(bucket.quota_bytes)} (${pct}%)</span>
          <div class="quota-track"><div class="quota-fill ${cls}" style="width:${pct}%"></div></div>
        </div>
      `;
    }

    const breadcrumbs = buildBreadcrumbs(bucket.name, state.prefix);
    const isGrid = !state.showVersions && state.viewMode === 'grid';

    const selCount = state.selectedKeys.size;
    const batchBarHtml = !state.showVersions && selCount > 0
      ? `<div id="batch-action-bar" class="batch-bar">
          <span>${selCount} ${selCount === 1 ? 'objeto selecionado' : 'objetos selecionados'}</span>
          <div class="toolbar-group">
            <button id="btn-batch-zip" type="button" class="btn btn-secondary btn-sm">Baixar ZIP</button>
            <button id="btn-batch-delete" type="button" class="btn btn-danger btn-sm">Excluir selecionados</button>
            <button id="btn-batch-clear" type="button" class="btn-link">Limpar seleção</button>
          </div>
        </div>`
      : '';

    const contentHtml = isGrid
      ? buildObjectsGridHtml(bucket.name, listResp)
      : `<div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                ${!state.showVersions ? `<th class="col-check"><input id="select-all-objs" type="checkbox" aria-label="Selecionar todos" /></th>` : ''}
                <th>Chave / Nome</th>
                ${state.showVersions ? '<th>Versão</th>' : ''}
                <th>Tamanho</th>
                <th>Modificado em</th>
                <th class="col-right">Ações</th>
              </tr>
            </thead>
            <tbody>${state.showVersions ? buildVersionsTableRows(listResp) : buildObjectsTableRows(listResp)}</tbody>
          </table>
        </div>`;

    main.innerHTML = `
      <div class="page-head">
        <div>
          <h1 class="page-title">${escapeHtml(bucket.name)}</h1>
          <p class="page-desc" style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:6px;">
            ${visBadge} ${verBadge} ${encBadge} ${compBadge} ${lockBadge}
            <span class="cell-mono">${bucket.object_count} ${bucket.object_count === 1 ? 'objeto' : 'objetos'} · ${formatBytes(bucket.total_size)}</span>
          </p>
          ${quotaHtml}
        </div>
      </div>

      <div id="drop-zone" class="drop-hint">
        <div class="drop-hint-text">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
          <span>Arraste arquivos ou <strong>pastas inteiras</strong> para <code style="font-family:var(--font-mono);color:var(--text);">/${escapeHtml(state.prefix)}</code> (multipart automático ≥ 5 MB).</span>
        </div>
        <button id="btn-drop-select" type="button" class="btn btn-secondary btn-sm">Selecionar arquivos</button>
      </div>

      <section class="panel">
        <div class="panel-toolbar">
          <div class="breadcrumbs">${breadcrumbs}</div>
          <div class="toolbar-group">
            ${!state.showVersions ? `
              <form id="explorer-search-form" style="display:flex;gap:6px;align-items:center;">
                <input id="explorer-search" type="search" class="search-input" placeholder="Buscar chave..." value="${escapeHtml(state.searchQuery)}" />
                <button id="explorer-search-btn" type="submit" class="btn btn-secondary btn-sm">Buscar</button>
              </form>
              <div class="view-toggle" role="group" aria-label="Modo de visualização">
                <button id="view-btn-list" type="button" class="view-toggle-btn ${state.viewMode !== 'grid' ? 'active' : ''}">Lista</button>
                <button id="view-btn-grid" type="button" class="view-toggle-btn ${state.viewMode === 'grid' ? 'active' : ''}">Grade</button>
              </div>
            ` : ''}
            <label class="toggle-label">
              <input id="toggle-show-versions" type="checkbox" ${state.showVersions ? 'checked' : ''} />
              <span>Mostrar versões</span>
            </label>
          </div>
        </div>
        ${batchBarHtml}
        ${contentHtml}
      </section>
      <div class="shortcuts-bar" aria-label="Atalhos de teclado">
        <span><kbd>/</kbd> Buscar</span>
        <span><kbd>u</kbd> Upload</span>
        <span><kbd>n</kbd> Nova pasta</span>
        <span><kbd>g</kbd> Alternar Lista/Grade</span>
        <span><kbd>Esc</kbd> Fechar painel</span>
      </div>
    `;

    el('btn-drop-select').addEventListener('click', () => el('file-input-hidden').click());
    el('toggle-show-versions').addEventListener('change', (e) => {
      state.showVersions = e.target.checked;
      state.selectedKeys.clear();
      renderExplorerView();
    });

    const vList = el('view-btn-list');
    const vGrid = el('view-btn-grid');
    if (vList) vList.addEventListener('click', () => { state.viewMode = 'list'; localStorage.setItem('kloud-view-mode', 'list'); renderExplorerView(); });
    if (vGrid) vGrid.addEventListener('click', () => { state.viewMode = 'grid'; localStorage.setItem('kloud-view-mode', 'grid'); renderExplorerView(); });

    const searchForm = el('explorer-search-form');
    if (searchForm) {
      searchForm.addEventListener('submit', (e) => {
        e.preventDefault();
        state.searchQuery = el('explorer-search').value.trim();
        state.selectedKeys.clear();
        renderExplorerView();
      });
    }

    const selAll = el('select-all-objs');
    if (selAll) {
      const visibleKeys = (listResp.objects || []).filter((o) => !(o.key === state.prefix && o.size === 0)).map((o) => o.key);
      selAll.checked = visibleKeys.length > 0 && visibleKeys.every((k) => state.selectedKeys.has(k));
      selAll.addEventListener('change', (e) => {
        if (e.target.checked) visibleKeys.forEach((k) => state.selectedKeys.add(k));
        else visibleKeys.forEach((k) => state.selectedKeys.delete(k));
        renderExplorerView();
      });
    }

    main.querySelectorAll('[data-select-key]').forEach((cb) => {
      cb.addEventListener('click', (e) => e.stopPropagation());
      cb.addEventListener('change', (e) => {
        const k = cb.dataset.selectKey;
        if (e.target.checked) state.selectedKeys.add(k);
        else state.selectedKeys.delete(k);
        renderExplorerView();
      });
    });

    const btnBatchZip = el('btn-batch-zip');
    if (btnBatchZip) btnBatchZip.addEventListener('click', batchDownloadZip);
    const btnBatchDel = el('btn-batch-delete');
    if (btnBatchDel) btnBatchDel.addEventListener('click', batchDeleteSelected);
    const btnBatchClear = el('btn-batch-clear');
    if (btnBatchClear) btnBatchClear.addEventListener('click', () => {
      state.selectedKeys.clear();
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
    dz.addEventListener('drop', async (e) => {
      const dropped = await extractDroppedFiles(e.dataTransfer);
      if (dropped.length) enqueueUploads(dropped);
    });

    main.querySelectorAll('[data-prefix]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.prefix = btn.dataset.prefix;
        state.searchQuery = '';
        state.selectedKeys.clear();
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

    main.querySelectorAll('[data-move-key]').forEach((btn) => {
      btn.addEventListener('click', () => openMoveObjectModal(btn.dataset.moveKey));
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

async function extractDroppedFiles(dataTransfer) {
  if (!dataTransfer) return [];
  const items = dataTransfer.items ? Array.from(dataTransfer.items) : [];
  const entries = items.map((it) => (it.webkitGetAsEntry ? it.webkitGetAsEntry() : null)).filter(Boolean);
  if (entries.length === 0) {
    return dataTransfer.files ? Array.from(dataTransfer.files) : [];
  }
  const files = [];
  const traverse = async (entry, parentPath = '') => {
    if (entry.isFile) {
      await new Promise((resolve) => {
        entry.file((f) => {
          f._relPath = parentPath ? `${parentPath}/${f.name}` : f.name;
          files.push(f);
          resolve();
        }, () => resolve());
      });
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      const nextParent = parentPath ? `${parentPath}/${entry.name}` : entry.name;
      await new Promise((resolve) => {
        const readBatch = () => {
          reader.readEntries(async (batch) => {
            if (!batch.length) { resolve(); return; }
            for (const child of batch) await traverse(child, nextParent);
            readBatch();
          }, () => resolve());
        };
        readBatch();
      });
    }
  };
  for (const en of entries) await traverse(en, '');
  return files;
}

async function batchDownloadZip() {
  const keys = Array.from(state.selectedKeys);
  if (keys.length === 0) return;
  try {
    const resp = await fetch(`/api/v1/buckets/${encodeURIComponent(state.currentBucket.name)}/objects/batch-download`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-Kloud-Request': '1' },
      body: JSON.stringify({ keys }),
    });
    if (!resp.ok) throw new Error('Falha ao gerar arquivo ZIP');
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${state.currentBucket.name}-arquivos.zip`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast(`ZIP com ${keys.length} arquivo(s) baixado`);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function batchDeleteSelected() {
  const keys = Array.from(state.selectedKeys);
  if (keys.length === 0) return;
  if (!window.confirm(`Excluir ${keys.length} objeto(s) selecionado(s)?`)) return;
  try {
    const res = await apiRequest(`/api/v1/buckets/${encodeURIComponent(state.currentBucket.name)}/objects/batch-delete`, {
      method: 'POST',
      body: { keys },
    });
    state.selectedKeys.clear();
    showToast(`${res.deleted} objeto(s) excluído(s)`);
    renderExplorerView();
  } catch (err) {
    showToast(err.message, 'error');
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

function objectBadgesHtml(obj) {
  let out = '';
  if (obj.sse_algorithm === 'AES256') out += ` <span class="badge badge-accent" style="font-size:10px;padding:1px 5px;">AES256</span>`;
  else if (obj.sse_algorithm === 'SSE-C') out += ` <span class="badge badge-lock" style="font-size:10px;padding:1px 5px;" title="Criptografia com chave do cliente (SSE-C)">SSE-C</span>`;
  if (obj.compression === 'zstd') out += ` <span class="badge badge-comp" style="font-size:10px;padding:1px 5px;">zstd</span>`;
  if (obj.legal_hold) out += ` <span class="badge badge-lock" style="font-size:10px;padding:1px 5px;">Hold</span>`;
  else if (obj.retention_mode) out += ` <span class="badge badge-lock" style="font-size:10px;padding:1px 5px;">${escapeHtml(obj.retention_mode)}</span>`;
  return out;
}

function buildObjectsGridHtml(bucketName, resp) {
  const prefixes = resp.common_prefixes || [];
  const objects = (resp.objects || []).filter((o) => !(o.key === state.prefix && o.size === 0));
  if (prefixes.length === 0 && objects.length === 0) {
    const msg = state.searchQuery ? `Nenhum resultado para "${escapeHtml(state.searchQuery)}".` : 'Arraste arquivos acima ou clique em "Enviar arquivos".';
    return `<div class="empty-state"><h3>${state.searchQuery ? 'Nada encontrado' : 'Esta pasta está vazia'}</h3><p>${msg}</p></div>`;
  }
  const folderCards = prefixes.map((cp) => {
    const label = baseName(cp) + '/';
    return `
      <div class="obj-card" data-prefix="${escapeHtml(cp)}">
        <div class="obj-card-thumb">
          <svg width="42" height="42" viewBox="0 0 24 24" fill="var(--accent-soft)" stroke="var(--accent)" stroke-width="1.6"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
        </div>
        <div class="obj-card-body">
          <div class="obj-card-name" title="${escapeHtml(label)}">${escapeHtml(label)}</div>
          <div class="obj-card-meta"><span>Pasta</span></div>
        </div>
      </div>`;
  }).join('');

  const objCards = objects.map((obj) => {
    const label = !state.searchQuery && obj.key.startsWith(state.prefix) ? obj.key.slice(state.prefix.length) : obj.key;
    const checked = state.selectedKeys.has(obj.key) ? 'checked' : '';
    const isImg = canPreviewImage(obj.content_type, obj.key);
    const thumbUrl = `/api/v1/buckets/${encodeURIComponent(bucketName)}/objects/thumbnail?key=${encodeURIComponent(obj.key)}&w=320`;
    const thumbInner = isImg
      ? `<img src="${thumbUrl}" alt="${escapeHtml(label)}" loading="lazy" />`
      : `<svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="var(--text-muted)" stroke-width="1.5"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>`;
    return `
      <div class="obj-card" data-inspect-key="${escapeHtml(obj.key)}">
        <div class="obj-card-thumb">
          <input type="checkbox" class="obj-card-check" data-select-key="${escapeHtml(obj.key)}" ${checked} aria-label="Selecionar ${escapeHtml(obj.key)}" />
          ${thumbInner}
        </div>
        <div class="obj-card-body">
          <div class="obj-card-name" title="${escapeHtml(label)}">${escapeHtml(label)}</div>
          <div class="obj-card-meta"><span>${formatBytes(obj.size)}</span><span>${obj.compression === 'zstd' ? 'zstd' : ''}</span></div>
        </div>
      </div>`;
  }).join('');

  return `<div class="grid-view">${folderCards}${objCards}</div>`;
}

function buildObjectsTableRows(resp) {
  const prefixes = resp.common_prefixes || [];
  const objects = (resp.objects || []).filter((o) => !(o.key === state.prefix && o.size === 0));
  if (prefixes.length === 0 && objects.length === 0) {
    const msg = state.searchQuery ? `Nenhum resultado para "${escapeHtml(state.searchQuery)}".` : 'Arraste arquivos acima ou clique em "Enviar arquivos".';
    return `<tr><td colspan="5"><div class="empty-state"><h3>${state.searchQuery ? 'Nada encontrado' : 'Esta pasta está vazia'}</h3><p>${msg}</p></div></td></tr>`;
  }
  const folderRows = prefixes.map((cp) => {
    const label = baseName(cp) + '/';
    return `
      <tr>
        <td class="col-check"></td>
        <td>
          <button type="button" class="cell-link" data-prefix="${escapeHtml(cp)}">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="var(--accent-soft)" stroke="var(--accent)" stroke-width="1.8"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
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
    const label = !state.searchQuery && obj.key.startsWith(state.prefix) ? obj.key.slice(state.prefix.length) : obj.key;
    const checked = state.selectedKeys.has(obj.key) ? 'checked' : '';
    return `
      <tr>
        <td class="col-check"><input type="checkbox" data-select-key="${escapeHtml(obj.key)}" ${checked} aria-label="Selecionar ${escapeHtml(obj.key)}" /></td>
        <td>
          <button type="button" class="cell-link" data-inspect-key="${escapeHtml(obj.key)}">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
            <span>${escapeHtml(label)}</span>
          </button>${objectBadgesHtml(obj)}
        </td>
        <td class="cell-mono">${formatBytes(obj.size)}</td>
        <td class="cell-mono">${formatDate(obj.created_at)}</td>
        <td class="col-right">
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-sm" data-inspect-key="${escapeHtml(obj.key)}">Detalhes</button>
            <button type="button" class="btn btn-secondary btn-sm" data-move-key="${escapeHtml(obj.key)}">Mover</button>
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

/* ==================== MOVE / RENAME MODAL ==================== */

async function openMoveObjectModal(srcKey) {
  let buckets = [state.currentBucket];
  try {
    const res = await apiRequest('/api/v1/buckets');
    buckets = res.buckets || buckets;
  } catch {}
  const opts = buckets.map((b) => `<option value="${escapeHtml(b.name)}" ${b.name === state.currentBucket.name ? 'selected' : ''}>${escapeHtml(b.name)}</option>`).join('');

  openModal('Mover / Renomear objeto', `
    <div id="move-err" class="inline-alert inline-alert-danger hidden"></div>
    <form id="move-form" class="form-stack">
      <div class="field">
        <span class="field-label">Origem</span>
        <code class="cell-mono">${escapeHtml(state.currentBucket.name)}/${escapeHtml(srcKey)}</code>
      </div>
      <label class="field">
        <span class="field-label">Bucket de destino</span>
        <select id="move-dest-bucket" class="select">${opts}</select>
      </label>
      <label class="field">
        <span class="field-label">Nova chave / caminho</span>
        <input id="move-dest-key" type="text" class="input" value="${escapeHtml(srcKey)}" required />
      </label>
      <div class="modal-actions">
        <button id="cancel-move" type="button" class="btn btn-secondary">Cancelar</button>
        <button id="submit-move" type="submit" class="btn btn-primary">Mover objeto</button>
      </div>
    </form>
  `);
  el('move-dest-key').focus();
  el('cancel-move').addEventListener('click', closeModal);
  el('move-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errBox = el('move-err');
    errBox.classList.add('hidden');
    try {
      await apiRequest(`/api/v1/buckets/${encodeURIComponent(state.currentBucket.name)}/objects/move`, {
        method: 'POST',
        body: {
          source_key: srcKey,
          dest_bucket: el('move-dest-bucket').value,
          dest_key: el('move-dest-key').value.trim(),
        },
      });
      closeModal();
      closeDrawer();
      showToast('Objeto movido com sucesso');
      renderExplorerView();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
    }
  });
}

/* ==================== BUCKET SETTINGS (4 TABS) ==================== */

async function openBucketSettingsModal(activeTab = 'general') {
  const b = state.currentBucket;
  openModal(`Configurações — ${b.name}`, `<div id="settings-tabs-mount"></div>`, true);

  const tabsHtml = `
    <div class="modal-tabs" role="tablist">
      <button id="stab-general" type="button" class="tab-btn ${activeTab === 'general' ? 'active' : ''}" data-stab="general">Geral</button>
      <button id="stab-policy" type="button" class="tab-btn ${activeTab === 'policy' ? 'active' : ''}" data-stab="policy">Política JSON</button>
      <button id="stab-cors" type="button" class="tab-btn ${activeTab === 'cors' ? 'active' : ''}" data-stab="cors">CORS</button>
      <button id="stab-lifecycle" type="button" class="tab-btn ${activeTab === 'lifecycle' ? 'active' : ''}" data-stab="lifecycle">Lifecycle</button>
      <button id="stab-webhooks" type="button" class="tab-btn ${activeTab === 'webhooks' ? 'active' : ''}" data-stab="webhooks">Webhooks</button>
      <button id="stab-website" type="button" class="tab-btn ${activeTab === 'website' ? 'active' : ''}" data-stab="website">Site Estático</button>
      <button id="stab-domains" type="button" class="tab-btn ${activeTab === 'domains' ? 'active' : ''}" data-stab="domains">Domínios</button>
      <button id="stab-replication" type="button" class="tab-btn ${activeTab === 'replication' ? 'active' : ''}" data-stab="replication">Replicação</button>
    </div>
    <div id="stab-content">Carregando...</div>
  `;
  el('settings-tabs-mount').innerHTML = tabsHtml;
  el('settings-tabs-mount').querySelectorAll('[data-stab]').forEach((btn) => {
    btn.addEventListener('click', () => openBucketSettingsModal(btn.dataset.stab));
  });

  const content = el('stab-content');
  if (activeTab === 'general') {
    const quotaGB = b.quota_bytes > 0 ? (b.quota_bytes / GB).toFixed(2) : '0';
    content.innerHTML = `
      <div id="settings-err" class="inline-alert inline-alert-danger hidden"></div>
      <form id="bucket-settings-form" class="form-stack">
        <div class="config-grid">
          <label class="field">
            <span class="field-label">Visibilidade do bucket</span>
            <select id="settings-visibility" class="select">
              <option value="private" ${!b.is_public ? 'selected' : ''}>Privado (autenticado)</option>
              <option value="public" ${b.is_public ? 'selected' : ''}>Público (leitura anônima)</option>
            </select>
          </label>
          <label class="field">
            <span class="field-label">Versionamento de objetos</span>
            <select id="settings-versioning" class="select">
              ${b.versioning_status === 'Unversioned' ? '<option value="Unversioned" selected>Desativado</option>' : ''}
              <option value="Enabled" ${b.versioning_status === 'Enabled' ? 'selected' : ''}>Ativo (Enabled)</option>
              <option value="Suspended" ${b.versioning_status === 'Suspended' ? 'selected' : ''}>Suspenso (Suspended)</option>
            </select>
          </label>
          <label class="field">
            <span class="field-label">Criptografia padrão SSE-S3</span>
            <select id="settings-sse" class="select">
              <option value="" ${!b.default_encryption ? 'selected' : ''}>Desativada</option>
              <option value="AES256" ${b.default_encryption === 'AES256' ? 'selected' : ''}>AES256 (AES-256-GCM)</option>
            </select>
          </label>
          <label class="field">
            <span class="field-label">Compressão padrão</span>
            <select id="settings-compression" class="select">
              <option value="" ${!b.compression ? 'selected' : ''}>Desativada</option>
              <option value="zstd" ${b.compression === 'zstd' ? 'selected' : ''}>zstd transparente</option>
            </select>
          </label>
        </div>
        <label class="field">
          <span class="field-label">Cota de armazenamento em GB (0 = ilimitado)</span>
          <input id="settings-quota-gb" type="number" min="0" step="0.1" value="${quotaGB}" class="input" />
        </label>
        <div class="config-card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
            <strong>Object Lock (WORM / Imutabilidade)</strong>
            ${b.object_lock_enabled ? '<span class="badge badge-lock">Ativo</span>' : '<span class="badge badge-neutral">Desativado</span>'}
          </div>
          <div class="config-grid">
            <label class="field">
              <span class="field-label">Retenção padrão</span>
              <select id="settings-lock-mode" class="select">
                <option value="" ${!b.default_retention_mode ? 'selected' : ''}>Nenhuma</option>
                <option value="GOVERNANCE" ${b.default_retention_mode === 'GOVERNANCE' ? 'selected' : ''}>GOVERNANCE</option>
                <option value="COMPLIANCE" ${b.default_retention_mode === 'COMPLIANCE' ? 'selected' : ''}>COMPLIANCE</option>
              </select>
            </label>
            <label class="field">
              <span class="field-label">Dias de retenção</span>
              <input id="settings-lock-days" type="number" min="0" value="${b.default_retention_days || 0}" class="input" />
            </label>
          </div>
          ${!b.object_lock_enabled ? `<label class="checkbox-row" style="margin-top:8px;"><input id="settings-enable-lock" type="checkbox" /><span>Habilitar Object Lock neste bucket (ativa versionamento automaticamente).</span></label>` : ''}
        </div>
        <div class="modal-actions">
          <button id="cancel-settings" type="button" class="btn btn-secondary">Fechar</button>
          <button id="save-settings" type="submit" class="btn btn-primary">Salvar alterações</button>
        </div>
      </form>
    `;
    el('cancel-settings').addEventListener('click', closeModal);
    el('bucket-settings-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = el('settings-err');
      errBox.classList.add('hidden');
      const payload = {
        is_public: el('settings-visibility').value === 'public',
        default_encryption: el('settings-sse').value,
        compression: el('settings-compression').value,
        quota_bytes: Math.round((Number(el('settings-quota-gb').value) || 0) * GB),
      };
      const ver = el('settings-versioning').value;
      if (ver === 'Enabled' || ver === 'Suspended') payload.versioning_status = ver;
      try {
        let updated = await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}`, { method: 'PATCH', body: payload });
        const lockMode = el('settings-lock-mode').value;
        const lockDays = Number(el('settings-lock-days').value) || 0;
        const enableLockEl = el('settings-enable-lock');
        const wantLock = b.object_lock_enabled || (enableLockEl && enableLockEl.checked) || lockMode !== '';
        if (wantLock) {
          await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/object-lock`, {
            method: 'PUT',
            body: { enabled: true, default_retention_mode: lockMode, default_retention_days: lockMode ? Math.max(1, lockDays) : 0 },
          });
          updated = await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}`);
        }
        state.currentBucket = updated;
        closeModal();
        showToast('Configurações do bucket atualizadas');
        renderExplorerView();
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove('hidden');
      }
    });
    return;
  }

  if (activeTab === 'policy') {
    const res = await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/policy`);
    const currentText = res.policy ? JSON.stringify(res.policy, null, 2) : '';
    content.innerHTML = `
      <div id="policy-err" class="inline-alert inline-alert-danger hidden"></div>
      <div style="display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap;">
        <button id="preset-public-read" type="button" class="btn btn-secondary btn-sm">Preset: Leitura pública em public/*</button>
        <button id="preset-deny-delete" type="button" class="btn btn-secondary btn-sm">Preset: Negar DeleteObject</button>
      </div>
      <textarea id="policy-editor" class="textarea" placeholder='{"Version":"2012-10-17","Statement":[...]}'>${escapeHtml(currentText)}</textarea>
      <div class="modal-actions">
        ${res.policy ? '<button id="btn-delete-policy" type="button" class="btn btn-danger-ghost">Remover política</button>' : ''}
        <button id="btn-save-policy" type="button" class="btn btn-primary">Salvar política</button>
      </div>
    `;
    el('preset-public-read').addEventListener('click', () => {
      el('policy-editor').value = JSON.stringify({
        Version: '2012-10-17',
        Statement: [{
          Sid: 'PublicReadPrefix',
          Effect: 'Allow',
          Principal: '*',
          Action: ['s3:GetObject'],
          Resource: [`arn:aws:s3:::${b.name}/public/*`],
        }],
      }, null, 2);
    });
    el('preset-deny-delete').addEventListener('click', () => {
      el('policy-editor').value = JSON.stringify({
        Version: '2012-10-17',
        Statement: [{
          Sid: 'ProtectBucket',
          Effect: 'Deny',
          Principal: '*',
          Action: ['s3:DeleteObject'],
          Resource: [`arn:aws:s3:::${b.name}/*`],
        }],
      }, null, 2);
    });
    const delBtn = el('btn-delete-policy');
    if (delBtn) delBtn.addEventListener('click', async () => {
      try {
        await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/policy`, { method: 'DELETE' });
        showToast('Política removida');
        openBucketSettingsModal('policy');
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
    el('btn-save-policy').addEventListener('click', async () => {
      const errBox = el('policy-err');
      errBox.classList.add('hidden');
      try {
        const raw = el('policy-editor').value.trim();
        const parsed = JSON.parse(raw);
        await fetch(`/api/v1/buckets/${encodeURIComponent(b.name)}/policy`, {
          method: 'PUT',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', 'X-Kloud-Request': '1' },
          body: JSON.stringify(parsed),
        }).then(async (r) => {
          if (!r.ok) {
            const d = await r.json().catch(() => ({}));
            throw new Error(d.error || `Erro HTTP ${r.status}`);
          }
        });
        showToast('Política do bucket salva');
        openBucketSettingsModal('policy');
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove('hidden');
      }
    });
    return;
  }

  if (activeTab === 'cors') {
    const res = await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/cors`);
    const rules = res.rules && res.rules.length > 0 ? res.rules : [];
    const defaultText = rules.length > 0
      ? JSON.stringify(rules, null, 2)
      : JSON.stringify([{
          id: 'web-client',
          allowed_origins: ['http://localhost:3000'],
          allowed_methods: ['GET', 'PUT', 'HEAD'],
          allowed_headers: ['*'],
          expose_headers: ['ETag'],
          max_age_seconds: 300,
        }], null, 2);
    content.innerHTML = `
      <div id="cors-err" class="inline-alert inline-alert-danger hidden"></div>
      <p class="field-hint" style="margin-top:0;">Lista JSON de regras CORS. Deixe vazio ou clique em remover para usar o fallback global.</p>
      <textarea id="cors-editor" class="textarea">${escapeHtml(defaultText)}</textarea>
      <div class="modal-actions">
        ${rules.length > 0 ? '<button id="btn-delete-cors" type="button" class="btn btn-danger-ghost">Remover CORS</button>' : ''}
        <button id="btn-save-cors" type="button" class="btn btn-primary">Salvar CORS</button>
      </div>
    `;
    const delBtn = el('btn-delete-cors');
    if (delBtn) delBtn.addEventListener('click', async () => {
      try {
        await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/cors`, { method: 'DELETE' });
        showToast('CORS removido');
        openBucketSettingsModal('cors');
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
    el('btn-save-cors').addEventListener('click', async () => {
      const errBox = el('cors-err');
      errBox.classList.add('hidden');
      try {
        const parsed = JSON.parse(el('cors-editor').value);
        await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/cors`, { method: 'PUT', body: { rules: parsed } });
        showToast('Regras CORS salvas');
        openBucketSettingsModal('cors');
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove('hidden');
      }
    });
    return;
  }

  if (activeTab === 'lifecycle') {
    const res = await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/lifecycle`);
    let rules = res.rules ? [...res.rules] : [];

    const renderRules = () => {
      const listHtml = rules.length === 0
        ? `<p class="field-hint">Nenhuma regra configurada. Adicione uma regra para expirar objetos, versões antigas ou uploads multipart abandonados.</p>`
        : rules.map((rl, i) => `
            <div class="lc-rule-card">
              <div style="display:flex;justify-content:space-between;align-items:center;">
                <strong>${escapeHtml(rl.id || `Regra ${i + 1}`)}</strong>
                <button type="button" class="btn btn-danger-ghost btn-sm" data-rm-lc="${i}">Remover</button>
              </div>
              <div class="lc-rule-grid">
                <label class="field"><span class="field-label">ID</span><input type="text" class="input input-sm" style="width:100%" data-lc-field="id" data-idx="${i}" value="${escapeHtml(rl.id)}" /></label>
                <label class="field"><span class="field-label">Prefixo</span><input type="text" class="input input-sm" style="width:100%" data-lc-field="prefix" data-idx="${i}" value="${escapeHtml(rl.prefix)}" placeholder="logs/" /></label>
                <label class="field"><span class="field-label">Expirar atuais (dias)</span><input type="number" min="0" class="input input-sm" style="width:100%" data-lc-field="expiration_days" data-idx="${i}" value="${rl.expiration_days || 0}" /></label>
                <label class="field"><span class="field-label">Expirar antigas (dias)</span><input type="number" min="0" class="input input-sm" style="width:100%" data-lc-field="noncurrent_expiration_days" data-idx="${i}" value="${rl.noncurrent_expiration_days || 0}" /></label>
                <label class="field"><span class="field-label">Abortar multipart (dias)</span><input type="number" min="0" class="input input-sm" style="width:100%" data-lc-field="abort_incomplete_multipart_days" data-idx="${i}" value="${rl.abort_incomplete_multipart_days || 0}" /></label>
              </div>
            </div>
          `).join('');

      content.innerHTML = `
        <div id="lc-err" class="inline-alert inline-alert-danger hidden"></div>
        ${listHtml}
        <button id="btn-add-lc-rule" type="button" class="btn btn-secondary btn-sm">+ Adicionar regra</button>
        <div class="modal-actions">
          <button id="btn-save-lc" type="button" class="btn btn-primary">Salvar lifecycle</button>
        </div>
      `;
      el('btn-add-lc-rule').addEventListener('click', () => {
        rules.push({ id: `regra-${rules.length + 1}`, prefix: '', status: 'Enabled', expiration_days: 30, noncurrent_expiration_days: 0, abort_incomplete_multipart_days: 7 });
        renderRules();
      });
      content.querySelectorAll('[data-rm-lc]').forEach((btn) => {
        btn.addEventListener('click', () => {
          rules.splice(Number(btn.dataset.rmLc), 1);
          renderRules();
        });
      });
      content.querySelectorAll('[data-lc-field]').forEach((inp) => {
        inp.addEventListener('input', () => {
          const idx = Number(inp.dataset.idx);
          const f = inp.dataset.lcField;
          rules[idx][f] = f.includes('days') ? (Number(inp.value) || 0) : inp.value;
        });
      });
      el('btn-save-lc').addEventListener('click', async () => {
        const errBox = el('lc-err');
        errBox.classList.add('hidden');
        try {
          await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/lifecycle`, { method: 'PUT', body: { rules } });
          showToast('Regras de lifecycle salvas');
          openBucketSettingsModal('lifecycle');
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove('hidden');
        }
      });
    };
    renderRules();
    return;
  }

  if (activeTab === 'webhooks') {
    const res = await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/webhooks`);
    let rules = res.rules ? [...res.rules] : [];

    content.innerHTML = `
      <div id="wh-rules-area"></div>
      <div class="config-card" style="margin-top:16px;">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
          <strong>Histórico de entregas</strong>
          <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
            <select id="bwh-deliv-status" class="input input-sm" style="width:auto;">
              <option value="">Todos os status</option>
              <option value="success">Sucesso</option>
              <option value="failed">Falha</option>
            </select>
            <input id="bwh-deliv-event" type="text" class="input input-sm" style="width:160px;" placeholder="Filtrar evento..." />
            <button id="btn-refresh-bwh-deliv" type="button" class="btn btn-secondary btn-sm">Atualizar</button>
          </div>
        </div>
        <div id="bwh-deliv-list"><p class="mono-subtle" style="text-align:center;padding:12px;">Carregando entregas...</p></div>
        <div id="bwh-deliv-detail" class="config-card hidden" style="margin-top:12px;background:var(--bg-subtle, rgba(255,255,255,0.02));"></div>
      </div>
    `;

    const rulesArea = el('wh-rules-area');
    const delivList = el('bwh-deliv-list');
    const delivDetail = el('bwh-deliv-detail');
    let cachedDeliveries = [];

    const renderHooks = () => {
      const listHtml = rules.length === 0
        ? `<p class="field-hint">Nenhum webhook configurado. Receba notificações HTTP assinadas com HMAC-SHA256 (<code style="font-family:var(--font-mono);">X-Kloud-Signature-256</code>).</p>`
        : rules.map((wh, i) => `
            <div class="config-card">
              <div style="display:flex;justify-content:space-between;align-items:center;">
                <strong>Webhook ${escapeHtml(wh.id || String(i + 1))}</strong>
                <div style="display:flex;align-items:center;gap:8px;">
                  <label class="toggle-label"><input type="checkbox" data-wh-enabled="${i}" ${wh.enabled ? 'checked' : ''} /><span>Ativo</span></label>
                  <button type="button" class="btn btn-danger-ghost btn-sm" data-rm-wh="${i}">Remover</button>
                </div>
              </div>
              <div class="config-grid">
                <label class="field" style="grid-column:span 2;"><span class="field-label">URL de destino</span><input type="url" class="input input-sm" style="width:100%" data-wh-field="url" data-idx="${i}" value="${escapeHtml(wh.url || '')}" placeholder="https://api.exemplo.com/webhook" /></label>
                <label class="field"><span class="field-label">Segredo HMAC</span><input type="password" class="input input-sm" style="width:100%" data-wh-field="secret" data-idx="${i}" value="" placeholder="${wh.has_secret ? '•••••••• (manter atual)' : 'opcional'}" autocomplete="new-password" /></label>
                <label class="field"><span class="field-label">Prefixo</span><input type="text" class="input input-sm" style="width:100%" data-wh-field="prefix" data-idx="${i}" value="${escapeHtml(wh.prefix || '')}" placeholder="uploads/" /></label>
                <label class="field"><span class="field-label">Sufixo</span><input type="text" class="input input-sm" style="width:100%" data-wh-field="suffix" data-idx="${i}" value="${escapeHtml(wh.suffix || '')}" placeholder=".png" /></label>
                <label class="field"><span class="field-label">Eventos (CSV)</span><input type="text" class="input input-sm" style="width:100%" data-wh-events="${i}" value="${escapeHtml((wh.events || []).join(', '))}" /></label>
              </div>
            </div>
          `).join('');

      rulesArea.innerHTML = `
        <div id="wh-err" class="inline-alert inline-alert-danger hidden"></div>
        ${listHtml}
        <button id="btn-add-wh" type="button" class="btn btn-secondary btn-sm">+ Adicionar webhook</button>
        <div class="modal-actions">
          <button id="btn-save-wh" type="button" class="btn btn-primary">Salvar webhooks</button>
        </div>
      `;
      el('btn-add-wh').addEventListener('click', () => {
        rules.push({ id: `wh-${rules.length + 1}`, url: '', secret: '', events: ['s3:ObjectCreated:*', 's3:ObjectRemoved:*'], prefix: '', suffix: '', enabled: true });
        renderHooks();
      });
      rulesArea.querySelectorAll('[data-rm-wh]').forEach((btn) => {
        btn.addEventListener('click', () => { rules.splice(Number(btn.dataset.rmWh), 1); renderHooks(); });
      });
      rulesArea.querySelectorAll('[data-wh-enabled]').forEach((cb) => {
        cb.addEventListener('change', () => { rules[Number(cb.dataset.whEnabled)].enabled = cb.checked; });
      });
      rulesArea.querySelectorAll('[data-wh-field]').forEach((inp) => {
        inp.addEventListener('input', () => { rules[Number(inp.dataset.idx)][inp.dataset.whField] = inp.value; });
      });
      rulesArea.querySelectorAll('[data-wh-events]').forEach((inp) => {
        inp.addEventListener('input', () => {
          rules[Number(inp.dataset.whEvents)].events = inp.value.split(',').map((s) => s.trim()).filter(Boolean);
        });
      });
      el('btn-save-wh').addEventListener('click', async () => {
        const errBox = el('wh-err');
        errBox.classList.add('hidden');
        try {
          await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/webhooks`, { method: 'PUT', body: { rules } });
          showToast('Webhooks salvos');
          openBucketSettingsModal('webhooks');
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove('hidden');
        }
      });
    };

    const loadBucketDeliveries = async () => {
      const qs = new URLSearchParams({ limit: '50' });
      const statusVal = el('bwh-deliv-status')?.value || '';
      const eventVal = (el('bwh-deliv-event')?.value || '').trim();
      if (statusVal) qs.set('status', statusVal);
      if (eventVal) qs.set('event', eventVal);
      try {
        const dRes = await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/webhooks/deliveries?${qs.toString()}`);
        cachedDeliveries = dRes.deliveries || [];
        delivList.innerHTML = renderWebhookDeliveriesTableHtml(cachedDeliveries, {
          detailAttr: 'data-bwh-deliv-detail',
          retryAttr: 'data-bwh-deliv-retry',
        });
        delivList.querySelectorAll('[data-bwh-deliv-detail]').forEach((btn) => {
          btn.addEventListener('click', () => {
            const d = cachedDeliveries.find((x) => x.id === btn.dataset.bwhDelivDetail);
            if (!d) return;
            delivDetail.innerHTML = renderWebhookDeliveryDetailHtml(d, 'btn-close-bwh-detail');
            delivDetail.classList.remove('hidden');
            el('btn-close-bwh-detail')?.addEventListener('click', () => delivDetail.classList.add('hidden'));
          });
        });
        delivList.querySelectorAll('[data-bwh-deliv-retry]').forEach((btn) => {
          btn.addEventListener('click', async () => {
            const id = btn.dataset.bwhDelivRetry;
            btn.disabled = true;
            try {
              const r = await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/webhooks/deliveries/${encodeURIComponent(id)}/retry`, { method: 'POST' });
              const resDeliv = r.delivery;
              if (resDeliv && resDeliv.status === 'success') {
                showToast(`Reenvio concluído (HTTP ${resDeliv.http_status || 200})`);
              } else {
                const detail = resDeliv?.error_message || (resDeliv?.http_status ? `HTTP ${resDeliv.http_status}` : 'falha na entrega');
                showToast(`Reenvio falhou: ${detail}`, 'error');
              }
              await loadBucketDeliveries();
            } catch (err) {
              showToast(err.message || 'Falha ao reenviar webhook', 'error');
              btn.disabled = false;
            }
          });
        });
      } catch (err) {
        delivList.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message || 'Falha ao carregar histórico de entregas')}</div>`;
      }
    };

    renderHooks();
    el('bwh-deliv-status').addEventListener('change', loadBucketDeliveries);
    el('bwh-deliv-event').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); loadBucketDeliveries(); } });
    el('btn-refresh-bwh-deliv').addEventListener('click', loadBucketDeliveries);
    loadBucketDeliveries();
    return;
  }

  if (activeTab === 'website') {
    const res = await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/website`);
    const ws = res.website || { index_document: 'index.html', error_document: '', spa_fallback: false };
    const previewUrl = res.preview_url || `/web/${encodeURIComponent(b.name)}/`;
    content.innerHTML = `
      <div id="ws-err" class="inline-alert inline-alert-danger hidden"></div>
      ${res.website ? `<div class="inline-alert inline-alert-info">Site estático ativo em: <a href="${escapeHtml(previewUrl)}" target="_blank" rel="noopener">${escapeHtml(previewUrl)}</a></div>` : ''}
      <form id="ws-form" class="form-stack">
        <div class="config-grid">
          <label class="field">
            <span class="field-label">Documento de índice</span>
            <input id="ws-index" type="text" class="input" value="${escapeHtml(ws.index_document || 'index.html')}" required />
          </label>
          <label class="field">
            <span class="field-label">Documento de erro (opcional)</span>
            <input id="ws-error" type="text" class="input" value="${escapeHtml(ws.error_document || '')}" placeholder="404.html" />
          </label>
        </div>
        <label class="checkbox-row">
          <input id="ws-spa" type="checkbox" ${ws.spa_fallback ? 'checked' : ''} />
          <span><strong>Fallback SPA</strong><br><span class="field-hint">Redireciona rotas inexistentes para o documento de índice com HTTP 200 (ideal para React/Vue/SPA).</span></span>
        </label>
        <div class="modal-actions">
          ${res.website ? '<button id="btn-disable-ws" type="button" class="btn btn-danger-ghost">Desativar site</button>' : ''}
          <button id="btn-save-ws" type="submit" class="btn btn-primary">Salvar site estático</button>
        </div>
      </form>
    `;
    const disBtn = el('btn-disable-ws');
    if (disBtn) disBtn.addEventListener('click', async () => {
      try {
        await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/website`, { method: 'DELETE' });
        showToast('Hospedagem estática desativada');
        openBucketSettingsModal('website');
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
    el('ws-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = el('ws-err');
      errBox.classList.add('hidden');
      try {
        await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/website`, {
          method: 'PUT',
          body: {
            index_document: el('ws-index').value.trim(),
            error_document: el('ws-error').value.trim(),
            spa_fallback: el('ws-spa').checked,
          },
        });
        showToast('Site estático configurado');
        openBucketSettingsModal('website');
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove('hidden');
      }
    });
    return;
  }

  if (activeTab === 'domains') {
    const isAdmin = state.user?.role === 'admin';
    const res = await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/domains`);
    const domains = res.domains || [];
    const defaultTarget = res.cname_target || 'localhost';
    const modeLabel = (m) => (m === 'website' ? 'Site Estático' : m === 'objects' ? 'Objetos' : 'Auto');

    const listHtml = domains.length === 0
      ? `<p class="field-hint">Nenhum domínio personalizado vinculado a este bucket.</p>`
      : domains.map((d) => `
          <div class="config-card">
            <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px;flex-wrap:wrap;">
              <div>
                <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                  ${d.is_verified
                    ? `<a href="https://${escapeHtml(d.domain)}" target="_blank" rel="noopener" style="font-weight:600;color:var(--accent-text);text-decoration:none;">${escapeHtml(d.domain)}</a>`
                    : `<strong>${escapeHtml(d.domain)}</strong>`}
                  <span class="status-pill ${d.is_verified ? 'status-pill-active' : 'status-pill-warning'}">${d.is_verified ? 'Verificado' : 'Pendente DNS'}</span>
                  <span class="badge badge-neutral">${escapeHtml(modeLabel(d.mode))}</span>
                  ${d.prefix ? `<span class="badge badge-neutral">Prefixo: ${escapeHtml(d.prefix)}</span>` : ''}
                  ${d.force_https ? `<span class="badge badge-accent">HTTPS</span>` : ''}
                  ${d.cache_control ? `<span class="badge badge-neutral">${escapeHtml(d.cache_control)}</span>` : ''}
                </div>
                ${d.verified_at ? `<div class="field-hint" style="margin-top:4px;">Verificado em ${formatDate(d.verified_at)}</div>` : ''}
                ${d.last_error ? `<div style="color:var(--danger);font-size:11.5px;margin-top:4px;word-break:break-word;">${escapeHtml(d.last_error)}</div>` : ''}
              </div>
              <div class="row-actions" style="flex-wrap:wrap;">
                <button type="button" class="btn btn-secondary btn-sm" data-verify-dom="${escapeHtml(d.id)}">Verificar DNS</button>
                ${isAdmin && !d.is_verified ? `<button type="button" class="btn btn-primary btn-sm" data-force-dom="${escapeHtml(d.id)}">Aprovar manualmente</button>` : ''}
                <button type="button" class="btn btn-secondary btn-sm" data-edit-dom-toggle="${escapeHtml(d.id)}">Editar</button>
                <button type="button" class="btn btn-danger-ghost btn-sm" data-del-dom="${escapeHtml(d.id)}">Excluir</button>
              </div>
            </div>
            <div class="dns-box">
              <div class="dns-row">
                <span class="dns-type">CNAME</span>
                <span class="dns-val" title="${escapeHtml(d.domain)}">${escapeHtml(d.domain)}</span>
                <span class="dns-val" title="${escapeHtml(d.cname_target || defaultTarget)}">→ ${escapeHtml(d.cname_target || defaultTarget)}</span>
                <button type="button" class="btn btn-secondary btn-sm" data-copy-dns="${escapeHtml(d.cname_target || defaultTarget)}">Copiar</button>
              </div>
              <div class="dns-row">
                <span class="dns-type">TXT</span>
                <span class="dns-val" title="${escapeHtml(d.verify_record_name)}">${escapeHtml(d.verify_record_name)}</span>
                <span class="dns-val" title="${escapeHtml(d.verification_token)}">${escapeHtml(d.verification_token)}</span>
                <button type="button" class="btn btn-secondary btn-sm" data-copy-dns="${escapeHtml(d.verification_token)}">Copiar</button>
              </div>
            </div>
            <form class="form-stack hidden" data-edit-dom-form="${escapeHtml(d.id)}" style="margin-top:10px;padding-top:10px;border-top:1px solid var(--border);">
              <div class="config-grid">
                <label class="field"><span class="field-label">Prefixo raiz</span><input name="prefix" type="text" class="input input-sm" style="width:100%" value="${escapeHtml(d.prefix || '')}" placeholder="public/" /></label>
                <label class="field">
                  <span class="field-label">Modo de entrega</span>
                  <select name="mode" class="select select-sm" style="width:100%">
                    <option value="auto" ${d.mode === 'auto' ? 'selected' : ''}>Auto (Site se configurado)</option>
                    <option value="objects" ${d.mode === 'objects' ? 'selected' : ''}>Objetos (CDN)</option>
                    <option value="website" ${d.mode === 'website' ? 'selected' : ''}>Site Estático</option>
                  </select>
                </label>
                <label class="field"><span class="field-label">Cache-Control padrão</span><input name="cache_control" type="text" class="input input-sm" style="width:100%" value="${escapeHtml(d.cache_control || '')}" placeholder="public, max-age=3600" /></label>
              </div>
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
                <label class="checkbox-inline"><input name="force_https" type="checkbox" ${d.force_https ? 'checked' : ''} /> Forçar redirecionamento HTTPS (301)</label>
                <div style="display:flex;gap:6px;">
                  <button type="button" class="btn btn-secondary btn-sm" data-cancel-dom-edit="${escapeHtml(d.id)}">Cancelar</button>
                  <button type="submit" class="btn btn-primary btn-sm">Salvar domínio</button>
                </div>
              </div>
            </form>
          </div>
        `).join('');

    content.innerHTML = `
      <div id="dom-err" class="inline-alert inline-alert-danger hidden"></div>
      <div class="inline-alert inline-alert-info" style="font-size:12px;">
        Aponte um registro <strong>CNAME</strong> para <code>${escapeHtml(defaultTarget)}</code> e adicione o registro <strong>TXT</strong> exibido abaixo para validar a posse.
        ${res.acme_auto ? ' Certificados TLS Let\'s Encrypt serão emitidos automaticamente após verificação.' : ''}
      </div>
      ${listHtml}
      <hr class="section-divider" />
      <h3 class="section-heading">Adicionar domínio personalizado</h3>
      <form id="dom-form" class="form-stack">
        <div class="config-grid">
          <label class="field"><span class="field-label">Domínio (FQDN)</span><input id="dom-host" type="text" class="input input-sm" style="width:100%" placeholder="cdn.meusite.com.br" required /></label>
          <label class="field"><span class="field-label">Prefixo raiz (opcional)</span><input id="dom-prefix" type="text" class="input input-sm" style="width:100%" placeholder="public/" /></label>
          <label class="field">
            <span class="field-label">Modo de entrega</span>
            <select id="dom-mode" class="select select-sm" style="width:100%">
              <option value="auto">Auto (Site se configurado)</option>
              <option value="objects">Objetos (CDN)</option>
              <option value="website">Site Estático</option>
            </select>
          </label>
          <label class="field"><span class="field-label">Cache-Control padrão</span><input id="dom-cc" type="text" class="input input-sm" style="width:100%" placeholder="public, max-age=3600" /></label>
        </div>
        <label class="checkbox-inline">
          <input id="dom-https" type="checkbox" />
          <span>Forçar HTTPS (redirecionamento 301)</span>
        </label>
        <div class="modal-actions">
          <button id="btn-create-dom" type="submit" class="btn btn-primary">Adicionar domínio</button>
        </div>
      </form>
    `;

    content.querySelectorAll('[data-copy-dns]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await copyText(btn.dataset.copyDns);
        showToast('Valor DNS copiado');
      });
    });
    content.querySelectorAll('[data-edit-dom-toggle]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const f = content.querySelector(`[data-edit-dom-form="${btn.dataset.editDomToggle}"]`);
        if (f) f.classList.toggle('hidden');
      });
    });
    content.querySelectorAll('[data-cancel-dom-edit]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const f = content.querySelector(`[data-edit-dom-form="${btn.dataset.cancelDomEdit}"]`);
        if (f) f.classList.add('hidden');
      });
    });
    content.querySelectorAll('[data-edit-dom-form]').forEach((form) => {
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const errBox = el('dom-err');
        errBox.classList.add('hidden');
        try {
          await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/domains/${encodeURIComponent(form.dataset.editDomForm)}`, {
            method: 'PATCH',
            body: {
              prefix: form.elements.prefix.value.trim(),
              mode: form.elements.mode.value,
              cache_control: form.elements.cache_control.value.trim(),
              force_https: form.elements.force_https.checked,
            },
          });
          showToast('Domínio atualizado');
          openBucketSettingsModal('domains');
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove('hidden');
        }
      });
    });
    content.querySelectorAll('[data-verify-dom]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        btn.disabled = true;
        btn.textContent = 'Verificando...';
        try {
          const out = await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/domains/${encodeURIComponent(btn.dataset.verifyDom)}/verify`, { method: 'POST', body: {} });
          if (out.is_verified) {
            showToast('Domínio verificado com sucesso');
          } else {
            showToast('Registro TXT ainda não localizado', 'error');
          }
          openBucketSettingsModal('domains');
        } catch (err) {
          showToast(err.message, 'error');
          btn.disabled = false;
          btn.textContent = 'Verificar DNS';
        }
      });
    });
    content.querySelectorAll('[data-force-dom]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/domains/${encodeURIComponent(btn.dataset.forceDom)}/verify`, { method: 'POST', body: { force: true } });
          showToast('Domínio aprovado manualmente');
          openBucketSettingsModal('domains');
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });
    content.querySelectorAll('[data-del-dom]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (!confirm('Remover este domínio personalizado?')) return;
        try {
          await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/domains/${encodeURIComponent(btn.dataset.delDom)}`, { method: 'DELETE' });
          showToast('Domínio removido');
          openBucketSettingsModal('domains');
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });
    el('dom-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = el('dom-err');
      errBox.classList.add('hidden');
      try {
        await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/domains`, {
          method: 'POST',
          body: {
            domain: el('dom-host').value.trim(),
            prefix: el('dom-prefix').value.trim(),
            mode: el('dom-mode').value,
            cache_control: el('dom-cc').value.trim(),
            force_https: el('dom-https').checked,
          },
        });
        showToast('Domínio adicionado — configure os registros DNS');
        openBucketSettingsModal('domains');
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove('hidden');
      }
    });
    return;
  }

  if (activeTab === 'replication') {
    const res = await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/replication`);
    const rules = res.rules || [];
    const listHtml = rules.length === 0
      ? `<p class="field-hint">Nenhuma regra de replicação configurada.</p>`
      : rules.map((rl) => `
          <div class="config-card">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
              <div>
                <strong>${escapeHtml(rl.name)}</strong>
                <span class="badge ${rl.dest_type === 's3' ? 'badge-accent' : 'badge-neutral'}">${escapeHtml(rl.dest_type)}</span>
                <div class="field-hint">Destino: <code>${escapeHtml(rl.dest_bucket)}</code>${rl.dest_endpoint ? ` (${escapeHtml(rl.dest_endpoint)})` : ''}${rl.prefix ? ` · Prefixo: <code>${escapeHtml(rl.prefix)}</code>` : ''}</div>
                ${rl.last_error ? `<div style="color:var(--danger);font-size:11.5px;margin-top:3px;">Erro: ${escapeHtml(rl.last_error)}</div>` : rl.last_synced_at ? `<div class="field-hint">Último sync: ${formatDate(rl.last_synced_at)}</div>` : ''}
              </div>
              <div class="row-actions">
                <button type="button" class="btn btn-secondary btn-sm" data-sync-rep="${escapeHtml(rl.id)}">Sincronizar agora</button>
                <button type="button" class="btn btn-danger-ghost btn-sm" data-del-rep="${escapeHtml(rl.id)}">Excluir</button>
              </div>
            </div>
          </div>
        `).join('');

    content.innerHTML = `
      <div id="rep-err" class="inline-alert inline-alert-danger hidden"></div>
      ${listHtml}
      <hr class="section-divider" />
      <h3 class="section-heading">Nova regra de replicação</h3>
      <form id="rep-form" class="form-stack">
        <div class="config-grid">
          <label class="field"><span class="field-label">Nome</span><input id="rep-name" type="text" class="input input-sm" style="width:100%" placeholder="Backup DR" /></label>
          <label class="field"><span class="field-label">Prefixo (opcional)</span><input id="rep-prefix" type="text" class="input input-sm" style="width:100%" placeholder="dados/" /></label>
          <label class="field">
            <span class="field-label">Tipo de destino</span>
            <select id="rep-type" class="select select-sm" style="width:100%">
              <option value="local">Bucket local</option>
              <option value="s3">Endpoint S3 remoto</option>
            </select>
          </label>
          <label class="field"><span class="field-label">Bucket destino</span><input id="rep-bucket" type="text" class="input input-sm" style="width:100%" placeholder="bucket-backup" required /></label>
        </div>
        <div id="rep-remote-fields" class="config-grid hidden">
          <label class="field"><span class="field-label">Endpoint S3 remoto</span><input id="rep-endpoint" type="url" class="input input-sm" style="width:100%" placeholder="https://s3.exemplo.com" /></label>
          <label class="field"><span class="field-label">Região</span><input id="rep-region" type="text" class="input input-sm" style="width:100%" value="us-east-1" /></label>
          <label class="field"><span class="field-label">Access Key</span><input id="rep-ak" type="text" class="input input-sm" style="width:100%" /></label>
          <label class="field"><span class="field-label">Secret Key</span><input id="rep-sk" type="password" class="input input-sm" style="width:100%" /></label>
        </div>
        <label class="checkbox-row">
          <input id="rep-deletes" type="checkbox" />
          <span>Replicar exclusões (DeleteObject)</span>
        </label>
        <div class="modal-actions">
          <button id="btn-create-rep" type="submit" class="btn btn-primary">Adicionar regra</button>
        </div>
      </form>
    `;
    el('rep-type').addEventListener('change', (e) => {
      el('rep-remote-fields').classList.toggle('hidden', e.target.value !== 's3');
    });
    content.querySelectorAll('[data-sync-rep]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        btn.disabled = true;
        btn.textContent = 'Sincronizando...';
        try {
          const out = await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/replication/${btn.dataset.syncRep}/sync`, { method: 'POST' });
          showToast(`${out.synced} objeto(s) sincronizado(s)`);
          openBucketSettingsModal('replication');
        } catch (err) {
          showToast(err.message, 'error');
          btn.disabled = false;
          btn.textContent = 'Sincronizar agora';
        }
      });
    });
    content.querySelectorAll('[data-del-rep]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/replication/${btn.dataset.delRep}`, { method: 'DELETE' });
          showToast('Regra removida');
          openBucketSettingsModal('replication');
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });
    el('rep-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = el('rep-err');
      errBox.classList.add('hidden');
      try {
        await apiRequest(`/api/v1/buckets/${encodeURIComponent(b.name)}/replication`, {
          method: 'POST',
          body: {
            name: el('rep-name').value.trim(),
            prefix: el('rep-prefix').value.trim(),
            dest_type: el('rep-type').value,
            dest_bucket: el('rep-bucket').value.trim(),
            dest_endpoint: el('rep-endpoint').value.trim(),
            dest_region: el('rep-region').value.trim(),
            dest_access_key: el('rep-ak').value.trim(),
            dest_secret_key: el('rep-sk').value,
            replicate_deletes: el('rep-deletes').checked,
          },
        });
        showToast('Regra de replicação criada');
        openBucketSettingsModal('replication');
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove('hidden');
      }
    });
  }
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
  clearUploadAutoClose();
  const tasks = files.map((file) => {
    const rel = (file._relPath || file.webkitRelativePath || file.name).replace(/^\/+/, '');
    const item = {
      id: state.uploadSeq++,
      name: rel,
      size: file.size,
      progress: 0,
      status: 'uploading',
      error: '',
    };
    state.uploads.unshift(item);
    return { item, file, key: prefix + rel };
  });
  renderUploadTray();

  let okCount = 0;
  let errCount = 0;
  for (const t of tasks) {
    try {
      await uploadFileWithProgress(bucketName, t.key, t.file, (pct) => {
        t.item.progress = pct;
        renderUploadTray();
      });
      t.item.progress = 100;
      t.item.status = 'done';
      okCount++;
    } catch (err) {
      t.item.status = 'error';
      t.item.error = err.message;
      errCount++;
      showToast(`Erro ao enviar ${t.item.name}: ${err.message}`, 'error');
    }
    renderUploadTray();
  }
  if (okCount > 0 && errCount === 0) {
    showToast(okCount === 1 ? 'Upload concluído' : `${okCount} uploads concluídos`);
  } else if (okCount > 0 && errCount > 0) {
    showToast(`${okCount} upload(s) concluído(s), ${errCount} falharam`, 'error');
  }
  maybeScheduleUploadAutoClose();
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
  if (obj.sse_algorithm === 'SSE-C') {
    previewHtml = `<div class="inline-alert inline-alert-info">Objeto protegido com <strong>SSE-C (chave do cliente)</strong>. A prévia e o download direto requerem a chave AES-256 via API S3.</div>`;
  } else if (canPreviewImage(obj.content_type, obj.key)) {
    previewHtml = `<div class="preview-box"><img src="${inlineUrl}" alt="${escapeHtml(obj.key)}" /></div>`;
  } else if (canPreviewVideo(obj.content_type, obj.key)) {
    previewHtml = `<div class="preview-box"><video class="media-player" controls preload="metadata" src="${inlineUrl}"></video></div>`;
  } else if (canPreviewAudio(obj.content_type, obj.key)) {
    previewHtml = `<div class="preview-box"><audio class="audio-player" controls preload="metadata" src="${inlineUrl}"></audio></div>`;
  } else if (canPreviewPDF(obj.content_type)) {
    previewHtml = `<div class="preview-box"><iframe src="${inlineUrl}" referrerpolicy="no-referrer" title="${escapeHtml(obj.key)}"></iframe></div>`;
  } else if (canPreviewText(obj.content_type, obj.key) && obj.size <= 512 * 1024) {
    previewHtml = `<div class="preview-box"><pre id="text-preview-slot">Carregando prévia...</pre></div>`;
  }

  const encodedKey = obj.key.split('/').map(encodeURIComponent).join('/');
  const pubUrl = `${state.s3PublicURL}/${encodeURIComponent(bucketName)}/${encodedKey}`;
  const publicUrlHtml = state.currentBucket.is_public
    ? `<div class="inline-alert inline-alert-info" style="word-break:break-all;">
        <strong>URL pública:</strong> <a href="${escapeHtml(pubUrl)}" target="_blank" rel="noopener">${escapeHtml(pubUrl)}</a>
      </div>`
    : '';

  const sseLabel = obj.sse_algorithm === 'AES256'
    ? `<span class="badge badge-accent">SSE-S3 (AES256)</span>`
    : obj.sse_algorithm === 'SSE-C'
      ? `<span class="badge badge-lock">SSE-C (AES256)</span>${obj.sse_customer_key_md5 ? ` <code class="mono-subtle">MD5: ${escapeHtml(obj.sse_customer_key_md5)}</code>` : ''}`
      : 'Não criptografado';

  let compRow = '';
  if (obj.compression === 'zstd') {
    const savedPct = obj.stored_size > 0 && obj.size > 0 && obj.stored_size < obj.size
      ? Math.round((1 - obj.stored_size / obj.size) * 100)
      : 0;
    const savedTxt = savedPct > 0 ? ` (${formatBytes(obj.stored_size)} em disco, -${savedPct}%)` : (obj.stored_size > 0 ? ` (${formatBytes(obj.stored_size)} em disco)` : '');
    compRow = `<div class="meta-key">Compressão</div><div class="meta-val"><span class="badge badge-comp">zstd</span>${escapeHtml(savedTxt)}</div>`;
  }

  let lockStatusRow = '';
  if (obj.retention_mode || obj.legal_hold) {
    const parts = [];
    if (obj.retention_mode) {
      parts.push(`<span class="badge badge-lock">${escapeHtml(obj.retention_mode)}</span>${obj.retain_until ? ` até ${escapeHtml(formatDate(obj.retain_until))}` : ''}`);
    }
    if (obj.legal_hold) {
      parts.push(`<span class="badge badge-lock">Legal Hold ON</span>`);
    }
    lockStatusRow = `<div class="meta-key">Object Lock</div><div class="meta-val">${parts.join(' · ')}</div>`;
  }

  const showObjectLockSection = state.currentBucket.object_lock_enabled || obj.retention_mode || obj.legal_hold;
  const retainDateVal = obj.retain_until ? new Date(obj.retain_until).toISOString().slice(0, 10) : '';
  const lockSectionHtml = showObjectLockSection ? `
    <hr class="section-divider" />
    <h3 class="section-heading">Object Lock & Legal Hold</h3>
    <div class="form-stack">
      <label class="checkbox-row">
        <input id="drawer-legal-hold" type="checkbox" ${obj.legal_hold ? 'checked' : ''} />
        <span><strong>Legal Hold</strong> — impede exclusão permanente enquanto estiver ativado.</span>
      </label>
      <div class="config-grid">
        <label class="field">
          <span class="field-label">Modo de retenção</span>
          <select id="drawer-retention-mode" class="select select-sm" style="width:100%">
            <option value="" ${!obj.retention_mode ? 'selected' : ''}>Nenhum</option>
            <option value="GOVERNANCE" ${obj.retention_mode === 'GOVERNANCE' ? 'selected' : ''}>GOVERNANCE</option>
            <option value="COMPLIANCE" ${obj.retention_mode === 'COMPLIANCE' ? 'selected' : ''}>COMPLIANCE</option>
          </select>
        </label>
        <label class="field">
          <span class="field-label">Reter até</span>
          <input id="drawer-retain-until" type="date" class="input input-sm" style="width:100%" value="${escapeHtml(retainDateVal)}" />
        </label>
      </div>
      <button id="btn-save-retention" type="button" class="btn btn-secondary btn-sm">Salvar retenção</button>
    </div>
  ` : '';

  body.innerHTML = `
    ${previewHtml}
    ${publicUrlHtml}

    <div class="meta-grid">
      <div class="meta-key">Chave</div><div class="meta-val cell-mono">${escapeHtml(obj.key)}</div>
      <div class="meta-key">Tamanho</div><div class="meta-val cell-mono">${formatBytes(obj.size)} (${obj.size} B)</div>
      <div class="meta-key">Tipo MIME</div><div class="meta-val cell-mono">${escapeHtml(obj.content_type)}</div>
      <div class="meta-key">ETag</div><div class="meta-val cell-mono">${escapeHtml(obj.etag)}</div>
      <div class="meta-key">Criptografia</div><div class="meta-val">${sseLabel}</div>
      ${compRow}
      ${lockStatusRow}
      <div class="meta-key">Versão</div><div class="meta-val cell-mono">${escapeHtml(obj.version_id)}</div>
      <div class="meta-key">Criado em</div><div class="meta-val">${formatDate(obj.created_at)}</div>
    </div>

    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:18px;">
      <a href="${dlUrl}" class="btn btn-primary btn-sm" style="text-decoration:none;">Baixar arquivo</a>
      <button id="drawer-move-btn" type="button" class="btn btn-secondary btn-sm">Mover / Renomear</button>
      <button id="drawer-delete-btn" type="button" class="btn btn-danger-ghost btn-sm">Excluir</button>
    </div>

    ${lockSectionHtml}

    <hr class="section-divider" />
    <h3 class="section-heading">Metadados & Content-Type</h3>
    <div id="drawer-meta-wrap" class="form-stack">
      <label class="field">
        <span class="field-label">Content-Type</span>
        <input id="meta-content-type" type="text" class="input input-sm" style="width:100%" value="${escapeHtml(obj.content_type || 'application/octet-stream')}" />
      </label>
      <div id="meta-kv-list"></div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <button id="btn-add-meta-kv" type="button" class="btn btn-secondary btn-sm">+ Adicionar campo</button>
        <button id="btn-save-meta" type="button" class="btn btn-primary btn-sm">Salvar metadados</button>
      </div>
    </div>

    <hr class="section-divider" />
    <h3 class="section-heading">Tags do Objeto (até 10)</h3>
    <div id="drawer-tags-wrap">Carregando tags...</div>

    <hr class="section-divider" />
    <h3 class="section-heading">Compartilhamento Rápido (/s/&lt;slug&gt;)</h3>
    <div class="form-stack">
      <div class="config-grid">
        <label class="field">
          <span class="field-label">Slug personalizado (opcional)</span>
          <input id="share-slug-input" type="text" class="input input-sm" style="width:100%" placeholder="ex: relatorio-q4" />
        </label>
        <label class="field">
          <span class="field-label">Senha (opcional)</span>
          <input id="share-pwd-input" type="password" class="input input-sm" style="width:100%" placeholder="Deixe vazio para livre" />
        </label>
        <label class="field">
          <span class="field-label">Máx. downloads (0 = ilimit.)</span>
          <input id="share-maxdl-input" type="number" min="0" value="0" class="input input-sm" style="width:100%" />
        </label>
        <label class="field">
          <span class="field-label">Expiração (horas, 0 = nunca)</span>
          <input id="share-exp-input" type="number" min="0" value="24" class="input input-sm" style="width:100%" />
        </label>
      </div>
      <button id="btn-create-share" type="button" class="btn btn-secondary btn-sm">Criar link curto</button>
      <div id="share-output"></div>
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

  el('drawer-move-btn').addEventListener('click', () => openMoveObjectModal(obj.key));
  el('drawer-delete-btn').addEventListener('click', () => deleteObjectAction(obj.key));

  // Object Lock Legal Hold & Retention handlers
  const lhCb = el('drawer-legal-hold');
  if (lhCb) {
    lhCb.addEventListener('change', async () => {
      try {
        const updated = await apiRequest(`/api/v1/buckets/${encodeURIComponent(bucketName)}/objects/legal-hold`, {
          method: 'PUT',
          body: { key: obj.key, version_id: obj.version_id, legal_hold: lhCb.checked },
        });
        obj.legal_hold = updated.legal_hold;
        showToast(lhCb.checked ? 'Legal Hold ativado' : 'Legal Hold desativado');
        renderExplorerView();
      } catch (err) {
        lhCb.checked = !lhCb.checked;
        showToast(err.message, 'error');
      }
    });
  }
  const retBtn = el('btn-save-retention');
  if (retBtn) {
    retBtn.addEventListener('click', async () => {
      try {
        const updated = await apiRequest(`/api/v1/buckets/${encodeURIComponent(bucketName)}/objects/retention`, {
          method: 'PUT',
          body: {
            key: obj.key,
            version_id: obj.version_id,
            retention_mode: el('drawer-retention-mode').value,
            retain_until: el('drawer-retain-until').value,
          },
        });
        obj.retention_mode = updated.retention_mode;
        obj.retain_until = updated.retain_until;
        showToast('Retenção atualizada');
        renderDrawerDetails();
        renderExplorerView();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  }

  // Metadata & Content-Type editor
  const metaEntries = Object.entries(obj.user_metadata || {}).map(([k, v]) => ({ k, v }));
  const renderMetaRows = () => {
    const list = el('meta-kv-list');
    if (!list) return;
    list.innerHTML = metaEntries.length === 0
      ? `<span class="field-hint">Nenhum metadado personalizado (x-amz-meta-*).</span>`
      : metaEntries.map((row, i) => `
          <div class="kv-row">
            <input type="text" class="input input-sm" data-meta-k="${i}" placeholder="chave" value="${escapeHtml(row.k)}" />
            <input type="text" class="input input-sm" data-meta-v="${i}" placeholder="valor" value="${escapeHtml(row.v)}" />
            <button type="button" class="btn btn-danger-ghost btn-sm" data-meta-rm="${i}">&times;</button>
          </div>
        `).join('');
    list.querySelectorAll('[data-meta-k]').forEach((inp) => inp.addEventListener('input', () => { metaEntries[Number(inp.dataset.metaK)].k = inp.value; }));
    list.querySelectorAll('[data-meta-v]').forEach((inp) => inp.addEventListener('input', () => { metaEntries[Number(inp.dataset.metaV)].v = inp.value; }));
    list.querySelectorAll('[data-meta-rm]').forEach((btn) => btn.addEventListener('click', () => {
      metaEntries.splice(Number(btn.dataset.metaRm), 1);
      renderMetaRows();
    }));
  };
  renderMetaRows();
  el('btn-add-meta-kv').addEventListener('click', () => { metaEntries.push({ k: '', v: '' }); renderMetaRows(); });
  el('btn-save-meta').addEventListener('click', async () => {
    const user_metadata = {};
    metaEntries.forEach(({ k, v }) => {
      const ck = k.trim().toLowerCase();
      if (ck) user_metadata[ck] = v;
    });
    try {
      const updated = await apiRequest(`/api/v1/buckets/${encodeURIComponent(bucketName)}/objects/metadata`, {
        method: 'PUT',
        body: {
          key: obj.key,
          version_id: obj.version_id,
          content_type: el('meta-content-type').value.trim(),
          user_metadata,
        },
      });
      obj.content_type = updated.content_type;
      obj.user_metadata = updated.user_metadata || {};
      showToast('Metadados salvos');
      renderDrawerDetails();
      renderExplorerView();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  // Short Share Link creator
  el('btn-create-share').addEventListener('click', async () => {
    const out = el('share-output');
    out.innerHTML = '';
    try {
      const res = await apiRequest(`/api/v1/buckets/${encodeURIComponent(bucketName)}/shares`, {
        method: 'POST',
        body: {
          key: obj.key,
          version_id: obj.version_id,
          slug: el('share-slug-input').value.trim(),
          password: el('share-pwd-input').value,
          max_downloads: Number(el('share-maxdl-input').value) || 0,
          expires_hours: Number(el('share-exp-input').value) || 0,
        },
      });
      out.innerHTML = `
        <div class="presign-result">
          <div class="secret-box">
            <code id="share-url-text">${escapeHtml(res.url)}</code>
            <button id="btn-copy-share-url" type="button" class="btn btn-secondary btn-sm">Copiar</button>
          </div>
          <span class="field-hint">Link criado. Gerencie em Compartilhamentos.</span>
        </div>
      `;
      el('btn-copy-share-url').addEventListener('click', async () => {
        await copyText(res.url);
        showToast('Link curto copiado');
      });
      showToast('Link de compartilhamento criado');
    } catch (err) {
      out.innerHTML = `<div class="inline-alert inline-alert-danger" style="margin-top:8px;">${escapeHtml(err.message)}</div>`;
    }
  });

  // Load & edit tags
  let currentTags = { ...(obj.tags || {}) };
  const renderTags = () => {
    const wrap = el('drawer-tags-wrap');
    if (!wrap) return;
    const entries = Object.entries(currentTags);
    const chips = entries.length === 0
      ? `<span class="field-hint">Nenhuma tag definida.</span>`
      : entries.map(([k, v]) => `
          <span class="tag-chip">${escapeHtml(k)}=${escapeHtml(v)} <button type="button" data-rm-tag="${escapeHtml(k)}" aria-label="Remover tag">&times;</button></span>
        `).join('');
    wrap.innerHTML = `
      <div class="tag-list">${chips}</div>
      <div class="tag-add-row">
        <input id="tag-key-input" type="text" class="input input-sm" style="width:100%" placeholder="chave" maxlength="128" />
        <input id="tag-val-input" type="text" class="input input-sm" style="width:100%" placeholder="valor" maxlength="256" />
        <button id="btn-add-tag" type="button" class="btn btn-secondary btn-sm">Adicionar</button>
      </div>
    `;
    wrap.querySelectorAll('[data-rm-tag]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        delete currentTags[btn.dataset.rmTag];
        await saveTags();
      });
    });
    el('btn-add-tag').addEventListener('click', async () => {
      const k = el('tag-key-input').value.trim();
      const v = el('tag-val-input').value.trim();
      if (!k) return;
      currentTags[k] = v;
      await saveTags();
    });
  };
  const saveTags = async () => {
    try {
      const res = await apiRequest(`/api/v1/buckets/${encodeURIComponent(bucketName)}/objects/tags`, {
        method: 'PUT',
        body: { key: obj.key, version_id: obj.version_id, tags: currentTags },
      });
      currentTags = res.tags || {};
      obj.tags = currentTags;
      showToast('Tags atualizadas');
      renderTags();
    } catch (err) {
      showToast(err.message, 'error');
    }
  };
  renderTags();

  const textSlot = el('text-preview-slot');
  if (textSlot) {
    try {
      const resp = await fetch(inlineUrl, { credentials: 'same-origin' });
      textSlot.textContent = resp.ok ? (await resp.text()).slice(0, 20000) : 'Não foi possível carregar a prévia.';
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
        body: { key: obj.key, method, expires_seconds, version_id: method === 'GET' ? obj.version_id : '' },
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

/* ==================== SHARE LINKS ==================== */

async function renderSharesView() {
  setTopbar('Compartilhamentos');
  const main = el('main-content');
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
          renderSharesView();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });
  } catch (err) {
    main.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message)}</div>`;
  }
}

/* ==================== ACCESS KEYS ==================== */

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

async function renderKeysView() {
  setTopbar('Chaves de Acesso', `<button id="btn-new-key" type="button" class="btn btn-primary btn-sm">Nova chave S3</button>`);
  el('btn-new-key').addEventListener('click', openCreateKeyModal);

  const main = el('main-content');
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
      el('done-create-key').addEventListener('click', () => { closeModal(); renderKeysView(); });
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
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
            renderUsersView();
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
      renderUsersView();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
    }
  });
}

/* ==================== MONITORING & AUDIT (ADMIN) ==================== */

async function renderMonitoringView() {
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
      renderMonitoringView();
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
      renderMonitoringView();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });
  el('btn-run-gc').addEventListener('click', async () => {
    try {
      const rep = await apiRequest('/api/v1/admin/maintenance/gc', { method: 'POST' });
      showToast(`GC: ${rep.orphan_blobs_removed} blobs removidos (${formatBytes(rep.reclaimed_bytes)})`);
      renderMonitoringView();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  const main = el('main-content');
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
          <h1 class="page-title">Monitoramento & Auditoria</h1>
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
      renderMonitoringView();
    });
  } catch (err) {
    main.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message)}</div>`;
  }
}

/* ==================== S3 GUIDE ==================== */

function renderGuideView() {
  setTopbar('Guia S3 / CLI');
  const ep = state.s3PublicURL;
  const region = state.region;

  const snippets = [
    {
      title: 'AWS CLI',
      code: `export AWS_ACCESS_KEY_ID="SUA_ACCESS_KEY"
export AWS_SECRET_ACCESS_KEY="SUA_SECRET_KEY"
export AWS_DEFAULT_REGION="${region}"

aws --endpoint-url ${ep} s3 ls
aws --endpoint-url ${ep} s3 mb s3://meu-bucket
aws --endpoint-url ${ep} s3 cp arquivo.pdf s3://meu-bucket/docs/arquivo.pdf --sse AES256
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
url = s3.generate_presigned_url("get_object", Params={"Bucket": "meu-bucket", "Key": "imagens/foto.png"}, ExpiresIn=900)`,
    },
    {
      title: 'Node.js (@aws-sdk/client-s3)',
      code: `import { S3Client, PutObjectCommand } from "@aws-sdk/client-s3";

const s3 = new S3Client({
  region: "${region}",
  endpoint: "${ep}",
  forcePathStyle: true,
  credentials: { accessKeyId: "SUA_ACCESS_KEY", secretAccessKey: "SUA_SECRET_KEY" },
});

await s3.send(new PutObjectCommand({ Bucket: "meu-bucket", Key: "hello.txt", Body: "Olá Kloud!" }));`,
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
        <p class="page-desc">Endpoint ativo: <code style="font-family:var(--font-mono);color:var(--text);">${escapeHtml(ep)}</code> · Path-style habilitado por padrão.</p>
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

/* ==================== BILLING & USAGE ==================== */

function billingStatusLabel(st) {
  const map = {
    active: 'Ativa',
    warning: 'Alerta',
    past_due: 'Em atraso',
    suspended: 'Suspensa',
    paid: 'Paga',
    open: 'Em aberto',
    overdue: 'Vencida',
    void: 'Cancelada',
  };
  return map[st] || st || '—';
}

function overagePolicyLabel(p) {
  if (p === 'charge') return 'Cobrar excedente';
  if (p === 'warn') return 'Apenas alertar';
  if (p === 'block') return 'Bloquear no limite';
  return 'Padrão do plano';
}

function renderStatusPill(status) {
  const safe = escapeHtml(status || 'active');
  return `<span class="status-pill status-pill-${safe}">${escapeHtml(billingStatusLabel(status))}</span>`;
}

function renderProgressMeter(label, usedText, limitText, pct, threshold = 80) {
  const val = Math.max(0, Number(pct) || 0);
  const clamped = Math.min(100, val);
  let cls = '';
  if (val >= 100) cls = 'danger';
  else if (val >= threshold) cls = 'warn';
  return `
    <div class="progress-meter">
      <div class="progress-meter-head">
        <span>${escapeHtml(label)}</span>
        <strong>${escapeHtml(usedText)} / ${escapeHtml(limitText)} (${val.toFixed(val >= 10 ? 0 : 1)}%)</strong>
      </div>
      <div class="progress-meter-bar">
        <div class="progress-meter-fill ${cls}" style="width:${clamped}%;"></div>
      </div>
    </div>
  `;
}

async function renderBillingView() {
  const isAdmin = state.user?.role === 'admin';
  if (state.billingTab === 'admin' && !isAdmin) {
    state.billingTab = 'overview';
  }
  setTopbar(
    'Uso & Cobrança',
    `<button id="btn-billing-refresh" type="button" class="btn btn-secondary btn-sm">Atualizar</button>`
  );
  el('btn-billing-refresh').addEventListener('click', () => renderBillingView());

  const main = el('main-content');
  const tabsHtml = `
    <div class="billing-tabs">
      <button id="btab-overview" type="button" class="tab-btn ${state.billingTab === 'overview' ? 'active' : ''}" data-btab="overview">Visão Geral &amp; Uso</button>
      <button id="btab-invoices" type="button" class="tab-btn ${state.billingTab === 'invoices' ? 'active' : ''}" data-btab="invoices">Faturas &amp; Créditos</button>
      <button id="btab-plans" type="button" class="tab-btn ${state.billingTab === 'plans' ? 'active' : ''}" data-btab="plans">Planos</button>
      ${isAdmin ? `<button id="btab-admin" type="button" class="tab-btn ${state.billingTab === 'admin' ? 'active' : ''}" data-btab="admin">Contas &amp; Webhooks</button>` : ''}
    </div>
    <div id="billing-tab-content"><div class="empty-state"><p>Carregando dados de cobrança...</p></div></div>
  `;
  main.innerHTML = tabsHtml;

  main.querySelectorAll('[data-btab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.billingTab = btn.dataset.btab;
      renderBillingView();
    });
  });

  const target = el('billing-tab-content');
  try {
    if (state.billingTab === 'overview') {
      await renderBillingOverviewTab(target);
    } else if (state.billingTab === 'invoices') {
      await renderBillingInvoicesTab(target);
    } else if (state.billingTab === 'plans') {
      await renderBillingPlansTab(target, isAdmin);
    } else if (state.billingTab === 'admin' && isAdmin) {
      await renderBillingAdminTab(target);
    }
  } catch (err) {
    target.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message || 'Erro ao carregar cobrança')}</div>`;
  }
}

async function renderBillingOverviewTab(container) {
  const monthParam = state.billingMonth ? `?month=${encodeURIComponent(state.billingMonth)}` : '';
  const data = await apiRequest(`/api/v1/billing/summary${monthParam}`);
  const acct = data.account || {};
  const plan = data.plan || acct.plan || {};
  const usage = data.usage || {};
  const est = data.estimate || {};
  const daily = usage.daily || [];
  const buckets = usage.buckets || [];
  const items = est.items || [];
  const threshold = Number(acct.alert_threshold_pct) || 80;

  const maxTraffic = daily.reduce((acc, d) => Math.max(acc, Number(d.egress_bytes) || 0, Number(d.ingress_bytes) || 0), 0) || 1;
  const chartHtml = daily.length === 0
    ? `<div class="empty-state" style="padding:24px;"><p>Sem tráfego registrado neste período ainda.</p></div>`
    : `<div class="usage-chart">${daily.map((d) => {
        const eg = Number(d.egress_bytes) || 0;
        const ig = Number(d.ingress_bytes) || 0;
        const egPct = Math.max(eg > 0 ? 6 : 1, Math.round((eg / maxTraffic) * 100));
        const igPct = Math.max(ig > 0 ? 6 : 1, Math.round((ig / maxTraffic) * 100));
        const label = (d.day || '').slice(8, 10) + '/' + (d.day || '').slice(5, 7);
        const title = `${d.day} · Egress: ${formatBytes(eg)} · Ingress: ${formatBytes(ig)} · A: ${d.class_a_ops} · B: ${d.class_b_ops}`;
        return `<div class="usage-bar-col" title="${escapeHtml(title)}">
          <div class="usage-bar-track">
            <div class="usage-bar" style="height:${egPct}%;"></div>
            <div class="usage-bar ingress" style="height:${igPct}%;"></div>
          </div>
          <span class="usage-bar-label">${escapeHtml(label)}</span>
        </div>`;
      }).join('')}</div>`;

  const limitOrInf = (v, fn) => (Number(v) > 0 ? fn(v) : 'Ilimitado');
  const fmtOps = (v) => Number(v || 0).toLocaleString('pt-BR');

  container.innerHTML = `
    <div class="billing-header-bar">
      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
        <span class="billing-section-title">Período:</span>
        <input id="billing-month-input" type="month" class="input" style="width:170px;" value="${escapeHtml(state.billingMonth)}" />
        ${renderStatusPill(acct.status)}
        <span class="badge badge-accent">${escapeHtml(plan.name || '—')} · ${escapeHtml(overagePolicyLabel(est.effective_policy || plan.overage_policy))}</span>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <a class="btn btn-secondary btn-sm" style="text-decoration:none;" href="/api/v1/billing/usage.csv${monthParam ? `${monthParam}&` : '?'}org_id=${encodeURIComponent(getActiveOrgId() || state.activeOrgId || '')}">Exportar uso CSV</a>
      </div>
    </div>

    <div class="stats-strip" style="margin-bottom:16px;">
      <div class="stat-tile">
        <span class="stat-label">Armazenamento atual</span>
        <strong class="stat-value">${escapeHtml(formatBytes(usage.current_storage_bytes || 0))}</strong>
        <span class="stat-sub">${(Number(usage.storage_gb_months) || 0).toFixed(3)} GiB-mês · Pico ${escapeHtml(formatBytes(usage.peak_storage_bytes || 0))}</span>
      </div>
      <div class="stat-tile">
        <span class="stat-label">Saída (Egress) / Entrada</span>
        <strong class="stat-value">${escapeHtml(formatBytes(usage.egress_bytes || 0))}</strong>
        <span class="stat-sub">Ingress: ${escapeHtml(formatBytes(usage.ingress_bytes || 0))}</span>
      </div>
      <div class="stat-tile">
        <span class="stat-label">Requisições Classe A / B</span>
        <strong class="stat-value">${escapeHtml(fmtOps(usage.class_a_ops))}</strong>
        <span class="stat-sub">Classe B (leitura): ${escapeHtml(fmtOps(usage.class_b_ops))}</span>
      </div>
      <div class="stat-tile">
        <span class="stat-label">Estimativa do mês</span>
        <strong class="stat-value">${escapeHtml(formatBRL(est.total_cents || 0))}</strong>
        <span class="stat-sub">Créditos: ${escapeHtml(formatBRL(acct.credit_balance_cents || 0))}</span>
      </div>
    </div>

    <div class="billing-two-col">
      <section class="panel billing-panel-pad">
        <div class="billing-header-bar">
          <span class="billing-section-title">Consumo vs. Franquia do Plano</span>
        </div>
        <div class="form-stack">
          ${renderProgressMeter('Armazenamento', `${(Number(est.storage_gb_months) || 0).toFixed(2)} GiB-mês`, limitOrInf(plan.included_storage_bytes, formatBytes), est.storage_pct, threshold)}
          ${renderProgressMeter('Saída (Egress)', formatBytes(usage.egress_bytes || 0), limitOrInf(plan.included_egress_bytes, formatBytes), est.egress_pct, threshold)}
          ${Number(plan.included_ingress_bytes) > 0 ? renderProgressMeter('Entrada (Ingress)', formatBytes(usage.ingress_bytes || 0), formatBytes(plan.included_ingress_bytes), est.ingress_pct, threshold) : ''}
          ${renderProgressMeter('Requisições Classe A', fmtOps(usage.class_a_ops), limitOrInf(plan.included_class_a_ops, fmtOps), est.class_a_pct, threshold)}
          ${renderProgressMeter('Requisições Classe B', fmtOps(usage.class_b_ops), limitOrInf(plan.included_class_b_ops, fmtOps), est.class_b_pct, threshold)}
        </div>
      </section>

      <section class="panel billing-panel-pad">
        <div class="billing-header-bar">
          <span class="billing-section-title">Tráfego Diário</span>
          <div class="billing-legend">
            <span><i class="billing-legend-dot"></i>Egress</span>
            <span><i class="billing-legend-dot ingress"></i>Ingress</span>
          </div>
        </div>
        ${chartHtml}
      </section>
    </div>

    <div class="billing-two-col">
      <section class="panel">
        <div class="panel-toolbar">
          <strong class="billing-section-title">Estimativa Detalhada (${escapeHtml(usage.period_start || '')} a ${escapeHtml(usage.period_end || '')})</strong>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr><th>Item</th><th style="text-align:right;">Qtd</th><th style="text-align:right;">Total</th></tr>
            </thead>
            <tbody>
              ${items.map((it) => `<tr>
                <td>${escapeHtml(it.description)}</td>
                <td style="text-align:right;font-family:var(--font-mono);font-size:12px;">${Number.isInteger(it.quantity) ? it.quantity : Number(it.quantity).toFixed(2)} ${escapeHtml(it.unit)}</td>
                <td style="text-align:right;font-family:var(--font-mono);">${escapeHtml(formatBRL(it.amount_cents))}</td>
              </tr>`).join('')}
              <tr>
                <td><strong>Total estimado</strong></td>
                <td></td>
                <td style="text-align:right;font-family:var(--font-mono);"><strong>${escapeHtml(formatBRL(est.total_cents || 0))}</strong></td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section class="panel">
        <div class="panel-toolbar">
          <strong class="billing-section-title">Consumo por Bucket</strong>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr><th>Bucket</th><th style="text-align:right;">Egress</th><th style="text-align:right;">Ingress</th><th style="text-align:right;">A / B</th></tr>
            </thead>
            <tbody>
              ${buckets.length === 0
                ? `<tr><td colspan="4" class="mono-subtle" style="text-align:center;padding:18px;">Nenhum bucket com uso no período.</td></tr>`
                : buckets.map((b) => `<tr>
                  <td><code>${escapeHtml(b.bucket_name)}</code></td>
                  <td style="text-align:right;font-family:var(--font-mono);">${escapeHtml(formatBytes(b.egress_bytes))}</td>
                  <td style="text-align:right;font-family:var(--font-mono);">${escapeHtml(formatBytes(b.ingress_bytes))}</td>
                  <td style="text-align:right;font-family:var(--font-mono);">${fmtOps(b.class_a_ops)} / ${fmtOps(b.class_b_ops)}</td>
                </tr>`).join('')}
            </tbody>
          </table>
        </div>
      </section>
    </div>

    <section class="panel billing-panel-pad">
      <div class="billing-header-bar">
        <span class="billing-section-title">Dados de Faturamento &amp; Alerta</span>
      </div>
      <form id="billing-profile-form" class="form-stack">
        <div class="billing-form-grid">
          <label class="field">
            <span class="field-label">E-mail de cobrança</span>
            <input id="bp-email" type="email" class="input" value="${escapeHtml(acct.billing_email || '')}" placeholder="financeiro@empresa.com" />
          </label>
          <label class="field">
            <span class="field-label">Razão social / Nome</span>
            <input id="bp-company" type="text" class="input" value="${escapeHtml(acct.company_name || '')}" placeholder="Minha Empresa Ltda" />
          </label>
          <label class="field">
            <span class="field-label">CPF / CNPJ</span>
            <input id="bp-tax" type="text" class="input" value="${escapeHtml(acct.tax_id || '')}" placeholder="00.000.000/0001-00" />
          </label>
          <label class="field">
            <span class="field-label">Alerta de consumo (%)</span>
            <input id="bp-threshold" type="number" min="10" max="100" class="input" value="${threshold}" />
          </label>
        </div>
        <div style="display:flex;justify-content:flex-end;">
          <button id="btn-save-billing-profile" type="submit" class="btn btn-primary btn-sm">Salvar dados de cobrança</button>
        </div>
      </form>
    </section>
  `;

  el('billing-month-input').addEventListener('change', (e) => {
    state.billingMonth = e.target.value;
    renderBillingView();
  });

  el('billing-profile-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await apiRequest('/api/v1/billing/profile', {
        method: 'PATCH',
        body: {
          billing_email: el('bp-email').value.trim(),
          company_name: el('bp-company').value.trim(),
          tax_id: el('bp-tax').value.trim(),
          alert_threshold_pct: Number(el('bp-threshold').value) || 80,
        },
      });
      showToast('Dados de cobrança salvos');
      renderBillingView();
    } catch (err) {
      showToast(err.message || 'Falha ao salvar dados', 'error');
    }
  });
}

async function renderBillingInvoicesTab(container) {
  const [invRes, credRes] = await Promise.all([
    apiRequest('/api/v1/billing/invoices'),
    apiRequest('/api/v1/billing/credits'),
  ]);
  const invoices = invRes.invoices || [];
  const credits = credRes.credits || [];

  container.innerHTML = `
    <section class="panel" style="margin-bottom:16px;">
      <div class="panel-toolbar">
        <strong class="billing-section-title">Minhas Faturas</strong>
        <a class="btn btn-secondary btn-sm" style="text-decoration:none;" href="/api/v1/billing/invoices.csv?org_id=${encodeURIComponent(getActiveOrgId() || state.activeOrgId || '')}">Exportar CSV</a>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Número</th>
              <th>Período</th>
              <th>Plano</th>
              <th>Status</th>
              <th style="text-align:right;">Total</th>
              <th>Vencimento</th>
              <th style="text-align:right;">Ações</th>
            </tr>
          </thead>
          <tbody>
            ${invoices.length === 0
              ? `<tr><td colspan="7" class="mono-subtle" style="text-align:center;padding:20px;">Nenhuma fatura gerada até o momento.</td></tr>`
              : invoices.map((inv) => `<tr>
                <td><code>${escapeHtml(inv.invoice_number)}</code></td>
                <td>${escapeHtml(inv.period_start)} a ${escapeHtml(inv.period_end)}</td>
                <td>${escapeHtml(inv.plan_name)}</td>
                <td>${renderStatusPill(inv.status)}</td>
                <td style="text-align:right;font-family:var(--font-mono);">${escapeHtml(formatBRL(inv.total_cents))}</td>
                <td>${escapeHtml(formatDate(inv.due_at))}</td>
                <td style="text-align:right;white-space:nowrap;">
                  ${(inv.status === 'open' || inv.status === 'overdue') && Number(inv.total_cents) > 0
                    ? `<button type="button" class="btn btn-primary btn-sm" data-pay-gateway="${escapeHtml(inv.id)}">Pagar (Pix / Cartão)</button>`
                    : ''}
                  <a class="btn btn-secondary btn-sm" style="text-decoration:none;" target="_blank" rel="noopener" href="/api/v1/billing/invoices/${encodeURIComponent(inv.id)}/html">Ver HTML</a>
                </td>
              </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-toolbar">
        <strong class="billing-section-title">Extrato de Créditos (Ledger)</strong>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Data</th>
              <th>Descrição</th>
              <th style="text-align:right;">Valor</th>
              <th style="text-align:right;">Saldo após</th>
            </tr>
          </thead>
          <tbody>
            ${credits.length === 0
              ? `<tr><td colspan="4" class="mono-subtle" style="text-align:center;padding:20px;">Nenhuma movimentação de créditos.</td></tr>`
              : credits.map((c) => `<tr>
                <td>${escapeHtml(formatDate(c.created_at))}</td>
                <td>${escapeHtml(c.reason)}</td>
                <td style="text-align:right;font-family:var(--font-mono);color:${c.amount_cents >= 0 ? 'var(--success)' : 'var(--danger)'};">${c.amount_cents >= 0 ? '+' : ''}${escapeHtml(formatBRL(c.amount_cents))}</td>
                <td style="text-align:right;font-family:var(--font-mono);">${escapeHtml(formatBRL(c.balance_after_cents))}</td>
              </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </section>
  `;

  container.querySelectorAll('[data-pay-gateway]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const inv = invoices.find((x) => x.id === btn.dataset.payGateway);
      if (!inv) return;
      openInvoicePaymentModal({
        invoice: inv,
        provider: state.paymentProvider,
        openModal,
        closeModal,
        onPaid: () => renderBillingView(),
      });
    });
  });
}

async function renderBillingPlansTab(container, isAdmin) {
  const [summary, plansRes] = await Promise.all([
    apiRequest('/api/v1/billing/summary'),
    apiRequest(isAdmin ? '/api/v1/admin/billing/plans' : '/api/v1/billing/plans'),
  ]);
  const currentPlanID = summary.plan?.id || summary.account?.plan_id || '';
  const plans = plansRes.plans || [];
  const limitText = (v, fmt) => (Number(v) > 0 ? fmt(v) : 'Ilimitado');
  const fmtOps = (v) => Number(v || 0).toLocaleString('pt-BR');

  container.innerHTML = `
    <div class="billing-header-bar">
      <span class="billing-section-title">Planos Disponíveis (BRL)</span>
      ${isAdmin ? `<button id="btn-new-plan" type="button" class="btn btn-primary btn-sm">Novo plano</button>` : ''}
    </div>
    <div class="plan-grid">
      ${plans.map((p) => `
        <article class="plan-card ${p.id === currentPlanID ? 'current' : ''}">
          <div class="plan-card-head">
            <div>
              <div class="plan-card-name">${escapeHtml(p.name)}</div>
              <div class="plan-card-desc">${escapeHtml(p.description || '')}</div>
            </div>
            <div style="display:flex;gap:4px;flex-wrap:wrap;justify-content:flex-end;">
              ${p.id === currentPlanID ? `<span class="status-pill status-pill-active">Atual</span>` : ''}
              ${p.is_default ? `<span class="badge badge-neutral">Padrão</span>` : ''}
              ${!p.is_active ? `<span class="status-pill status-pill-void">Inativo</span>` : ''}
            </div>
          </div>
          <div class="plan-card-price">${escapeHtml(formatBRL(p.monthly_price_cents))}<span>/mês</span></div>
          <ul class="plan-card-specs">
            <li><span>Armazenamento incluso</span><strong>${escapeHtml(limitText(p.included_storage_bytes, formatBytes))}</strong></li>
            <li><span>Egress incluso</span><strong>${escapeHtml(limitText(p.included_egress_bytes, formatBytes))}</strong></li>
            <li><span>Classe A inclusas</span><strong>${escapeHtml(limitText(p.included_class_a_ops, fmtOps))}</strong></li>
            <li><span>Classe B inclusas</span><strong>${escapeHtml(limitText(p.included_class_b_ops, fmtOps))}</strong></li>
            <li><span>Exced. storage / GiB</span><strong>${escapeHtml(formatBRL(p.overage_storage_cents_per_gb))}</strong></li>
            <li><span>Exced. egress / GiB</span><strong>${escapeHtml(formatBRL(p.overage_egress_cents_per_gb))}</strong></li>
            <li><span>Política de excedente</span><strong>${escapeHtml(overagePolicyLabel(p.overage_policy))}</strong></li>
            <li><span>Carência inadimplência</span><strong>${p.grace_period_days}d (${p.block_on_overdue ? 'bloqueia' : 'não bloqueia'})</strong></li>
          </ul>
          <div class="plan-card-actions">
            ${p.is_active && p.id !== currentPlanID ? `<button type="button" class="btn btn-primary btn-sm" data-select-plan="${escapeHtml(p.id)}">Selecionar plano</button>` : ''}
            ${isAdmin ? `
              <button type="button" class="btn btn-secondary btn-sm" data-edit-plan="${escapeHtml(p.id)}">Editar</button>
              <button type="button" class="btn btn-danger btn-sm" data-delete-plan="${escapeHtml(p.id)}">Excluir</button>
            ` : ''}
          </div>
        </article>
      `).join('')}
    </div>
  `;

  container.querySelectorAll('[data-select-plan]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const p = plans.find((x) => x.id === btn.dataset.selectPlan);
      if (!p) return;
      btn.disabled = true;
      try {
        await apiRequest('/api/v1/billing/plan', {
          method: 'POST',
          body: { plan_id: p.id },
        });
        showToast(`Plano alterado para ${p.name}`);
        renderBillingView();
      } catch (err) {
        showToast(err.message || 'Falha ao alterar plano', 'error');
        btn.disabled = false;
      }
    });
  });

  if (!isAdmin) return;
  el('btn-new-plan').addEventListener('click', () => openPlanModal(null));
  container.querySelectorAll('[data-edit-plan]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const p = plans.find((x) => x.id === btn.dataset.editPlan);
      if (p) openPlanModal(p);
    });
  });
  container.querySelectorAll('[data-delete-plan]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.dataset.deletePlan;
      if (!confirm('Deseja excluir este plano?')) return;
      try {
        await apiRequest(`/api/v1/admin/billing/plans/${encodeURIComponent(id)}`, { method: 'DELETE' });
        showToast('Plano excluído');
        renderBillingView();
      } catch (err) {
        showToast(err.message || 'Falha ao excluir plano', 'error');
      }
    });
  });
}

function openPlanModal(plan) {
  const isEdit = !!plan;
  const gbOf = (bytes) => Math.round((Number(bytes) || 0) / GB);
  openModal(isEdit ? `Editar Plano — ${plan.name}` : 'Novo Plano de Cobrança', `
    <div id="plan-err" class="inline-alert inline-alert-danger hidden"></div>
    <form id="plan-form" class="form-stack">
      <div class="billing-form-grid">
        <label class="field"><span class="field-label">Slug</span><input id="pl-slug" class="input" required value="${escapeHtml(plan?.slug || '')}" placeholder="starter" /></label>
        <label class="field"><span class="field-label">Nome</span><input id="pl-name" class="input" required value="${escapeHtml(plan?.name || '')}" placeholder="Starter" /></label>
        <label class="field"><span class="field-label">Mensalidade (centavos BRL)</span><input id="pl-price" type="number" min="0" class="input" value="${plan?.monthly_price_cents ?? 1990}" /></label>
        <label class="field"><span class="field-label">Política de excedente</span>
          <select id="pl-policy" class="select">
            <option value="charge" ${(!plan || plan.overage_policy === 'charge') ? 'selected' : ''}>Cobrar excedente (charge)</option>
            <option value="warn" ${plan?.overage_policy === 'warn' ? 'selected' : ''}>Apenas alertar (warn)</option>
            <option value="block" ${plan?.overage_policy === 'block' ? 'selected' : ''}>Bloquear no limite (block)</option>
          </select>
        </label>
        <label class="field"><span class="field-label">Storage incluso (GiB)</span><input id="pl-stor-gb" type="number" min="0" class="input" value="${gbOf(plan?.included_storage_bytes ?? 50 * GB)}" /></label>
        <label class="field"><span class="field-label">Egress incluso (GiB)</span><input id="pl-egr-gb" type="number" min="0" class="input" value="${gbOf(plan?.included_egress_bytes ?? 200 * GB)}" /></label>
        <label class="field"><span class="field-label">Classe A inclusas</span><input id="pl-ca" type="number" min="0" class="input" value="${plan?.included_class_a_ops ?? 250000}" /></label>
        <label class="field"><span class="field-label">Classe B inclusas</span><input id="pl-cb" type="number" min="0" class="input" value="${plan?.included_class_b_ops ?? 2500000}" /></label>
        <label class="field"><span class="field-label">Exced. storage (cent./GiB)</span><input id="pl-ov-stor" type="number" min="0" class="input" value="${plan?.overage_storage_cents_per_gb ?? 20}" /></label>
        <label class="field"><span class="field-label">Exced. egress (cent./GiB)</span><input id="pl-ov-egr" type="number" min="0" class="input" value="${plan?.overage_egress_cents_per_gb ?? 50}" /></label>
        <label class="field"><span class="field-label">Exced. Classe A (cent./10k)</span><input id="pl-ov-ca" type="number" min="0" class="input" value="${plan?.overage_class_a_cents_per_10k ?? 25}" /></label>
        <label class="field"><span class="field-label">Exced. Classe B (cent./10k)</span><input id="pl-ov-cb" type="number" min="0" class="input" value="${plan?.overage_class_b_cents_per_10k ?? 5}" /></label>
        <label class="field"><span class="field-label">Carência inadimpl. (dias)</span><input id="pl-grace" type="number" min="0" class="input" value="${plan?.grace_period_days ?? 5}" /></label>
      </div>
      <label class="field"><span class="field-label">Descrição</span><input id="pl-desc" class="input" value="${escapeHtml(plan?.description || '')}" placeholder="Resumo do plano" /></label>
      <div style="display:flex;gap:16px;flex-wrap:wrap;">
        <label class="checkbox-inline"><input id="pl-block-overdue" type="checkbox" ${plan ? (plan.block_on_overdue ? 'checked' : '') : 'checked'} /> Bloquear por inadimplência</label>
        <label class="checkbox-inline"><input id="pl-active" type="checkbox" ${plan ? (plan.is_active ? 'checked' : '') : 'checked'} /> Ativo</label>
        <label class="checkbox-inline"><input id="pl-default" type="checkbox" ${plan?.is_default ? 'checked' : ''} /> Plano padrão</label>
      </div>
      <div class="modal-actions">
        <button id="pl-cancel" type="button" class="btn btn-secondary">Cancelar</button>
        <button type="submit" class="btn btn-primary">${isEdit ? 'Salvar alterações' : 'Criar plano'}</button>
      </div>
    </form>
  `, true);

  el('pl-cancel').addEventListener('click', closeModal);
  el('plan-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errBox = el('plan-err');
    errBox.classList.add('hidden');
    const body = {
      slug: el('pl-slug').value.trim(),
      name: el('pl-name').value.trim(),
      description: el('pl-desc').value.trim(),
      currency: 'BRL',
      monthly_price_cents: Number(el('pl-price').value) || 0,
      included_storage_bytes: (Number(el('pl-stor-gb').value) || 0) * GB,
      included_egress_bytes: (Number(el('pl-egr-gb').value) || 0) * GB,
      included_ingress_bytes: plan?.included_ingress_bytes ?? 0,
      included_class_a_ops: Number(el('pl-ca').value) || 0,
      included_class_b_ops: Number(el('pl-cb').value) || 0,
      overage_storage_cents_per_gb: Number(el('pl-ov-stor').value) || 0,
      overage_egress_cents_per_gb: Number(el('pl-ov-egr').value) || 0,
      overage_ingress_cents_per_gb: plan?.overage_ingress_cents_per_gb ?? 0,
      overage_class_a_cents_per_10k: Number(el('pl-ov-ca').value) || 0,
      overage_class_b_cents_per_10k: Number(el('pl-ov-cb').value) || 0,
      overage_policy: el('pl-policy').value,
      grace_period_days: Number(el('pl-grace').value) || 0,
      block_on_overdue: el('pl-block-overdue').checked,
      is_active: el('pl-active').checked,
      is_default: el('pl-default').checked,
    };
    try {
      if (isEdit) {
        await apiRequest(`/api/v1/admin/billing/plans/${encodeURIComponent(plan.id)}`, { method: 'PATCH', body });
        showToast('Plano atualizado');
      } else {
        await apiRequest('/api/v1/admin/billing/plans', { method: 'POST', body });
        showToast('Plano criado');
      }
      closeModal();
      renderBillingView();
    } catch (err) {
      errBox.textContent = err.message || 'Falha ao salvar plano';
      errBox.classList.remove('hidden');
    }
  });
}

async function renderBillingAdminTab(container) {
  const [ov, acctsRes, plansRes, invRes, whRes] = await Promise.all([
    apiRequest('/api/v1/admin/billing/overview'),
    apiRequest('/api/v1/admin/billing/accounts'),
    apiRequest('/api/v1/admin/billing/plans'),
    apiRequest('/api/v1/admin/billing/invoices'),
    apiRequest('/api/v1/admin/billing/webhooks'),
  ]);
  const accounts = acctsRes.accounts || [];
  const plans = plansRes.plans || [];
  const invoices = invRes.invoices || [];
  const webhooks = whRes.webhooks || [];

  container.innerHTML = `
    <div class="invoice-summary-grid">
      <div class="stat-tile">
        <span class="stat-label">Contas cadastradas</span>
        <strong class="stat-value">${ov.accounts || 0}</strong>
        <span class="stat-sub">${ov.active_accounts || 0} ativas · ${ov.suspended_count || 0} suspensas</span>
      </div>
      <div class="stat-tile">
        <span class="stat-label">Faturas em aberto</span>
        <strong class="stat-value">${escapeHtml(formatBRL(ov.open_cents || 0))}</strong>
        <span class="stat-sub">${ov.open_invoices || 0} fatura(s)</span>
      </div>
      <div class="stat-tile">
        <span class="stat-label">Faturas vencidas</span>
        <strong class="stat-value">${escapeHtml(formatBRL(ov.overdue_cents || 0))}</strong>
        <span class="stat-sub">${ov.overdue_count || 0} fatura(s)</span>
      </div>
      <div class="stat-tile">
        <span class="stat-label">Recebido no mês</span>
        <strong class="stat-value">${escapeHtml(formatBRL(ov.paid_month_cents || 0))}</strong>
        <span class="stat-sub">Em atraso: ${ov.past_due_count || 0} conta(s)</span>
      </div>
    </div>

    <div class="billing-header-bar">
      <span class="billing-section-title">Operações Financeiras</span>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
        <button id="btn-adm-snapshot" type="button" class="btn btn-secondary btn-sm">Registrar snapshot</button>
        <button id="btn-adm-overdue" type="button" class="btn btn-secondary btn-sm">Verificar vencidas</button>
        <input id="adm-gen-month" type="month" class="input" style="width:155px;" value="${escapeHtml(state.billingMonth)}" />
        <button id="btn-adm-generate" type="button" class="btn btn-primary btn-sm">Gerar faturas</button>
      </div>
    </div>

    <section class="panel" style="margin-bottom:16px;">
      <div class="panel-toolbar"><strong class="billing-section-title">Contas</strong></div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr><th>Organização / Conta</th><th>Plano</th><th>Status</th><th>Política</th><th style="text-align:right;">Créditos</th><th style="text-align:right;">Ações</th></tr>
          </thead>
          <tbody>
            ${accounts.map((a) => {
              const acctKey = a.org_id || a.user_id;
              return `<tr>
              <td>
                <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                  <strong>${escapeHtml(a.org_name || a.username)}</strong>
                  <span class="badge badge-neutral">${a.is_personal === false ? 'Equipe' : 'Pessoal'}</span>
                </div>
                <div class="mono-subtle">${escapeHtml(a.username)} · ${escapeHtml(a.email)}</div>
              </td>
              <td>${escapeHtml(a.plan?.name || '—')}</td>
              <td>${renderStatusPill(a.status)}</td>
              <td>${escapeHtml(overagePolicyLabel(a.custom_overage_policy || ''))}</td>
              <td style="text-align:right;font-family:var(--font-mono);">${escapeHtml(formatBRL(a.credit_balance_cents || 0))}</td>
              <td style="text-align:right;white-space:nowrap;">
                <button type="button" class="btn btn-secondary btn-sm" data-edit-acct="${escapeHtml(acctKey)}">Editar</button>
                <button type="button" class="btn btn-secondary btn-sm" data-credit-acct="${escapeHtml(acctKey)}">Crédito</button>
              </td>
            </tr>`;
            }).join('')}
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel" style="margin-bottom:16px;">
      <div class="panel-toolbar">
        <strong class="billing-section-title">Todas as Faturas</strong>
        <a class="btn btn-secondary btn-sm" style="text-decoration:none;" href="/api/v1/billing/invoices.csv?all=1">Exportar CSV</a>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr><th>Número</th><th>Organização</th><th>Período</th><th>Status</th><th style="text-align:right;">Total</th><th style="text-align:right;">Ações</th></tr>
          </thead>
          <tbody>
            ${invoices.length === 0
              ? `<tr><td colspan="6" class="mono-subtle" style="text-align:center;padding:18px;">Nenhuma fatura gerada.</td></tr>`
              : invoices.map((inv) => `<tr>
                <td><code>${escapeHtml(inv.invoice_number)}</code></td>
                <td>${inv.is_personal === false ? `<strong>${escapeHtml(inv.org_name || inv.username)}</strong><div class="mono-subtle">${escapeHtml(inv.username)}</div>` : escapeHtml(inv.org_name || inv.username)}</td>
                <td>${escapeHtml(inv.period_start.slice(0, 7))}</td>
                <td>${renderStatusPill(inv.status)}</td>
                <td style="text-align:right;font-family:var(--font-mono);">${escapeHtml(formatBRL(inv.total_cents))}</td>
                <td style="text-align:right;white-space:nowrap;">
                  <a class="btn btn-secondary btn-sm" style="text-decoration:none;" target="_blank" rel="noopener" href="/api/v1/billing/invoices/${encodeURIComponent(inv.id)}/html">HTML</a>
                  ${(inv.status === 'open' || inv.status === 'overdue') ? `
                    <button type="button" class="btn btn-primary btn-sm" data-pay-inv="${escapeHtml(inv.id)}">Baixar</button>
                    <button type="button" class="btn btn-danger btn-sm" data-void-inv="${escapeHtml(inv.id)}">Cancelar</button>
                  ` : ''}
                </td>
              </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-toolbar">
        <strong class="billing-section-title">Webhooks de Cobrança (HMAC-SHA256)</strong>
        <button id="btn-new-bwh" type="button" class="btn btn-primary btn-sm">Novo webhook</button>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr><th>Nome</th><th>URL</th><th>Eventos</th><th>Segredo</th><th>Status</th><th style="text-align:right;">Ações</th></tr>
          </thead>
          <tbody>
            ${webhooks.length === 0
              ? `<tr><td colspan="6" class="mono-subtle" style="text-align:center;padding:18px;">Nenhum webhook configurado.</td></tr>`
              : webhooks.map((wh) => `<tr>
                <td><strong>${escapeHtml(wh.name)}</strong></td>
                <td><code>${escapeHtml(wh.url)}</code></td>
                <td class="mono-subtle">${escapeHtml((wh.events || []).join(', '))}</td>
                <td>${wh.has_secret ? `<span class="badge badge-accent">HMAC</span>` : '—'}</td>
                <td>${wh.is_active ? `<span class="status-pill status-pill-active">Ativo</span>` : `<span class="status-pill status-pill-void">Inativo</span>`}</td>
                <td style="text-align:right;">
                  <button type="button" class="btn btn-danger btn-sm" data-del-bwh="${escapeHtml(wh.id)}">Excluir</button>
                </td>
              </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel" style="margin-top:16px;">
      <div class="panel-toolbar" style="flex-wrap:wrap;gap:8px;">
        <strong class="billing-section-title">Histórico de Entregas de Cobrança</strong>
        <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
          <select id="adm-bwh-deliv-status" class="input input-sm" style="width:auto;">
            <option value="">Todos os status</option>
            <option value="success">Sucesso</option>
            <option value="failed">Falha</option>
          </select>
          <input id="adm-bwh-deliv-event" type="text" class="input input-sm" style="width:170px;" placeholder="Filtrar evento..." />
          <button id="btn-refresh-adm-bwh-deliv" type="button" class="btn btn-secondary btn-sm">Atualizar</button>
        </div>
      </div>
      <div id="adm-bwh-deliv-list" style="padding:0 12px 12px;">
        <p class="mono-subtle" style="text-align:center;padding:14px;">Carregando entregas...</p>
      </div>
    </section>
  `;

  el('btn-adm-snapshot').addEventListener('click', async () => {
    try {
      const r = await apiRequest('/api/v1/admin/billing/snapshot', { method: 'POST' });
      showToast(`Snapshot registrado (${r.buckets_sampled} bucket(s))`);
    } catch (err) {
      showToast(err.message || 'Falha no snapshot', 'error');
    }
  });
  el('btn-adm-overdue').addEventListener('click', async () => {
    try {
      const r = await apiRequest('/api/v1/admin/billing/check-overdue', { method: 'POST' });
      showToast(`Verificação concluída: ${r.marked_overdue} vencida(s), ${r.suspended} suspensa(s)`);
      renderBillingView();
    } catch (err) {
      showToast(err.message || 'Falha na verificação', 'error');
    }
  });
  el('btn-adm-generate').addEventListener('click', async () => {
    const month = el('adm-gen-month').value;
    try {
      const r = await apiRequest('/api/v1/admin/billing/invoices/generate', { method: 'POST', body: { month } });
      showToast(`Faturas geradas: ${(r.created || []).length} nova(s), ${r.skipped || 0} ignorada(s)`);
      renderBillingView();
    } catch (err) {
      showToast(err.message || 'Falha ao gerar faturas', 'error');
    }
  });
  container.querySelectorAll('[data-edit-acct]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const acct = accounts.find((a) => (a.org_id || a.user_id) === btn.dataset.editAcct);
      if (!acct) return;
      const acctKey = acct.org_id || acct.user_id;
      const acctLabel = acct.org_name || acct.username;
      openModal(`Editar Conta — ${acctLabel}`, `
        <form id="acct-form" class="form-stack">
          <label class="field"><span class="field-label">Plano</span>
            <select id="ac-plan" class="select">${plans.map((p) => `<option value="${escapeHtml(p.id)}" ${p.id === acct.plan_id ? 'selected' : ''}>${escapeHtml(p.name)} (${escapeHtml(formatBRL(p.monthly_price_cents))})</option>`).join('')}</select>
          </label>
          <label class="field"><span class="field-label">Status</span>
            <select id="ac-status" class="select">
              <option value="active" ${acct.status === 'active' ? 'selected' : ''}>Ativa</option>
              <option value="warning" ${acct.status === 'warning' ? 'selected' : ''}>Alerta</option>
              <option value="past_due" ${acct.status === 'past_due' ? 'selected' : ''}>Em atraso</option>
              <option value="suspended" ${acct.status === 'suspended' ? 'selected' : ''}>Suspensa (402)</option>
            </select>
          </label>
          <label class="field"><span class="field-label">Override política de excedente</span>
            <select id="ac-policy" class="select">
              <option value="" ${!acct.custom_overage_policy ? 'selected' : ''}>Usar padrão do plano</option>
              <option value="charge" ${acct.custom_overage_policy === 'charge' ? 'selected' : ''}>Cobrar excedente</option>
              <option value="warn" ${acct.custom_overage_policy === 'warn' ? 'selected' : ''}>Apenas alertar</option>
              <option value="block" ${acct.custom_overage_policy === 'block' ? 'selected' : ''}>Bloquear no limite</option>
            </select>
          </label>
          <label class="field"><span class="field-label">Alerta (%)</span><input id="ac-thr" type="number" min="10" max="100" class="input" value="${acct.alert_threshold_pct || 80}" /></label>
          <div class="modal-actions">
            <button id="ac-cancel" type="button" class="btn btn-secondary">Cancelar</button>
            <button type="submit" class="btn btn-primary">Salvar</button>
          </div>
        </form>
      `);
      el('ac-cancel').addEventListener('click', closeModal);
      el('acct-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await apiRequest(`/api/v1/admin/billing/accounts/${encodeURIComponent(acctKey)}`, {
            method: 'PATCH',
            body: {
              plan_id: el('ac-plan').value,
              status: el('ac-status').value,
              custom_overage_policy: el('ac-policy').value,
              alert_threshold_pct: Number(el('ac-thr').value) || 80,
            },
          });
          showToast('Conta atualizada');
          closeModal();
          renderBillingView();
        } catch (err) {
          showToast(err.message || 'Falha ao atualizar conta', 'error');
        }
      });
    });
  });
  container.querySelectorAll('[data-credit-acct]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const acct = accounts.find((a) => (a.org_id || a.user_id) === btn.dataset.creditAcct);
      if (!acct) return;
      const acctKey = acct.org_id || acct.user_id;
      const acctLabel = acct.org_name || acct.username;
      openModal(`Ajustar Créditos — ${acctLabel}`, `
        <form id="credit-form" class="form-stack">
          <div class="inline-alert inline-alert-info">Saldo atual: <strong>${escapeHtml(formatBRL(acct.credit_balance_cents || 0))}</strong></div>
          <label class="field"><span class="field-label">Valor em centavos (positivo = crédito, negativo = débito)</span><input id="cr-cents" type="number" class="input" required placeholder="2500" /></label>
          <label class="field"><span class="field-label">Motivo</span><input id="cr-reason" class="input" required placeholder="Bônus promocional" /></label>
          <div class="modal-actions">
            <button id="cr-cancel" type="button" class="btn btn-secondary">Cancelar</button>
            <button type="submit" class="btn btn-primary">Registrar ajuste</button>
          </div>
        </form>
      `);
      el('cr-cancel').addEventListener('click', closeModal);
      el('credit-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await apiRequest(`/api/v1/admin/billing/accounts/${encodeURIComponent(acctKey)}/credits`, {
            method: 'POST',
            body: { amount_cents: Number(el('cr-cents').value), reason: el('cr-reason').value.trim() },
          });
          showToast('Créditos atualizados');
          closeModal();
          renderBillingView();
        } catch (err) {
          showToast(err.message || 'Falha ao ajustar créditos', 'error');
        }
      });
    });
  });
  container.querySelectorAll('[data-pay-inv]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const inv = invoices.find((x) => x.id === btn.dataset.payInv);
      if (!inv) return;
      openModal(`Registrar Pagamento — ${inv.invoice_number}`, `
        <form id="pay-form" class="form-stack">
          <div class="inline-alert inline-alert-info">Total: <strong>${escapeHtml(formatBRL(inv.total_cents))}</strong></div>
          <label class="field"><span class="field-label">Método</span>
            <select id="pay-method" class="select">
              <option value="pix">PIX</option>
              <option value="boleto">Boleto</option>
              <option value="card">Cartão</option>
              <option value="transfer">Transferência</option>
              <option value="manual">Manual</option>
            </select>
          </label>
          <label class="field"><span class="field-label">Referência / ID transação</span><input id="pay-ref" class="input" placeholder="E2E-123456" /></label>
          <label class="field"><span class="field-label">Observações</span><input id="pay-notes" class="input" placeholder="Confirmado no financeiro" /></label>
          <div class="modal-actions">
            <button id="pay-cancel" type="button" class="btn btn-secondary">Cancelar</button>
            <button type="submit" class="btn btn-primary">Confirmar baixa</button>
          </div>
        </form>
      `);
      el('pay-cancel').addEventListener('click', closeModal);
      el('pay-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await apiRequest(`/api/v1/admin/billing/invoices/${encodeURIComponent(inv.id)}/pay`, {
            method: 'POST',
            body: {
              payment_method: el('pay-method').value,
              payment_ref: el('pay-ref').value.trim(),
              notes: el('pay-notes').value.trim(),
            },
          });
          showToast('Pagamento registrado');
          closeModal();
          renderBillingView();
        } catch (err) {
          showToast(err.message || 'Falha ao baixar fatura', 'error');
        }
      });
    });
  });
  container.querySelectorAll('[data-void-inv]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (!confirm('Cancelar esta fatura? Créditos aplicados serão estornados.')) return;
      try {
        await apiRequest(`/api/v1/admin/billing/invoices/${encodeURIComponent(btn.dataset.voidInv)}/void`, { method: 'POST', body: { notes: 'Cancelada pelo administrador' } });
        showToast('Fatura cancelada');
        renderBillingView();
      } catch (err) {
        showToast(err.message || 'Falha ao cancelar fatura', 'error');
      }
    });
  });
  el('btn-new-bwh').addEventListener('click', () => {
    openModal('Novo Webhook de Cobrança', `
      <form id="bwh-form" class="form-stack">
        <label class="field"><span class="field-label">Nome</span><input id="bwh-name" class="input" required placeholder="Gateway Billing" /></label>
        <label class="field"><span class="field-label">URL (http/https)</span><input id="bwh-url" type="url" class="input" required placeholder="https://api.exemplo.com/hooks/kloud" /></label>
        <label class="field"><span class="field-label">Segredo HMAC-SHA256</span><input id="bwh-secret" class="input" placeholder="opcional" /></label>
        <label class="field"><span class="field-label">Eventos (separados por vírgula)</span><input id="bwh-events" class="input" value="*" /></label>
        <div class="modal-actions">
          <button id="bwh-cancel" type="button" class="btn btn-secondary">Cancelar</button>
          <button type="submit" class="btn btn-primary">Criar webhook</button>
        </div>
      </form>
    `);
    el('bwh-cancel').addEventListener('click', closeModal);
    el('bwh-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const evs = el('bwh-events').value.split(',').map((s) => s.trim()).filter(Boolean);
      try {
        await apiRequest('/api/v1/admin/billing/webhooks', {
          method: 'POST',
          body: {
            name: el('bwh-name').value.trim(),
            url: el('bwh-url').value.trim(),
            secret: el('bwh-secret').value.trim(),
            events: evs.length ? evs : ['*'],
            is_active: true,
          },
        });
        showToast('Webhook criado');
        closeModal();
        renderBillingView();
      } catch (err) {
        showToast(err.message || 'Falha ao criar webhook', 'error');
      }
    });
  });
  container.querySelectorAll('[data-del-bwh]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (!confirm('Excluir este webhook?')) return;
      try {
        await apiRequest(`/api/v1/admin/billing/webhooks/${encodeURIComponent(btn.dataset.delBwh)}`, { method: 'DELETE' });
        showToast('Webhook excluído');
        renderBillingView();
      } catch (err) {
        showToast(err.message || 'Falha ao excluir webhook', 'error');
      }
    });
  });

  const admDelivList = el('adm-bwh-deliv-list');
  let cachedAdmDeliveries = [];
  const loadBillingDeliveries = async () => {
    const qs = new URLSearchParams({ limit: '50' });
    const statusVal = el('adm-bwh-deliv-status')?.value || '';
    const eventVal = (el('adm-bwh-deliv-event')?.value || '').trim();
    if (statusVal) qs.set('status', statusVal);
    if (eventVal) qs.set('event', eventVal);
    try {
      const dRes = await apiRequest(`/api/v1/admin/billing/webhooks/deliveries?${qs.toString()}`);
      cachedAdmDeliveries = dRes.deliveries || [];
      admDelivList.innerHTML = renderWebhookDeliveriesTableHtml(cachedAdmDeliveries, {
        detailAttr: 'data-adm-bwh-deliv-detail',
        retryAttr: 'data-adm-bwh-deliv-retry',
      });
      admDelivList.querySelectorAll('[data-adm-bwh-deliv-detail]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const d = cachedAdmDeliveries.find((x) => x.id === btn.dataset.admBwhDelivDetail);
          if (!d) return;
          openModal('Detalhes da Entrega de Webhook', renderWebhookDeliveryDetailHtml(d, 'btn-close-adm-wh-detail'), true);
          el('btn-close-adm-wh-detail')?.addEventListener('click', closeModal);
        });
      });
      admDelivList.querySelectorAll('[data-adm-bwh-deliv-retry]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const id = btn.dataset.admBwhDelivRetry;
          btn.disabled = true;
          try {
            const r = await apiRequest(`/api/v1/admin/billing/webhooks/deliveries/${encodeURIComponent(id)}/retry`, { method: 'POST' });
            const resDeliv = r.delivery;
            if (resDeliv && resDeliv.status === 'success') {
              showToast(`Reenvio concluído (HTTP ${resDeliv.http_status || 200})`);
            } else {
              const detail = resDeliv?.error_message || (resDeliv?.http_status ? `HTTP ${resDeliv.http_status}` : 'falha na entrega');
              showToast(`Reenvio falhou: ${detail}`, 'error');
            }
            await loadBillingDeliveries();
          } catch (err) {
            showToast(err.message || 'Falha ao reenviar webhook', 'error');
            btn.disabled = false;
          }
        });
      });
    } catch (err) {
      admDelivList.innerHTML = `<div class="inline-alert inline-alert-danger">${escapeHtml(err.message || 'Falha ao carregar histórico de entregas')}</div>`;
    }
  };

  el('adm-bwh-deliv-status')?.addEventListener('change', loadBillingDeliveries);
  el('adm-bwh-deliv-event')?.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); loadBillingDeliveries(); } });
  el('btn-refresh-adm-bwh-deliv')?.addEventListener('click', loadBillingDeliveries);
  loadBillingDeliveries();
}

/* ==================== WEBHOOK DELIVERY HELPERS ==================== */

function formatWebhookPayloadPretty(payload) {
  if (payload == null) return '{}';
  if (typeof payload === 'string') {
    try {
      return JSON.stringify(JSON.parse(payload), null, 2);
    } catch {
      return payload;
    }
  }
  try {
    return JSON.stringify(payload, null, 2);
  } catch {
    return String(payload);
  }
}

function renderWebhookDeliveryStatusBadge(d) {
  const pill = d.status === 'success'
    ? `<span class="badge badge-success">Sucesso</span>`
    : `<span class="badge badge-danger">Falha</span>`;
  const httpCode = d.http_status > 0 ? ` <code class="mono-subtle">${escapeHtml(String(d.http_status))}</code>` : '';
  return `${pill}${httpCode}`;
}

function renderWebhookDeliveriesTableHtml(deliveries, opts) {
  if (!deliveries || deliveries.length === 0) {
    return `<p class="mono-subtle" style="text-align:center;padding:14px;">Nenhuma entrega registrada.</p>`;
  }
  return `
    <div class="table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            <th>Data</th>
            <th>Evento</th>
            <th>Destino</th>
            <th>Status</th>
            <th>Tentativas</th>
            <th style="text-align:right;">Ações</th>
          </tr>
        </thead>
        <tbody>
          ${deliveries.map((d) => `
            <tr>
              <td class="mono-subtle" style="white-space:nowrap;">${escapeHtml(formatDate(d.created_at))}</td>
              <td>
                <code>${escapeHtml(d.event_name || '')}</code>
                ${d.retried_from_id ? `<span class="badge badge-neutral" style="margin-left:4px;">Reenvio</span>` : ''}
              </td>
              <td style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(d.target_url || '')}">
                <code>${escapeHtml(d.target_url || '')}</code>
              </td>
              <td style="white-space:nowrap;">${renderWebhookDeliveryStatusBadge(d)}</td>
              <td class="mono-subtle" style="white-space:nowrap;">${escapeHtml(String(d.attempts || 0))}x · ${escapeHtml(String(d.duration_ms || 0))} ms</td>
              <td style="text-align:right;white-space:nowrap;">
                <button type="button" class="btn btn-secondary btn-sm" ${opts.detailAttr}="${escapeHtml(d.id)}">Detalhes</button>
                <button type="button" class="btn btn-primary btn-sm" ${opts.retryAttr}="${escapeHtml(d.id)}">Reenviar</button>
              </td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;
}

function renderWebhookDeliveryDetailHtml(d, closeBtnId) {
  const payloadText = formatWebhookPayloadPretty(d.payload);
  return `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;gap:8px;">
      <div>
        <strong>Entrega <code>${escapeHtml(d.id)}</code></strong>
        <span style="margin-left:8px;">${renderWebhookDeliveryStatusBadge(d)}</span>
      </div>
      <button id="${escapeHtml(closeBtnId)}" type="button" class="btn btn-secondary btn-sm">Fechar</button>
    </div>
    <div class="config-grid" style="margin-bottom:10px;">
      <div><span class="field-label">Evento</span><div><code>${escapeHtml(d.event_name || '')}</code></div></div>
      <div><span class="field-label">Data</span><div class="mono-subtle">${escapeHtml(formatDate(d.created_at))}</div></div>
      <div style="grid-column:span 2;"><span class="field-label">URL de destino</span><div style="word-break:break-all;"><code>${escapeHtml(d.target_url || '')}</code></div></div>
      <div><span class="field-label">Tentativas / Duração</span><div class="mono-subtle">${escapeHtml(String(d.attempts || 0))}x · ${escapeHtml(String(d.duration_ms || 0))} ms</div></div>
      <div><span class="field-label">Webhook ID</span><div class="mono-subtle"><code>${escapeHtml(d.webhook_id || '—')}</code></div></div>
      ${d.retried_from_id ? `<div style="grid-column:span 2;"><span class="field-label">Reenvio de</span><div class="mono-subtle"><code>${escapeHtml(d.retried_from_id)}</code></div></div>` : ''}
    </div>
    ${d.error_message ? `<div class="inline-alert inline-alert-danger" style="margin-bottom:10px;">${escapeHtml(d.error_message)}</div>` : ''}
    <div style="margin-bottom:10px;">
      <span class="field-label">Payload enviado</span>
      <pre style="margin:6px 0 0;padding:10px;border-radius:6px;background:rgba(0,0,0,0.35);overflow:auto;max-height:220px;font-family:var(--font-mono);font-size:12px;">${escapeHtml(payloadText)}</pre>
    </div>
    ${d.response_body ? `
      <div>
        <span class="field-label">Resposta recebida (até 4 KiB)</span>
        <pre style="margin:6px 0 0;padding:10px;border-radius:6px;background:rgba(0,0,0,0.35);overflow:auto;max-height:160px;font-family:var(--font-mono);font-size:12px;">${escapeHtml(d.response_body)}</pre>
      </div>
    ` : ''}
  `;
}

/* ==================== MODAL HELPERS ==================== */

function openModal(title, bodyHtml, wide = false) {
  el('modal-title').textContent = title;
  el('modal-body').innerHTML = bodyHtml;
  el('modal').classList.toggle('modal-wide', wide);
  el('modal-backdrop').classList.remove('hidden');
  el('modal').classList.remove('hidden');
}

function closeModal() {
  el('modal-backdrop').classList.add('hidden');
  el('modal').classList.add('hidden');
  el('modal').classList.remove('modal-wide');
  el('modal-body').innerHTML = '';
}

init();
