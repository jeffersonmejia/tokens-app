let activeAccessToken = null;
let activeTokenKind = null;

const el = (id) => document.getElementById(id);

function showBanner(message, type = 'success') {
  const banner = el('statusBanner');
  banner.textContent = message;
  banner.className = `banner show ${type}`;
}

function maskSignature(sig) {
  if (!sig || sig.length < 12) return '***REDACTED***';
  return `${sig.slice(0, 6)}...${sig.slice(-4)} (redacted)`;
}

function pulseElement(node, className = 'updated') {
  node.classList.remove(className);
  void node.offsetWidth;
  node.classList.add(className);
}

function setHttpBadge(status) {
  const badge = el('apiHttpStatusBadge');
  badge.textContent = `HTTP ${status}`;
  if (status >= 200 && status < 300) {
    badge.className = 'badge badge-ok';
  } else if (status === 401 || status === 403) {
    badge.className = 'badge badge-err';
  } else {
    badge.className = 'badge badge-warn';
  }
  pulseElement(badge, 'updated');
}

function renderDecodedToken(decoded, label) {
  const safeView = {
    header: decoded.header,
    payload: decoded.payload,
    signature: maskSignature(decoded.signature),
  };
  el('activeTokenBadge').textContent = label;
  el('activeTokenBadge').className = 'badge badge-ok';
  pulseElement(el('activeTokenBadge'), 'updated');
  el('tokenIssuerLabel').textContent = `Issuer: ${decoded.payload.iss || 'N/A'}`;
  const out = el('jwtInspectorOutput');
  out.textContent = JSON.stringify(safeView, null, 2);
  pulseElement(out, 'flash');
}

function renderProfile(user) {
  const container = el('profileContainer');
  const badge = el('sessionStateBadge');

  if (!user) {
    badge.textContent = 'Not Authenticated';
    badge.className = 'badge badge-warn';
    container.innerHTML = '<p class="desc">No active session. Click a provider above to sign in.</p>';
    return;
  }

  badge.textContent = `Authenticated (${user.provider.toUpperCase()})`;
  badge.className = 'badge badge-ok';

  const avatarHtml = user.picture
    ? `<img class="profile-avatar" src="${user.picture}" alt="User profile picture" />`
    : '<div class="profile-avatar"></div>';

  container.innerHTML = `
    <div class="profile-box">
      ${avatarHtml}
      <div class="profile-meta">
        <div class="name">${user.name || 'Authenticated User'}</div>
        <div class="detail">Email: ${user.email || 'Not exposed by provider'}</div>
        <div class="detail">Provider: ${user.provider} | Protocol: ${user.protocol || 'OAuth 2.0'}</div>
        <div class="detail">Role: ${user.role || 'viewer'} | Permissions: ${(user.permissions || []).join(', ') || 'none'}</div>
      </div>
    </div>
  `;
}

async function loadInitialStatus() {
  const params = new URLSearchParams(window.location.search);
  if (params.get('login')) {
    showBanner(`Successfully authenticated via ${params.get('login').toUpperCase()}.`, 'success');
  } else if (params.get('loggedOut')) {
    showBanner('Session destroyed and token revoked successfully.', 'success');
  } else if (params.get('authError')) {
    showBanner(`Authentication error: ${params.get('authError')}`, 'error');
  }

  try {
    const healthRes = await fetch('/api/public/health');
    const health = await healthRes.json();
    el('clusterHealthBadge').textContent = `Cluster: ${health.status.toUpperCase()}`;
    el('clusterHealthBadge').className = 'badge badge-ok';
  } catch {
    el('clusterHealthBadge').textContent = 'Cluster: UNREACHABLE';
    el('clusterHealthBadge').className = 'badge badge-err';
  }

  try {
    const statusRes = await fetch('/auth/status');
    const statusData = await statusRes.json();
    renderProfile(statusData.authenticated ? statusData.user : null);
  } catch {
    renderProfile(null);
  }
}

async function issueLocalJwt(role) {
  const res = await fetch('/auth/jwt/issue', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ role }),
  });
  const data = await res.json();
  if (res.ok) {
    activeAccessToken = data.accessToken;
    activeTokenKind = `Local JWT (${role})`;
    renderDecodedToken(data.decoded, activeTokenKind);
    showBanner(`Issued local HS256 JWT with role "${role}".`, 'success');
  } else {
    showBanner(data.message || 'Failed to issue JWT', 'error');
  }
}

async function acquireAuth0Token(role) {
  const res = await fetch('/auth/auth0/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ role }),
  });
  const data = await res.json();
  if (res.ok) {
    activeAccessToken = data.accessToken;
    activeTokenKind = `Auth0 RS256 (${role})`;
    renderDecodedToken(data.decodedAccessToken, activeTokenKind);
    renderProfile({
      provider: 'auth0',
      protocol: 'Auth0 OIDC + RBAC (RS256 JWKS)',
      name: role === 'admin' ? 'Cluster Admin Tester' : 'Cluster Viewer Tester',
      email: role === 'admin' ? 'admin.test@tokens-app.local' : 'viewer.test@tokens-app.local',
      role,
      permissions: data.decodedAccessToken.payload.permissions || [],
      picture: null,
    });
    showBanner(`Authenticated against Auth0 as "${role}" (RS256 Access Token issued).`, 'success');
  } else {
    showBanner(`Auth0 error: ${data.message}`, 'error');
  }
}

async function verifyActiveJwt() {
  if (!activeAccessToken) {
    showBanner('Issue a local JWT first before verifying.', 'error');
    return;
  }
  const res = await fetch('/auth/jwt/verify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token: activeAccessToken }),
  });
  const data = await res.json();
  setHttpBadge(res.status);
  el('apiEndpointLabel').textContent = 'Endpoint: POST /auth/jwt/verify';
  el('apiTimestampLabel').textContent = new Date().toISOString();
  el('apiResponseOutput').textContent = JSON.stringify(data, null, 2);
}

async function callProtectedApi(method, endpoint, tokenOverride = undefined) {
  const headers = { 'Content-Type': 'application/json' };
  const tokenToUse = tokenOverride === undefined ? activeAccessToken : tokenOverride;
  if (tokenToUse) {
    headers.Authorization = `Bearer ${tokenToUse}`;
  }

  const res = await fetch(endpoint, { method, headers });
  const data = await res.json();
  setHttpBadge(res.status);
  el('apiEndpointLabel').textContent = `Endpoint: ${method} ${endpoint}`;
  el('apiTimestampLabel').textContent = new Date().toISOString();
  const out = el('apiResponseOutput');
  out.textContent = JSON.stringify(data, null, 2);
  pulseElement(out, 'flash');
}

async function handleLogoutClick() {
  const headers = { 'Content-Type': 'application/json' };
  if (activeAccessToken) {
    headers.Authorization = `Bearer ${activeAccessToken}`;
  }
  const res = await fetch('/auth/logout', { method: 'POST', headers });
  const data = await res.json();
  renderProfile(null);
  setHttpBadge(res.status);
  el('apiEndpointLabel').textContent = 'Endpoint: POST /auth/logout';
  el('apiTimestampLabel').textContent = new Date().toISOString();
  el('apiResponseOutput').textContent = JSON.stringify(data, null, 2);
  showBanner('Logged out: session destroyed and active token revoked on the server.', 'success');
}

el('btnIssueViewerJwt').addEventListener('click', () => issueLocalJwt('viewer'));
el('btnIssueAdminJwt').addEventListener('click', () => issueLocalJwt('admin'));
el('btnAuth0AdminToken').addEventListener('click', () => acquireAuth0Token('admin'));
el('btnAuth0ViewerToken').addEventListener('click', () => acquireAuth0Token('viewer'));
el('btnVerifyJwt').addEventListener('click', verifyActiveJwt);
el('btnLogout').addEventListener('click', handleLogoutClick);

el('btnCallNodes').addEventListener('click', () => callProtectedApi('GET', '/api/nodes'));
el('btnCallAudit').addEventListener('click', () => callProtectedApi('GET', '/api/admin/audit-logs'));
el('btnCallSync').addEventListener('click', () => callProtectedApi('POST', '/api/admin/nodes/sync'));
el('btnCallAuth0Nodes').addEventListener('click', () => callProtectedApi('GET', '/api/auth0/nodes'));
el('btnCallNoAuth').addEventListener('click', () => callProtectedApi('GET', '/api/nodes', null));
el('btnCallTampered').addEventListener('click', () => {
  const base = activeAccessToken || 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0YW1wZXJlZCJ9.invalidsig';
  const parts = base.split('.');
  const tampered = `${parts[0]}.${parts[1]}X.${parts[2]}`;
  callProtectedApi('GET', '/api/nodes', tampered);
});

loadInitialStatus();
