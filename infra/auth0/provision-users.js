/**
 * Auth0 Declarative Post-Deploy Provisioner
 * Idempotently provisions test users, assigns RBAC roles, enables the database
 * connection on the provisioned Web Application, and verifies deployed entities.
 *
 * Uses only the Auth0 Management API M2M credentials from `.env`.
 * Never prints secrets or tokens to stdout.
 */

const fs = require('fs');
const path = require('path');
require('dotenv').config({ path: path.resolve(__dirname, '../../.env') });

const AUTH0_DOMAIN = process.env.AUTH0_DOMAIN;
const CLIENT_ID = process.env.AUTH0_DEPLOY_CLIENT_ID;
const CLIENT_SECRET = process.env.AUTH0_DEPLOY_CLIENT_SECRET;
const AUDIENCE = process.env.AUTH0_AUDIENCE || 'https://api.tokens-app.local/v1';

const APP_NAME = 'Distributed Tokens App - Web';
const DB_CONNECTION_NAME = 'Username-Password-Authentication';

const DECLARATIVE_USERS = [
  {
    email: process.env.AUTH0_TEST_ADMIN_EMAIL || 'admin.test@tokens-app.local',
    password: process.env.AUTH0_TEST_ADMIN_PASSWORD,
    name: 'Cluster Admin Tester',
    roleName: 'Cluster Admin',
  },
  {
    email: process.env.AUTH0_TEST_VIEWER_EMAIL || 'viewer.test@tokens-app.local',
    password: process.env.AUTH0_TEST_VIEWER_PASSWORD,
    name: 'Cluster Viewer Tester',
    roleName: 'Cluster Viewer',
  },
];

async function getManagementToken() {
  const res = await fetch(`https://${AUTH0_DOMAIN}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      grant_type: 'client_credentials',
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
      audience: `https://${AUTH0_DOMAIN}/api/v2/`,
    }),
  });

  if (!res.ok) {
    const body = await res.text();
    throw new Error(`Failed to obtain Auth0 Management API token (${res.status}): ${body}`);
  }

  const data = await res.json();
  return data.access_token;
}

async function mgmtRequest(token, endpoint, options = {}) {
  const res = await fetch(`https://${AUTH0_DOMAIN}/api/v2${endpoint}`, {
    ...options,
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
  });

  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { raw: text };
  }

  if (!res.ok) {
    throw new Error(`Auth0 Management API ${options.method || 'GET'} ${endpoint} failed (${res.status}): ${JSON.stringify(json)}`);
  }

  return json;
}

function updateLocalEnvClientCredentials(clientId, clientSecret) {
  const envPath = path.resolve(__dirname, '../../.env');
  if (!fs.existsSync(envPath)) return;

  let envContent = fs.readFileSync(envPath, 'utf8');
  const setKey = (content, key, value) => {
    const regex = new RegExp(`^${key}=.*$`, 'm');
    if (regex.test(content)) {
      return content.replace(regex, `${key}=${value}`);
    }
    return `${content.trimEnd()}\n${key}=${value}\n`;
  };

  envContent = setKey(envContent, 'AUTH0_APP_CLIENT_ID', clientId);
  if (clientSecret) {
    envContent = setKey(envContent, 'AUTH0_APP_CLIENT_SECRET', clientSecret);
  }
  envContent = setKey(envContent, 'AUTH0_ISSUER_BASE_URL', `https://${AUTH0_DOMAIN}/`);
  fs.writeFileSync(envPath, envContent, 'utf8');
}

async function main() {
  if (!AUTH0_DOMAIN || !CLIENT_ID || !CLIENT_SECRET) {
    throw new Error('Missing AUTH0_DOMAIN, AUTH0_DEPLOY_CLIENT_ID, or AUTH0_DEPLOY_CLIENT_SECRET in .env');
  }

  const token = await getManagementToken();
  console.log('[auth0-provision] Authenticated against Auth0 Management API.');

  // 1. Verify provisioned Web Application & sync its credentials into local .env
  const clients = await mgmtRequest(token, '/clients?fields=client_id,client_secret,name,app_type&include_fields=true');
  const webApp = clients.find((c) => c.name === APP_NAME);
  if (!webApp) {
    throw new Error(`Expected Auth0 application "${APP_NAME}" was not found after deploy.`);
  }
  console.log(`[auth0-provision] Verified Application: "${webApp.name}" (type=${webApp.app_type}, client_id=${webApp.client_id.slice(0, 8)}...)`);
  updateLocalEnvClientCredentials(webApp.client_id, webApp.client_secret);
  console.log('[auth0-provision] Synced AUTH0_APP_CLIENT_ID and AUTH0_APP_CLIENT_SECRET to local .env.');

  // 2. Verify Protected Resource Server (API)
  const apis = await mgmtRequest(token, '/resource-servers');
  const protectedApi = apis.find((a) => a.identifier === AUDIENCE);
  if (!protectedApi) {
    throw new Error(`Expected Auth0 Protected API "${AUDIENCE}" was not found after deploy.`);
  }
  console.log(
    `[auth0-provision] Verified Protected API: "${protectedApi.name}" (identifier=${protectedApi.identifier}, RBAC=${protectedApi.enforce_policies}, dialect=${protectedApi.token_dialect})`
  );

  // 3. Ensure Username-Password-Authentication connection is enabled for our Web App
  const connections = await mgmtRequest(token, `/connections?name=${encodeURIComponent(DB_CONNECTION_NAME)}`);
  const dbConn = connections[0];
  if (dbConn) {
    try {
      await mgmtRequest(token, `/connections/${dbConn.id}/clients`, {
        method: 'PATCH',
        body: JSON.stringify([{ client_id: webApp.client_id, status: true }]),
      });
      console.log(`[auth0-provision] Enabled "${DB_CONNECTION_NAME}" connection for "${APP_NAME}".`);
    } catch (connErr) {
      // Fallback for older tenants that still use enabled_clients on PATCH /connections/{id}
      const enabledClients = Array.isArray(dbConn.enabled_clients) ? dbConn.enabled_clients : [];
      if (!enabledClients.includes(webApp.client_id)) {
        try {
          await mgmtRequest(token, `/connections/${dbConn.id}`, {
            method: 'PATCH',
            body: JSON.stringify({ enabled_clients: [...enabledClients, webApp.client_id] }),
          });
          console.log(`[auth0-provision] Enabled "${DB_CONNECTION_NAME}" connection (legacy API) for "${APP_NAME}".`);
        } catch {
          console.warn(`[auth0-provision] Notice: Could not explicitly patch connection clients (${connErr.message}); continuing.`);
        }
      }
    }
  } else {
    console.warn(`[auth0-provision] Warning: Database connection "${DB_CONNECTION_NAME}" not found.`);
  }

  // 4. Verify RBAC Roles
  const roles = await mgmtRequest(token, '/roles');
  const roleMap = new Map(roles.map((r) => [r.name, r]));
  for (const requiredRole of ['Cluster Viewer', 'Cluster Admin']) {
    if (!roleMap.has(requiredRole)) {
      throw new Error(`Expected RBAC Role "${requiredRole}" was not found after deploy.`);
    }
    console.log(`[auth0-provision] Verified RBAC Role: "${requiredRole}"`);
  }

  // 5. Idempotently create declarative test users and bind RBAC roles
  for (const desiredUser of DECLARATIVE_USERS) {
    if (!desiredUser.password || desiredUser.password.startsWith('ReplaceWith')) {
      throw new Error(
        `Missing strong password in .env for test user "${desiredUser.email}". Set AUTH0_TEST_ADMIN_PASSWORD and AUTH0_TEST_VIEWER_PASSWORD.`
      );
    }

    const existingUsers = await mgmtRequest(
      token,
      `/users-by-email?email=${encodeURIComponent(desiredUser.email)}`
    );

    let userRecord = existingUsers.find(
      (u) => Array.isArray(u.identities) && u.identities.some((id) => id.connection === DB_CONNECTION_NAME)
    );

    if (!userRecord) {
      userRecord = await mgmtRequest(token, '/users', {
        method: 'POST',
        body: JSON.stringify({
          email: desiredUser.email,
          password: desiredUser.password,
          name: desiredUser.name,
          connection: DB_CONNECTION_NAME,
          email_verified: true,
        }),
      });
      console.log(`[auth0-provision] Created test user: ${desiredUser.email}`);
    } else {
      console.log(`[auth0-provision] Verified existing test user: ${desiredUser.email}`);
    }

    const role = roleMap.get(desiredUser.roleName);
    await mgmtRequest(token, `/users/${encodeURIComponent(userRecord.user_id)}/roles`, {
      method: 'POST',
      body: JSON.stringify({
        roles: [role.id],
      }),
    });
    console.log(`[auth0-provision] Ensured RBAC role "${desiredUser.roleName}" assigned to ${desiredUser.email}`);
  }

  console.log('[auth0-provision] Auth0 declarative provisioning and verification completed successfully.');
}

main().catch((err) => {
  console.error('[auth0-provision] ERROR:', err.message);
  process.exit(1);
});
