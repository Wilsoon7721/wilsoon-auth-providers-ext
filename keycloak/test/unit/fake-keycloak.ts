import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';

export const REALM = 'acme';
export const CLIENT_ID = 'web-app';

/** A fake Keycloak realm. */
export interface FakeKeycloak {
  baseUrl: string;
  issuer: string;
  /** Signs a token, defaulting to a user's access token. */
  sign(claims: Record<string, unknown>): Promise<string>;
  close(): Promise<void>;
}

export async function startFakeKeycloak(): Promise<FakeKeycloak> {
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  const jwk = { ...(await exportJWK(publicKey)), kid: 'fake-kid', alg: 'RS256', use: 'sig' };

  let issuer = '';
  const server = createServer((request, response) => {
    const path = request.url ?? '';
    const send = (body: unknown) => {
      response.setHeader('content-type', 'application/json');
      response.end(JSON.stringify(body));
    };
    if (path === `/realms/${REALM}/.well-known/openid-configuration`) {
      const oidc = `${issuer}/protocol/openid-connect`;
      return send({
        issuer,
        authorization_endpoint: `${oidc}/auth`,
        token_endpoint: `${oidc}/token`,
        userinfo_endpoint: `${oidc}/userinfo`,
        jwks_uri: `${oidc}/certs`,
        end_session_endpoint: `${oidc}/logout`,
        introspection_endpoint: `${oidc}/token/introspect`
      });
    }
    if (path === `/realms/${REALM}/protocol/openid-connect/certs`) return send({ keys: [jwk] });

    response.statusCode = 404;
    response.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  issuer = `${baseUrl}/realms/${REALM}`;

  return {
    baseUrl,
    issuer,
    sign: (claims) => {
      const now = Math.floor(Date.now() / 1000);
      return new SignJWT({ iss: issuer, iat: now, exp: now + 300, ...claims }).setProtectedHeader({ alg: 'RS256', kid: 'fake-kid', typ: 'JWT' }).sign(privateKey);
    },
    close: () => new Promise((resolve) => server.close(() => resolve()))
  };
}

/** A default user access token's claims. */
export function userAccessClaims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    sub: '6f1c7d2e-0b4a-4c47-9f0e-2a1b3c4d5e6f',
    aud: ['api', 'account'],
    typ: 'Bearer',
    azp: CLIENT_ID,
    sid: 'b0e3a5f1-session',
    scope: 'openid profile email',
    preferred_username: 'alice',
    email: 'alice@example.com',
    email_verified: true,
    realm_access: { roles: ['default-roles-acme', 'offline_access', 'uma_authorization', 'staff'] },
    resource_access: {
      [CLIENT_ID]: { roles: ['editor'] },
      'billing-app': { roles: ['invoice-admin'] },
      account: { roles: ['manage-account', 'view-profile'] }
    },
    ...overrides
  };
}

/** A service account token's claims. */
export function serviceAccountClaims(clientId = 'reporting-job', overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    sub: '9a8b7c6d-service-account-user',
    aud: 'api',
    typ: 'Bearer',
    azp: clientId,
    scope: 'profile email',
    preferred_username: `service-account-${clientId}`,
    client_id: clientId,
    clientHost: '10.0.0.4',
    clientAddress: '10.0.0.4',
    realm_access: { roles: ['default-roles-acme', 'reports-reader'] },
    ...overrides
  };
}
