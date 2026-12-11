import { createAuthClient, MemoryStorage } from '@wilsoon/auth-core';
import { describe, expect, it } from 'vitest';
import { isOktaMachineToken, okta, oktaIssuer, oktaUserId } from '../../src/index';

// Skipped unless these are set. See the README.
const { OKTA_DOMAIN, OKTA_CLIENT_ID, OKTA_CLIENT_SECRET, OKTA_USERNAME, OKTA_PASSWORD, OKTA_SCOPE } = process.env;
const AUTHORIZATION_SERVER = process.env.OKTA_AUTHORIZATION_SERVER ?? 'default';
const AUDIENCE = process.env.OKTA_AUDIENCE ?? 'api://default';
const app = Boolean(OKTA_DOMAIN && OKTA_CLIENT_ID);

const issuer = () => oktaIssuer(OKTA_DOMAIN as string, AUTHORIZATION_SERVER);
const client = () => createAuthClient({ issuer: issuer(), clientId: OKTA_CLIENT_ID as string, apiAudience: AUDIENCE, profile: okta() }, new MemoryStorage());

async function token(params: Record<string, string>): Promise<{ access_token: string; id_token?: string; }> {
  // A Native app is a public client, so it sends `client_id` instead of a secret.
  const headers: Record<string, string> = OKTA_CLIENT_SECRET ? { Authorization: `Basic ${Buffer.from(`${OKTA_CLIENT_ID}:${OKTA_CLIENT_SECRET}`).toString('base64')}` } : {};
  const body = new URLSearchParams(OKTA_CLIENT_SECRET ? params : { ...params, client_id: OKTA_CLIENT_ID as string });
  const response = await fetch(`${issuer()}/v1/token`, { method: 'POST', headers, body });
  if (!response.ok) throw new Error(`The token endpoint answered ${response.status}: ${await response.text()}`);

  return (await response.json()) as { access_token: string; id_token?: string; };
}

describe.skipIf(!(app && OKTA_USERNAME && OKTA_PASSWORD))('okta() against a real org: user tokens', () => {
  it("matches a user's access token to their ID token through uid", async () => {
    const tokens = await token({ grant_type: 'password', username: OKTA_USERNAME as string, password: OKTA_PASSWORD as string, scope: 'openid profile' });
    const auth = client();

    const user = await auth.verifyIdToken(tokens.id_token as string);
    expect(user.userId).toBe(user.id);

    const claims = await auth.verifyAccessToken(tokens.access_token);
    expect(claims.clientId).toBe(OKTA_CLIENT_ID);
    expect(oktaUserId(claims.claims)).toBe(user.userId);
    expect(isOktaMachineToken(claims.claims)).toBe(false);
  });
});

// Okta's free Integrator plan doesn't allow client_credentials on custom authorization servers.
describe.skipIf(!(app && OKTA_CLIENT_SECRET && OKTA_SCOPE))('okta() against a real org: service app tokens', () => {
  it('verifies a service app token from a custom authorization server', async () => {
    const { access_token } = await token({ grant_type: 'client_credentials', scope: OKTA_SCOPE as string });
    const auth = client();

    const machine = await auth.verifyMachineToken(access_token);
    expect(machine.clientId).toBe(OKTA_CLIENT_ID);
    expect(isOktaMachineToken(machine.claims)).toBe(true);

    const claims = await auth.verifyAccessToken(access_token, { allowMachineTokens: true, requiredScopes: (OKTA_SCOPE as string).split(' ') });
    expect(claims.tokenUse).toBe('client');
  });
});
