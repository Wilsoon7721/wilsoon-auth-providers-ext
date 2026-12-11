import { createAuthClient, MemoryStorage } from '@wilsoon/auth-core';
import { beforeAll, describe, expect, it } from 'vitest';
import { hasRealmRole, isKeycloakMachineToken, keycloak, keycloakIssuer } from '../../src/index';

// Start the realm first: docker compose -f keycloak/test/integration/compose.yaml up -d --wait
const BASE_URL = process.env.KEYCLOAK_URL ?? 'http://localhost:8080';
const ISSUER = keycloakIssuer(BASE_URL, 'kit-test');
const TOKEN_ENDPOINT = `${ISSUER}/protocol/openid-connect/token`;

interface Tokens {
  access_token: string;
  id_token?: string;
}

async function token(params: Record<string, string>): Promise<Tokens> {
  const response = await fetch(TOKEN_ENDPOINT, { method: 'POST', body: new URLSearchParams(params) });
  if (!response.ok) throw new Error(`Keycloak token endpoint answered ${response.status}: ${await response.text()}`);

  return (await response.json()) as Tokens;
}

const webApp = () => createAuthClient({ issuer: ISSUER, clientId: 'web-app', clientSecret: 'web-app-secret', apiAudience: 'api', profile: keycloak() }, new MemoryStorage());

let alice: Tokens;

beforeAll(async () => {
  const discovery = await fetch(`${ISSUER}/.well-known/openid-configuration`).catch(() => null);
  if (!discovery?.ok) throw new Error(`No Keycloak realm at ${ISSUER}. Start it with: docker compose -f keycloak/test/integration/compose.yaml up -d --wait`);

  // The test client allows the password grant, so no browser is needed.
  alice = await token({ grant_type: 'password', client_id: 'web-app', client_secret: 'web-app-secret', username: 'alice', password: 'alice-password', scope: 'openid' });
});

describe('keycloak() against a real Keycloak', () => {
  it('advertises exactly the issuer keycloakIssuer() builds', async () => {
    const discovery = (await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json()) as { issuer: string; };
    expect(discovery.issuer).toBe(ISSUER);
    expect(webApp().keycloak.realm).toBe('kit-test');
  });

  it("verifies a user's access token and maps its roles and groups", async () => {
    const claims = await webApp().verifyAccessToken(alice.access_token);
    expect(claims.tokenUse).toBe('user');
    expect(claims.clientId).toBe('web-app');
    expect([...claims.roles].sort()).toEqual(['editor', 'staff']);
    expect(claims.claims.groups).toEqual(['/engineering']);
  });

  it('verifies the ID token with the same roles', async () => {
    const user = await webApp().verifyIdToken(alice.id_token as string);
    expect([...user.roles].sort()).toEqual(['editor', 'staff']);
    expect(user).toMatchObject({ email: 'alice@example.com', username: 'alice', groups: ['/engineering'] });
  });

  it('resolves a session from the token response', async () => {
    const user = await webApp().resolveSession(alice);
    expect(user.claims.preferred_username).toBe('alice');
  });

  it("reads roles from the session access token when the realm keeps Keycloak's default role mappers", async () => {
    const defaults = await token({ grant_type: 'password', client_id: 'web-app-defaults', client_secret: 'web-app-defaults-secret', username: 'alice', password: 'alice-password', scope: 'openid' });
    const client = createAuthClient({ issuer: ISSUER, clientId: 'web-app-defaults', apiAudience: 'api', profile: keycloak() }, new MemoryStorage());

    expect((await client.verifyIdToken(defaults.id_token as string)).roles).toEqual([]);
    const user = await client.resolveSession(defaults);
    expect([...user.roles].sort()).toEqual(['editor', 'staff']);
  });

  it('introspects a live token', async () => {
    await expect(webApp().introspectToken(alice.access_token)).resolves.toMatchObject({ active: true });
  });

  it('recognises a service account token', async () => {
    const job = await token({ grant_type: 'client_credentials', client_id: 'reporting-job', client_secret: 'reporting-job-secret' });
    const claims = await webApp().verifyAccessToken(job.access_token, { allowMachineTokens: true });
    expect(isKeycloakMachineToken(claims.claims)).toBe(true);
    expect(claims.tokenUse).toBe('client');
    expect(hasRealmRole(claims, 'reports-reader')).toBe(true);
  });

  it("builds a logout URL from the realm's end_session_endpoint", async () => {
    const url = new URL(await webApp().getLogoutUrl(alice.id_token, 'http://localhost:3000/'));
    expect(url.pathname).toBe('/realms/kit-test/protocol/openid-connect/logout');
  });
});
