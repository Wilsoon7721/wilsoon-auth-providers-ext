import { createAuthClient, MemoryStorage } from '@wilsoon/auth-core';
import { describe, expect, it } from 'vitest';
import { auth0, auth0Issuer, isAuth0MachineToken } from '../../src/index';

// Skipped unless these are set. See the README.
const { AUTH0_DOMAIN, AUTH0_CLIENT_ID, AUTH0_CLIENT_SECRET, AUTH0_AUDIENCE } = process.env;
const configured = Boolean(AUTH0_DOMAIN && AUTH0_CLIENT_ID && AUTH0_CLIENT_SECRET && AUTH0_AUDIENCE);

describe.skipIf(!configured)('auth0() against a real tenant', () => {
  it('verifies a machine-to-machine token for your API', async () => {
    const issuer = auth0Issuer(AUTH0_DOMAIN as string);
    const response = await fetch(`${issuer}oauth/token`, {
      method: 'POST',
      body: new URLSearchParams({ grant_type: 'client_credentials', client_id: AUTH0_CLIENT_ID as string, client_secret: AUTH0_CLIENT_SECRET as string, audience: AUTH0_AUDIENCE as string })
    });
    if (!response.ok) throw new Error(`The token endpoint answered ${response.status}: ${await response.text()}`);

    const { access_token } = (await response.json()) as { access_token: string; };

    const client = createAuthClient({ issuer, clientId: AUTH0_CLIENT_ID as string, apiAudience: AUTH0_AUDIENCE, profile: auth0() }, new MemoryStorage());
    const machine = await client.verifyMachineToken(access_token);

    expect(machine.clientId).toBe(AUTH0_CLIENT_ID);
    expect(isAuth0MachineToken(machine.claims)).toBe(true);
  });
});
