import { createAuthClient, MemoryStorage } from '@wilsoon/auth-core';
import { describe, expect, it } from 'vitest';
import { entra, entraIssuer, isEntraMachineToken } from '../../src/index';

// Skipped unless these are set. See the README.
const { ENTRA_TENANT_ID, ENTRA_CLIENT_ID, ENTRA_CLIENT_SECRET, ENTRA_API_CLIENT_ID } = process.env;
const configured = Boolean(ENTRA_TENANT_ID && ENTRA_CLIENT_ID && ENTRA_CLIENT_SECRET && ENTRA_API_CLIENT_ID);

describe.skipIf(!configured)('entra() against a real tenant', () => {
  const issuer = () => entraIssuer(ENTRA_TENANT_ID as string);

  it('verifies an app-only token for your API', async () => {
    const response = await fetch(`https://login.microsoftonline.com/${ENTRA_TENANT_ID}/oauth2/v2.0/token`, {
      method: 'POST',
      body: new URLSearchParams({ grant_type: 'client_credentials', client_id: ENTRA_CLIENT_ID as string, client_secret: ENTRA_CLIENT_SECRET as string, scope: `${ENTRA_API_CLIENT_ID}/.default` })
    });
    if (!response.ok) throw new Error(`The token endpoint answered ${response.status}: ${await response.text()}`);

    const { access_token } = (await response.json()) as { access_token: string; };

    const client = createAuthClient({ issuer: issuer(), clientId: ENTRA_CLIENT_ID as string, apiAudience: ENTRA_API_CLIENT_ID, profile: entra() }, new MemoryStorage());
    const machine = await client.verifyMachineToken(access_token);

    expect(machine.clientId).toBe(ENTRA_CLIENT_ID);
    expect(isEntraMachineToken(machine.claims)).toBe(true);
    expect(machine.claims.tid).toBe(ENTRA_TENANT_ID);
  });
});
