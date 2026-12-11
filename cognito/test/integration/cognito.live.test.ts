import { createAuthClient, MemoryStorage } from '@wilsoon/auth-core';
import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { cognito, cognitoAudience, cognitoIssuer, parseCognitoIssuer } from '../../src/index';

// Skipped unless these are set. See the README.
const { COGNITO_USER_POOL_ID, COGNITO_CLIENT_ID, COGNITO_CLIENT_SECRET, COGNITO_USERNAME, COGNITO_PASSWORD } = process.env;
const configured = Boolean(COGNITO_USER_POOL_ID && COGNITO_CLIENT_ID && COGNITO_USERNAME && COGNITO_PASSWORD);

describe.skipIf(!configured)('cognito() against a real user pool', () => {
  it("verifies a user's ID token and maps their groups", async () => {
    const issuer = cognitoIssuer(COGNITO_USER_POOL_ID as string);
    const { region } = parseCognitoIssuer(issuer) as { region: string; };
    const authParameters: Record<string, string> = { USERNAME: COGNITO_USERNAME as string, PASSWORD: COGNITO_PASSWORD as string };
    // Required for app clients with a secret.
    if (COGNITO_CLIENT_SECRET) authParameters.SECRET_HASH = createHmac('sha256', COGNITO_CLIENT_SECRET).update(`${COGNITO_USERNAME}${COGNITO_CLIENT_ID}`).digest('base64');

    // Enable USER_PASSWORD_AUTH on a test app client only.
    const response = await fetch(`https://cognito-idp.${region}.amazonaws.com/`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-amz-json-1.1', 'X-Amz-Target': 'AWSCognitoIdentityProviderService.InitiateAuth' },
      body: JSON.stringify({ AuthFlow: 'USER_PASSWORD_AUTH', ClientId: COGNITO_CLIENT_ID, AuthParameters: authParameters })
    });
    if (!response.ok) throw new Error(`InitiateAuth answered ${response.status}: ${await response.text()}`);

    const { AuthenticationResult, ChallengeName } = (await response.json()) as { AuthenticationResult?: { IdToken: string; AccessToken: string; }; ChallengeName?: string; };
    if (!AuthenticationResult) throw new Error(`InitiateAuth answered with the ${ChallengeName} challenge. Give the test user a permanent password and no MFA.`);

    const client = createAuthClient({ issuer, clientId: COGNITO_CLIENT_ID as string, profile: cognito() }, new MemoryStorage());
    const user = await client.verifyIdToken(AuthenticationResult.IdToken);

    expect(user.claims.token_use).toBe('id');
    expect(user.username).toBeTruthy();
    expect(user.roles).toEqual(user.groups);

    const access = createAuthClient({ issuer, clientId: COGNITO_CLIENT_ID as string, apiAudience: cognitoAudience(COGNITO_CLIENT_ID as string), profile: cognito() }, new MemoryStorage());
    const claims = await access.verifyAccessToken(AuthenticationResult.AccessToken);
    expect(claims.claims.token_use).toBe('access');
    expect(claims.subject).toBe(user.id);
  });
});
