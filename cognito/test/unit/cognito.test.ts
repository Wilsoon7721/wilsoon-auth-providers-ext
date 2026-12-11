import { createAuthClient, MemoryStorage } from '@wilsoon/auth-core';
import { afterAll, beforeAll, describe, expect, expectTypeOf, it, vi } from 'vitest';
import { type FakeOidc, startFakeOidc } from '../../../test-utils/fake-oidc';
import { cognito, cognitoAudience, type CognitoExtensions, cognitoIssuer, type CognitoUser, mapCognitoUser, parseCognitoIssuer } from '../../src/index';

const POOL = 'eu-west-1_AbC123xyz';
const CLIENT_ID = '1example23456789abcdefghij';

let idp: FakeOidc;

beforeAll(async () => {
  // Endpoints live on the hosted UI domain.
  idp = await startFakeOidc({ issuerPath: `/${POOL}`, discovery: () => ({ authorization_endpoint: 'https://auth.example.com/oauth2/authorize', token_endpoint: 'https://auth.example.com/oauth2/token' }) });
});

afterAll(async () => {
  await idp.close();
});

const client = () => createAuthClient({ issuer: idp.issuer, clientId: CLIENT_ID, profile: cognito() }, new MemoryStorage());

/** An ID token for a Google-federated user. */
const idClaims = (overrides: Record<string, unknown> = {}) => ({
  sub: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
  aud: CLIENT_ID,
  token_use: 'id',
  auth_time: Math.floor(Date.now() / 1000),
  'cognito:username': 'google_1234567890',
  'cognito:groups': ['eu-west-1_AbC123xyz_Google', 'admins'],
  'cognito:roles': ['arn:aws:iam::123456789012:role/admins'],
  'cognito:preferred_role': 'arn:aws:iam::123456789012:role/admins',
  identities: [{ providerName: 'Google', providerType: 'Google', userId: '1234567890', primary: 'true' }],
  email: 'alice@example.com',
  email_verified: true,
  ...overrides
});

describe('cognitoIssuer', () => {
  it("builds the pool's issuer from its ID, region included", () => {
    expect(cognitoIssuer('eu-west-1_AbC123')).toBe('https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_AbC123');
    expect(cognitoIssuer('us-gov-west-1_Xyz')).toBe('https://cognito-idp.us-gov-west-1.amazonaws.com/us-gov-west-1_Xyz');
  });

  it('refuses anything that is not a pool ID', () => {
    expect(() => cognitoIssuer('AbC123')).toThrow(/not a user pool ID/);
  });

  it('reads the region and pool back out of an issuer', () => {
    expect(parseCognitoIssuer(cognitoIssuer(POOL))).toEqual({ region: 'eu-west-1', userPoolId: POOL });
    expect(parseCognitoIssuer('https://example.com/')).toBeUndefined();
  });
});

describe('mapCognitoUser', () => {
  it('puts groups in roles, and keeps the username, IAM roles and federated provider', () => {
    expect(mapCognitoUser(idClaims())).toEqual({
      roles: ['eu-west-1_AbC123xyz_Google', 'admins'],
      groups: ['eu-west-1_AbC123xyz_Google', 'admins'],
      username: 'google_1234567890',
      iamRoles: ['arn:aws:iam::123456789012:role/admins'],
      preferredIamRole: 'arn:aws:iam::123456789012:role/admins',
      identityProvider: 'Google'
    });
  });

  it("reads an access token's username, and can keep groups out of roles", () => {
    expect(mapCognitoUser({ username: 'alice', 'cognito:groups': ['admins'] }, { groupsAsRoles: false })).toMatchObject({ roles: [], username: 'alice', identityProvider: undefined });
  });
});

describe('through auth-core', () => {
  it('types and exposes client.cognito', () => {
    expectTypeOf(client().cognito).toEqualTypeOf<CognitoExtensions>();
    expect(client().cognito).toMatchObject({ region: 'eu-west-1', userPoolId: POOL });
  });

  it('refuses an issuer that is not a user pool', () => {
    expect(() => createAuthClient({ issuer: 'https://example.com', clientId: CLIENT_ID, profile: cognito() }, new MemoryStorage())).toThrow(/not a Cognito user pool issuer/);
  });

  it('verifies an access token by its client_id, since it has no aud', async () => {
    const access = createAuthClient({ issuer: idp.issuer, clientId: CLIENT_ID, apiAudience: cognitoAudience(CLIENT_ID), profile: cognito() }, new MemoryStorage());
    const claims = await access.verifyAccessToken(
      await idp.sign({ sub: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', token_use: 'access', client_id: CLIENT_ID, scope: 'openid aws.cognito.signin.user.admin', username: 'alice', 'cognito:groups': ['admins'] })
    );
    expect(claims).toMatchObject({ tokenUse: 'user', clientId: CLIENT_ID, roles: ['admins'] });

    await expect(access.verifyAccessToken(await idp.sign({ sub: 'x', token_use: 'access', client_id: 'another-app', scope: 'openid' }))).rejects.toThrow(/missing required "aud"/);
  });

  it("verifies an app client's client_credentials token as a machine", async () => {
    const access = createAuthClient({ issuer: idp.issuer, clientId: CLIENT_ID, apiAudience: cognitoAudience(CLIENT_ID), profile: cognito() }, new MemoryStorage());
    const machine = await access.verifyMachineToken(await idp.sign({ sub: CLIENT_ID, token_use: 'access', client_id: CLIENT_ID, scope: 'reports/read' }));
    expect(machine.clientId).toBe(CLIENT_ID);
  });

  it('refuses an ID token passed as an access token', async () => {
    const access = createAuthClient({ issuer: idp.issuer, clientId: CLIENT_ID, apiAudience: cognitoAudience(CLIENT_ID), profile: cognito() }, new MemoryStorage());
    await expect(access.verifyAccessToken(await idp.sign(idClaims()))).rejects.toThrow(/unexpected "aud"/);
  });

  it('refuses the bare client ID as apiAudience, which an ID token would match', () => {
    expect(() => createAuthClient({ issuer: idp.issuer, clientId: CLIENT_ID, apiAudience: CLIENT_ID, profile: cognito() }, new MemoryStorage())).toThrow(/cognitoAudience/);
  });

  it('builds the hosted UI logout URL from the authorization endpoint, or the configured domain', async () => {
    expect(await client().cognito.logoutUrl('https://app.example.com/')).toBe(`https://auth.example.com/logout?client_id=${CLIENT_ID}&logout_uri=https%3A%2F%2Fapp.example.com%2F`);
    const custom = createAuthClient({ issuer: idp.issuer, clientId: CLIENT_ID, profile: cognito({ domain: 'https://login.example.com/' }) }, new MemoryStorage());
    expect(new URL(await custom.cognito.logoutUrl('https://app.example.com/')).origin).toBe('https://login.example.com');
  });

  it('verifies an ID token and maps its groups', async () => {
    const user = await client().verifyIdToken(await idp.sign(idClaims()));
    expect(user.roles).toEqual(['eu-west-1_AbC123xyz_Google', 'admins']);
    expect(user).toMatchObject({ username: 'google_1234567890', email: 'alice@example.com' });
  });

  it("adds the session access token's groups", async () => {
    const access = createAuthClient({ issuer: idp.issuer, clientId: CLIENT_ID, apiAudience: cognitoAudience(CLIENT_ID), profile: cognito() }, new MemoryStorage());
    const accessToken = await idp.sign({ sub: idClaims().sub, token_use: 'access', client_id: CLIENT_ID, scope: 'openid', 'cognito:groups': ['billing'] });
    const user = await access.resolveSession({ id_token: await idp.sign(idClaims({ 'cognito:groups': undefined })), access_token: accessToken });
    expect(user.roles).toEqual(['billing']);
    expectTypeOf(user).toEqualTypeOf<CognitoUser>();
  });
});
