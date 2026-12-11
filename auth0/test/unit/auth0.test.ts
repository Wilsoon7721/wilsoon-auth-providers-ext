import { createAuthClient, hasPermission, MachineTokenNotAllowedError, MemoryStorage } from '@wilsoon/auth-core';
import { afterAll, beforeAll, describe, expect, expectTypeOf, it, vi } from 'vitest';
import { type FakeOidc, startFakeOidc } from '../../../test-utils/fake-oidc';
import { auth0, type Auth0Extensions, auth0Issuer, isAuth0MachineToken, mapAuth0User } from '../../src/index';

const CLIENT_ID = 'Xq7aBcDeFgHiJkLmNoPq';
const AUDIENCE = 'https://api.example.com';
const ROLES = 'https://example.com/roles';

let idp: FakeOidc;

beforeAll(async () => {
  // Auth0's issuer ends in a slash.
  idp = await startFakeOidc({ issuerSuffix: '/' });
});

afterAll(async () => {
  await idp.close();
});

const client = () => createAuthClient({ issuer: idp.issuer, clientId: CLIENT_ID, apiAudience: AUDIENCE, profile: auth0({ rolesClaim: ROLES }) }, new MemoryStorage());

/** An access token with RBAC permissions and Action-added roles. */
const userAccess = (overrides: Record<string, unknown> = {}) => ({
  sub: 'auth0|64f1a2b3c4d5e6f7a8b9c0d1',
  aud: [AUDIENCE, `${idp.issuer}userinfo`],
  azp: CLIENT_ID,
  scope: 'openid profile email read:reports',
  permissions: ['read:reports'],
  [ROLES]: ['report-viewer'],
  org_id: 'org_abc123',
  ...overrides
});

/** A machine-to-machine token. */
const m2m = (overrides: Record<string, unknown> = {}) => ({
  sub: 'svc123@clients',
  aud: AUDIENCE,
  azp: 'svc123',
  gty: 'client-credentials',
  scope: 'read:reports',
  permissions: ['read:reports'],
  ...overrides
});

describe('auth0Issuer', () => {
  it('builds the issuer with its trailing slash', () => {
    expect(auth0Issuer('acme.us.auth0.com')).toBe('https://acme.us.auth0.com/');
    expect(auth0Issuer('https://login.example.com/')).toBe('https://login.example.com/');
  });
});

describe('mapAuth0User', () => {
  it('reads permissions, the namespaced roles claim, the Organization and the identity provider', () => {
    expect(mapAuth0User(userAccess(), { rolesClaim: ROLES })).toEqual({ roles: ['report-viewer'], permissions: ['read:reports'], organizationId: 'org_abc123', organizationName: undefined, identityProvider: 'auth0' });
  });

  it('leaves roles empty without a rolesClaim', () => {
    expect(mapAuth0User(userAccess()).roles).toEqual([]);
    expect(mapAuth0User({ sub: 'google-oauth2|1234' }).identityProvider).toBe('google-oauth2');
  });
});

describe('isAuth0MachineToken', () => {
  it('recognises M2M tokens by gty, or by a sub of <azp>@clients', () => {
    expect(isAuth0MachineToken(m2m())).toBe(true);
    expect(isAuth0MachineToken(m2m({ gty: undefined }))).toBe(true);
    expect(isAuth0MachineToken(m2m({ gty: undefined, azp: 'other' }))).toBe(false);
    expect(isAuth0MachineToken(userAccess())).toBe(false);
  });
});

describe('through auth-core', () => {
  it('types and exposes client.auth0', () => {
    expectTypeOf(client().auth0).toEqualTypeOf<Auth0Extensions>();
    expect(client().auth0.domain).toBe(new URL(idp.issuer).host);
  });

  it('builds the audience parameter, and warns without one', () => {
    expect(client().auth0.authorizeParams({ organization: 'org_abc123' })).toEqual({ audience: AUDIENCE, organization: 'org_abc123' });
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const noAudience = createAuthClient({ issuer: idp.issuer, clientId: CLIENT_ID, profile: auth0() }, new MemoryStorage());
    expect(noAudience.auth0.authorizeParams()).toEqual({});
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('opaque access token'));
    warn.mockRestore();
  });

  it('builds a /v2/logout URL', () => {
    const url = new URL(client().auth0.logoutUrl('https://app.example.com/', { federated: true }));
    expect(url.pathname).toBe('/v2/logout');
    expect(Object.fromEntries(url.searchParams)).toEqual({ client_id: CLIENT_ID, returnTo: 'https://app.example.com/', federated: '' });
  });

  it('verifies an access token against the trailing-slash issuer and maps it', async () => {
    const claims = await client().verifyAccessToken(await idp.sign(userAccess()));
    expect(claims).toMatchObject({ tokenUse: 'user', clientId: CLIENT_ID, roles: ['report-viewer'], permissions: ['read:reports'], scopes: ['openid', 'profile', 'email', 'read:reports'] });
    expect(hasPermission(claims, 'read:reports')).toBe(true);
  });

  it('refuses an M2M token on a user endpoint, and names its client', async () => {
    const token = await idp.sign(m2m());
    await expect(client().verifyAccessToken(token)).rejects.toBeInstanceOf(MachineTokenNotAllowedError);
    expect((await client().verifyMachineToken(token)).clientId).toBe('svc123');
  });

  it("merges the session access token's permissions and roles", async () => {
    const idToken = await idp.sign({ sub: userAccess().sub, aud: CLIENT_ID, nonce: 'n', email: 'alice@example.com' });
    const user = await client().resolveSession({ id_token: idToken, access_token: await idp.sign(userAccess()) });
    expect(user).toMatchObject({ roles: ['report-viewer'], permissions: ['read:reports'] });
  });
});
