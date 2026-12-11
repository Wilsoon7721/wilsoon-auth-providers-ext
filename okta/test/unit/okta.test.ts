import { createAuthClient, MachineTokenNotAllowedError, MemoryStorage } from '@wilsoon/auth-core';
import { afterAll, beforeAll, describe, expect, expectTypeOf, it, vi } from 'vitest';
import { type FakeOidc, startFakeOidc } from '../../../test-utils/fake-oidc';
import { isOktaMachineToken, mapOktaUser, okta, oktaClientId, type OktaExtensions, oktaIssuer, type OktaUser, oktaUserId, parseOktaIssuer } from '../../src/index';

const CLIENT_ID = '0oa1b2c3d4e5f6g7h8i9';
const USER_ID = '00u1a2b3c4d5e6f7g8h9';

let idp: FakeOidc;

beforeAll(async () => {
  idp = await startFakeOidc({ issuerPath: '/oauth2/default' });
});

afterAll(async () => {
  await idp.close();
});

const client = () => createAuthClient({ issuer: idp.issuer, clientId: CLIENT_ID, apiAudience: 'api://default', profile: okta() }, new MemoryStorage());

/** An access token with a groups claim. */
const userAccess = (overrides: Record<string, unknown> = {}) => ({
  ver: 1,
  jti: 'AT.abc',
  aud: 'api://default',
  cid: CLIENT_ID,
  uid: USER_ID,
  scp: ['openid', 'profile', 'reports:read'],
  auth_time: Math.floor(Date.now() / 1000),
  sub: 'alice@example.com',
  groups: ['Everyone', 'Report Viewers'],
  ...overrides
});

/** An ID token, whose `sub` is the user ID. */
const idClaims = (overrides: Record<string, unknown> = {}) => ({
  sub: USER_ID,
  aud: CLIENT_ID,
  ver: 1,
  idp: '00o1a2b3c4',
  amr: ['pwd'],
  name: 'Alice Tester',
  email: 'alice@example.com',
  preferred_username: 'alice@example.com',
  groups: ['Everyone', 'Report Viewers'],
  nonce: 'n',
  ...overrides
});

describe('oktaIssuer', () => {
  it('builds a custom or org authorization server issuer', () => {
    expect(oktaIssuer('acme.okta.com')).toBe('https://acme.okta.com/oauth2/default');
    expect(oktaIssuer('https://acme.okta.com/', 'aus1abc')).toBe('https://acme.okta.com/oauth2/aus1abc');
    expect(oktaIssuer('acme.okta.com', null)).toBe('https://acme.okta.com');
  });

  it('splits an issuer back into its parts', () => {
    expect(parseOktaIssuer('https://acme.okta.com/oauth2/default')).toEqual({ orgUrl: 'https://acme.okta.com', authorizationServerId: 'default' });
    expect(parseOktaIssuer('https://acme.okta.com')).toEqual({ orgUrl: 'https://acme.okta.com', authorizationServerId: null });
  });
});

describe('mapOktaUser', () => {
  it("puts groups in roles without Okta's Everyone group", () => {
    expect(mapOktaUser(userAccess())).toEqual({ roles: ['Report Viewers'], userId: USER_ID, groups: ['Everyone', 'Report Viewers'], username: undefined });
  });

  it('reads the user ID from uid in an access token and sub in an ID token', () => {
    expect(mapOktaUser(userAccess()).userId).toBe(USER_ID);
    expect(mapOktaUser(idClaims())).toMatchObject({ userId: USER_ID, username: 'alice@example.com' });
  });

  it('can keep groups out of roles, or ignore other groups', () => {
    expect(mapOktaUser(userAccess(), { groupsAsRoles: false }).roles).toEqual([]);
    expect(mapOktaUser(userAccess(), { ignoreGroups: [] }).roles).toEqual(['Everyone', 'Report Viewers']);
  });
});

describe('clients, users and machine tokens', () => {
  it('reads the client from cid and the user from uid', () => {
    expect(oktaClientId(userAccess())).toBe(CLIENT_ID);
    expect(oktaUserId(userAccess())).toBe(USER_ID);
  });

  it('recognises service app tokens, whose sub is the cid', () => {
    expect(isOktaMachineToken({ cid: 'svc', sub: 'svc', scp: ['reports:read'] })).toBe(true);
    expect(isOktaMachineToken(userAccess())).toBe(false);
    expect(isOktaMachineToken({ cid: 'svc', sub: 'svc', uid: USER_ID })).toBe(false);
  });
});

describe('through auth-core', () => {
  it('types and exposes client.okta', () => {
    expectTypeOf(client().okta).toEqualTypeOf<OktaExtensions>();
    expect(client().okta).toEqual({ orgUrl: idp.baseUrl, authorizationServerId: 'default' });
  });

  it('warns on the org authorization server', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const org = await startFakeOidc();
    createAuthClient({ issuer: org.issuer, clientId: CLIENT_ID, profile: okta() }, new MemoryStorage());
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('org authorization server'));
    warn.mockRestore();
    await org.close();
  });

  it('maps an access token, with cid as its client and scp as its scopes', async () => {
    const claims = await client().verifyAccessToken(await idp.sign(userAccess()), { requiredScopes: ['reports:read'] });
    expect(claims).toMatchObject({ tokenUse: 'user', clientId: CLIENT_ID, roles: ['Report Viewers'], scopes: ['openid', 'profile', 'reports:read'] });
  });

  it('refuses a service app token on a user endpoint, and names its client', async () => {
    const token = await idp.sign({ ...userAccess(), uid: undefined, sub: 'svc-app', cid: 'svc-app', groups: undefined });
    await expect(client().verifyAccessToken(token)).rejects.toBeInstanceOf(MachineTokenNotAllowedError);
    expect((await client().verifyMachineToken(token)).clientId).toBe('svc-app');
  });

  it("adds the session access token's groups, matched to the user through uid", async () => {
    const user = await client().resolveSession({ id_token: await idp.sign(idClaims({ groups: undefined })), access_token: await idp.sign(userAccess()) });
    expect(user.roles).toEqual(['Report Viewers']);
    expect(user.id).toBe(USER_ID);
    expectTypeOf(user).toEqualTypeOf<OktaUser>();
  });

  it("adds nothing from another user's access token", async () => {
    const user = await client().resolveSession({ id_token: await idp.sign(idClaims({ groups: undefined })), access_token: await idp.sign(userAccess({ uid: '00uSomeoneElse', sub: 'eve@example.com' })) });
    expect(user.roles).toEqual([]);
  });
});
