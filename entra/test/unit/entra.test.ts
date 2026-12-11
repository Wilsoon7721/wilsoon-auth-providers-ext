import { createAuthClient, MachineTokenNotAllowedError, MemoryStorage } from '@wilsoon/auth-core';
import { afterAll, beforeAll, describe, expect, expectTypeOf, it } from 'vitest';
import { type FakeOidc, startFakeOidc } from '../../../test-utils/fake-oidc';
import { acceptsEntraIssuer, entra, entraClientId, type EntraExtensions, entraIssuer, hasGroupsOverage, isEntraMachineToken, mapEntraUser, tenantFromIssuer } from '../../src/index';

const TENANT = '72f988bf-86f1-41af-91ab-2d7cd011db47';
const WEB_APP = '11111111-2222-3333-4444-555555555555';
const API = '99999999-8888-7777-6666-555555555555';

let idp: FakeOidc;

beforeAll(async () => {
  idp = await startFakeOidc({ issuerPath: `/${TENANT}/v2.0`, discovery: (issuer) => ({ end_session_endpoint: `${issuer.replace('/v2.0', '')}/oauth2/v2.0/logout` }) });
});

afterAll(async () => {
  await idp.close();
});

const client = () => createAuthClient({ issuer: idp.issuer, clientId: WEB_APP, apiAudience: API, profile: entra() }, new MemoryStorage());

/** A v2.0 delegated access token. */
const userAccess = (overrides: Record<string, unknown> = {}) => ({
  aud: API,
  sub: 'AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ',
  oid: '00000000-0000-0000-66f3-3332eca7ea81',
  tid: TENANT,
  azp: WEB_APP,
  azpacr: '1',
  scp: 'Files.Read User.Read',
  roles: ['Reports.Reader'],
  groups: ['a1b2c3d4-0000-0000-0000-000000000001'],
  wids: ['b79fbf4d-3ef9-4689-8143-76b194e85509'],
  name: 'Alice Tester',
  preferred_username: 'alice@contoso.example',
  ver: '2.0',
  ...overrides
});

/** A v2.0 app-only token. */
const appOnly = (overrides: Record<string, unknown> = {}) => ({
  aud: API,
  sub: '7d8a9b0c-1111-2222-3333-444455556666',
  oid: '7d8a9b0c-1111-2222-3333-444455556666',
  tid: TENANT,
  azp: 'aaaabbbb-cccc-dddd-eeee-ffff00001111',
  azpacr: '1',
  roles: ['Reports.ReadAll'],
  ver: '2.0',
  ...overrides
});

describe('entraIssuer', () => {
  it("builds a tenant's v2.0 issuer, for any cloud", () => {
    expect(entraIssuer(TENANT)).toBe(`https://login.microsoftonline.com/${TENANT}/v2.0`);
    expect(entraIssuer(TENANT.toUpperCase(), 'https://login.microsoftonline.us/')).toBe(`https://login.microsoftonline.us/${TENANT}/v2.0`);
  });

  it('builds multi-tenant issuers, and refuses domain names', () => {
    expect(entraIssuer('Organizations')).toBe('https://login.microsoftonline.com/organizations/v2.0');
    expect(entraIssuer('common')).toBe('https://login.microsoftonline.com/common/v2.0');
    expect(() => entraIssuer('contoso.onmicrosoft.com')).toThrow(/not a tenant ID/);
  });

  it('reads the tenant back out of an issuer', () => {
    expect(tenantFromIssuer(entraIssuer(TENANT))).toBe(TENANT);
    expect(tenantFromIssuer(`https://sts.windows.net/${TENANT}/`)).toBeUndefined();
  });
});

describe('mapEntraUser', () => {
  it('puts app roles in roles, and keeps object, tenant, groups and directory roles', () => {
    expect(mapEntraUser(userAccess())).toEqual({
      roles: ['Reports.Reader'],
      objectId: '00000000-0000-0000-66f3-3332eca7ea81',
      tenantId: TENANT,
      groups: ['a1b2c3d4-0000-0000-0000-000000000001'],
      groupsOverage: false,
      directoryRoleIds: ['b79fbf4d-3ef9-4689-8143-76b194e85509'],
      username: 'alice@contoso.example'
    });
  });

  it('adds directory roles to roles only when asked', () => {
    expect(mapEntraUser(userAccess(), { directoryRoles: true }).roles).toEqual(['Reports.Reader', 'b79fbf4d-3ef9-4689-8143-76b194e85509']);
  });

  it('flags a groups overage and drops the incomplete list', () => {
    const overage = userAccess({ groups: undefined, _claim_names: { groups: 'src1' }, _claim_sources: { src1: { endpoint: 'https://graph.microsoft.com/...' } } });
    expect(mapEntraUser(overage)).toMatchObject({ groups: [], groupsOverage: true });
    expect(hasGroupsOverage({ claims: { hasgroups: true } })).toBe(true);
    expect(hasGroupsOverage(userAccess())).toBe(false);
  });
});

describe('machine tokens and client IDs', () => {
  it('recognises app-only tokens by idtyp, or by a missing scp with sub equal to oid', () => {
    expect(isEntraMachineToken(appOnly())).toBe(true);
    expect(isEntraMachineToken(appOnly({ idtyp: 'app' }))).toBe(true);
    expect(isEntraMachineToken(userAccess())).toBe(false);
    expect(isEntraMachineToken(userAccess({ idtyp: 'user', scp: undefined, sub: 'x', oid: 'x' }))).toBe(false);
    expect(isEntraMachineToken({ sub: 'x' })).toBe(false);
  });

  it('reads the client from azp, or appid in v1.0 tokens', () => {
    expect(entraClientId(userAccess())).toBe(WEB_APP);
    expect(entraClientId({ appid: WEB_APP, ver: '1.0' })).toBe(WEB_APP);
  });
});

describe('through auth-core', () => {
  it('types and exposes client.entra', () => {
    expectTypeOf(client().entra).toEqualTypeOf<EntraExtensions>();
    expect(client().entra.tenantId).toBe(TENANT);
  });

  it('refuses a multi-tenant issuer without multiTenant, and multiTenant on a single tenant', () => {
    expect(() => createAuthClient({ issuer: 'https://login.microsoftonline.com/common/v2.0', clientId: WEB_APP, profile: entra() }, new MemoryStorage())).toThrow(/many tenants/);
    expect(() => createAuthClient({ issuer: idp.issuer, clientId: WEB_APP, profile: entra({ multiTenant: true }) }, new MemoryStorage())).toThrow(/single tenant's issuer/);
    expect(() => createAuthClient({ issuer: 'https://example.com/', clientId: WEB_APP, profile: entra() }, new MemoryStorage())).toThrow(/not a v2.0 issuer/);
  });

  it('maps a delegated access token', async () => {
    const claims = await client().verifyAccessToken(await idp.sign(userAccess()));
    expect(claims).toMatchObject({ tokenUse: 'user', clientId: WEB_APP, roles: ['Reports.Reader'], scopes: ['Files.Read', 'User.Read'] });
  });

  it('refuses an app-only token on a user endpoint, and classifies it when machines are allowed', async () => {
    const token = await idp.sign(appOnly());
    await expect(client().verifyAccessToken(token)).rejects.toBeInstanceOf(MachineTokenNotAllowedError);
    const machine = await client().verifyMachineToken(token);
    expect(machine.clientId).toBe('aaaabbbb-cccc-dddd-eeee-ffff00001111');
  });

  it("merges the session access token's app roles into the user", async () => {
    const idToken = await idp.sign({ ...userAccess({ aud: WEB_APP, roles: undefined, scp: undefined }), nonce: 'n' });
    const user = await client().resolveSession({ id_token: idToken, access_token: await idp.sign(userAccess({ sub: userAccess().sub })) });
    expect(user.roles).toEqual(['Reports.Reader']);
    expect(user).toMatchObject({ objectId: '00000000-0000-0000-66f3-3332eca7ea81', tenantId: TENANT });
  });

  it('refuses a v1.0 token, whose issuer is sts.windows.net', async () => {
    const v1 = await idp.sign(userAccess({ iss: `https://sts.windows.net/${TENANT}/`, ver: '1.0' }));
    await expect(client().verifyAccessToken(v1)).rejects.toThrow();
  });
});

describe('multi-tenant', () => {
  const OTHER_TENANT = '0f3c0b9e-1d2c-4b5a-8e7f-6a5b4c3d2e1f';
  let mt: FakeOidc;

  // Discovery advertises a `{tenantid}` placeholder issuer.
  beforeAll(async () => {
    mt = await startFakeOidc({ issuerPath: '/organizations/v2.0', discovery: (issuer) => ({ issuer: issuer.replace('/organizations/', '/{tenantid}/') }) });
  });

  afterAll(async () => {
    await mt.close();
  });

  const tenantIssuer = (tid: string) => `${mt.baseUrl}/${tid}/v2.0`;
  const multi = (multiTenant: NonNullable<Parameters<typeof entra>[0]>['multiTenant']) => createAuthClient({ issuer: mt.issuer, clientId: WEB_APP, apiAudience: API, profile: entra({ multiTenant, authority: mt.baseUrl }) }, new MemoryStorage());

  it("accepts any tenant's token whose issuer matches its tid", async () => {
    const client = multi(true);
    expect(client.entra).toEqual({ tenantId: null, multiTenant: true });
    const claims = await client.verifyAccessToken(await mt.sign(userAccess({ iss: tenantIssuer(OTHER_TENANT), tid: OTHER_TENANT })));
    expect(claims.issuer).toBe(tenantIssuer(OTHER_TENANT));
  });

  it('accepts only the listed tenants', async () => {
    const client = multi({ tenants: [TENANT.toUpperCase()] });
    await expect(client.verifyAccessToken(await mt.sign(userAccess({ iss: tenantIssuer(TENANT), tid: TENANT })))).resolves.toMatchObject({ tokenUse: 'user' });
    await expect(client.verifyAccessToken(await mt.sign(userAccess({ iss: tenantIssuer(OTHER_TENANT), tid: OTHER_TENANT })))).rejects.toThrow(/unexpected "iss"/);
  });

  it("refuses an issuer that isn't the token's own tenant, or is on another host", async () => {
    const client = multi(true);
    await expect(client.verifyAccessToken(await mt.sign(userAccess({ iss: tenantIssuer(TENANT), tid: OTHER_TENANT })))).rejects.toThrow(/unexpected "iss"/);
    await expect(client.verifyAccessToken(await mt.sign(userAccess({ iss: `https://login.microsoftonline.com/${TENANT}/v2.0`, tid: TENANT })))).rejects.toThrow(/unexpected "iss"/);
  });

  it("lets a single-tenant client refuse another tenant's token", async () => {
    const other = `${idp.baseUrl}/${OTHER_TENANT}/v2.0`;
    await expect(client().verifyAccessToken(await idp.sign(userAccess({ iss: other, tid: OTHER_TENANT })))).rejects.toThrow(/unexpected "iss"/);
    expect(acceptsEntraIssuer(other, { tid: OTHER_TENANT }, {})).toBe(false);
  });
});
