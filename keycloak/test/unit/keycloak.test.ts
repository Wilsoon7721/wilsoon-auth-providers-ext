import { createAuthClient, MachineTokenNotAllowedError, MemoryStorage } from '@wilsoon/auth-core';
import { afterAll, beforeAll, describe, expect, expectTypeOf, it } from 'vitest';
import { getClientRoles, getRealmRoles, hasClientRole, hasRealmRole, isKeycloakMachineToken, keycloak, type KeycloakExtensions, keycloakIssuer, type KeycloakProfileOptions, mapKeycloakUser, realmFromIssuer } from '../../src/index';
import { CLIENT_ID, type FakeKeycloak, REALM, serviceAccountClaims, startFakeKeycloak, userAccessClaims } from './fake-keycloak';

let kc: FakeKeycloak;

beforeAll(async () => {
  kc = await startFakeKeycloak();
});

afterAll(async () => {
  await kc.close();
});

const client = (options?: KeycloakProfileOptions) => createAuthClient({ issuer: kc.issuer, clientId: CLIENT_ID, apiAudience: 'api', profile: keycloak(options) }, new MemoryStorage());

describe('keycloakIssuer', () => {
  it('builds the realm issuer and trims trailing slashes', () => {
    expect(keycloakIssuer('https://sso.example.com/', 'acme')).toBe('https://sso.example.com/realms/acme');
    expect(keycloakIssuer('https://legacy.example.com/auth', 'acme')).toBe('https://legacy.example.com/auth/realms/acme');
  });

  it('encodes the realm name and refuses an empty one', () => {
    expect(keycloakIssuer('https://sso.example.com', 'my realm')).toBe('https://sso.example.com/realms/my%20realm');
    expect(() => keycloakIssuer('https://sso.example.com', '')).toThrow(/realm name/);
  });

  it('reads the realm back out of an issuer', () => {
    expect(realmFromIssuer('https://sso.example.com/realms/my%20realm')).toBe('my realm');
    expect(realmFromIssuer('https://sso.example.com/')).toBeUndefined();
  });
});

describe('mapKeycloakUser', () => {
  const claims = userAccessClaims();

  it("puts realm roles and the azp client's roles in roles, without Keycloak's built-in roles", () => {
    expect(mapKeycloakUser(claims).roles).toEqual(['staff', 'editor']);
  });

  it('keeps every role in realmRoles and clientRoles', () => {
    const user = mapKeycloakUser(claims);
    expect(user.realmRoles).toContain('default-roles-acme');
    expect(user.clientRoles).toEqual({ [CLIENT_ID]: ['editor'], 'billing-app': ['invoice-admin'], account: ['manage-account', 'view-profile'] });
    expect(user.username).toBe('alice');
  });

  it('reads the clients named in options instead of azp', () => {
    expect(mapKeycloakUser(claims, { clients: ['billing-app'] }).roles).toEqual(['staff', 'invoice-admin']);
  });

  it('can prefix client roles, drop realm roles, or keep built-in roles', () => {
    expect(mapKeycloakUser(claims, { prefixClientRoles: true }).roles).toEqual(['staff', `${CLIENT_ID}:editor`]);
    expect(mapKeycloakUser(claims, { realmRoles: false }).roles).toEqual(['editor']);
    expect(mapKeycloakUser(claims, { keepBuiltInRoles: true }).roles).toEqual(['default-roles-acme', 'offline_access', 'uma_authorization', 'staff', 'editor']);
  });

  it('reads groups when a group membership mapper adds them', () => {
    expect(mapKeycloakUser({ ...claims, groups: ['/engineering/platform', 42] }).groups).toEqual(['/engineering/platform']);
  });

  it('copes with tokens that carry no role claims at all', () => {
    expect(mapKeycloakUser({ sub: 'x', realm_access: 'nonsense', resource_access: { app: null } })).toEqual({ roles: [], realmRoles: [], clientRoles: {}, groups: [], username: undefined });
  });
});

describe('role helpers', () => {
  it('read raw claims or anything with a claims field', () => {
    const claims = userAccessClaims();
    expect(getRealmRoles(claims)).toContain('staff');
    expect(getClientRoles({ claims }, 'billing-app')).toEqual(['invoice-admin']);
    expect(hasRealmRole({ claims }, 'staff')).toBe(true);
    expect(hasClientRole(claims, 'billing-app', 'invoice-admin')).toBe(true);
    expect(hasClientRole(claims, CLIENT_ID, 'invoice-admin')).toBe(false);
    expect(hasRealmRole(null, 'staff')).toBe(false);
  });
});

describe('isKeycloakMachineToken', () => {
  it('recognises service account tokens by client_id, or the older clientId, matching azp', () => {
    expect(isKeycloakMachineToken(serviceAccountClaims())).toBe(true);
    const { client_id, ...older } = serviceAccountClaims();
    expect(isKeycloakMachineToken({ ...older, clientId: client_id })).toBe(true);
  });

  it('treats user tokens and mismatched claims as users', () => {
    expect(isKeycloakMachineToken(userAccessClaims())).toBe(false);
    expect(isKeycloakMachineToken(serviceAccountClaims('job', { azp: 'other' }))).toBe(false);
    expect(isKeycloakMachineToken({ client_id: '', azp: '' })).toBe(false);
  });
});

describe('through auth-core', () => {
  it('types and exposes client.keycloak', () => {
    const kcClient = client();
    expectTypeOf(kcClient.keycloak).toEqualTypeOf<KeycloakExtensions>();
    expect(kcClient.keycloak.realm).toBe(REALM);
    expect(kcClient.keycloak.accountConsoleUrl()).toBe(`${kc.issuer}/account`);
  });

  it('refuses an issuer that is not a Keycloak realm', () => {
    expect(() => createAuthClient({ issuer: 'https://id.example.com', clientId: CLIENT_ID, profile: keycloak() }, new MemoryStorage())).toThrow(/not a Keycloak realm issuer/);
  });

  it('maps roles onto a verified access token', async () => {
    const claims = await client().verifyAccessToken(await kc.sign(userAccessClaims()));
    expect(claims.tokenUse).toBe('user');
    expect(claims.roles).toEqual(['staff', 'editor']);
  });

  it('maps roles and Keycloak fields onto a verified ID token', async () => {
    const idToken = await kc.sign({ ...userAccessClaims(), aud: CLIENT_ID, typ: 'ID', nonce: 'n' });
    const user = await client().verifyIdToken(idToken);
    expect(user.roles).toEqual(['staff', 'editor']);
    expect(user).toMatchObject({ realmRoles: expect.arrayContaining(['staff']), username: 'alice', email: 'alice@example.com' });
  });

  it('refuses a service account token on a user endpoint, and classifies it when machines are allowed', async () => {
    const token = await kc.sign(serviceAccountClaims());
    await expect(client().verifyAccessToken(token)).rejects.toBeInstanceOf(MachineTokenNotAllowedError);
    const claims = await client().verifyAccessToken(token, { allowMachineTokens: true });
    expect(claims.tokenUse).toBe('client');
    expect(hasRealmRole(claims, 'reports-reader')).toBe(true);
  });

  it("lets the config's rolesClaim win over the profile", async () => {
    const custom = createAuthClient({ issuer: kc.issuer, clientId: CLIENT_ID, apiAudience: 'api', rolesClaim: 'resource_access.billing-app.roles', profile: keycloak() }, new MemoryStorage());
    const claims = await custom.verifyAccessToken(await kc.sign(userAccessClaims()));
    expect(claims.roles).toEqual(['invoice-admin']);
  });
});
