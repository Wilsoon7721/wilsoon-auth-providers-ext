import { type AuthenticatedUser, defineProfile, type ProfileContext, type ProfileUserFields, type ProfileUserOf, type ProviderProfile } from '@wilsoon/auth-core';

/** The public cloud's sign-in host. Sovereign clouds have their own. */
export const ENTRA_AUTHORITY = 'https://login.microsoftonline.com';

const MULTI_TENANT_ALIASES = new Set(['common', 'organizations', 'consumers']);

const TENANT_PLACEHOLDER = '{tenantid}';

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Options for {@link entra}. All optional. */
export interface EntraProfileOptions {
  /** Add directory role IDs from `wids` to `roles` (default `false`). */
  directoryRoles?: boolean;
  /** Accept other tenants with an alias issuer: `true` for any, or `{ tenants }` for a list. */
  multiTenant?: boolean | { tenants: readonly string[]; };
  /** The sign-in host for multi-tenant issuers (default {@link ENTRA_AUTHORITY}). */
  authority?: string;
}

/** The fields `entra()` adds to a verified user, on top of `roles`. */
export interface EntraUserFields extends ProfileUserFields {
  /** The object ID (`oid`), stable across apps, unlike `sub`. */
  objectId?: string;
  /** The user's tenant (`tid`). */
  tenantId?: string;
  /** Group IDs or names. Empty on overage. */
  groups: string[];
  /** Whether `groups` was too long for the token and must come from Graph. */
  groupsOverage: boolean;
  /** Directory role IDs from `wids`. */
  directoryRoleIds: string[];
  /** `preferred_username`. Unverified, so never authorize on it. */
  username?: string;
}

/** A verified user with the fields `entra()` adds, as `createAuthClient` returns it. For annotating your own functions. */
export type EntraUser = AuthenticatedUser & ProfileUserOf<ProviderProfile<'entra', EntraExtensions, EntraUserFields>>;

/** Everything `entra()` adds under `client.entra`. */
export interface EntraExtensions {
  /** The issuer's tenant ID, or `null` when multi-tenant. */
  readonly tenantId: string | null;
  /** Whether other tenants are accepted. */
  readonly multiTenant: boolean;
}

/** Anything that carries verified claims, such as an `AuthenticatedUser` or `AccessTokenClaims`. */
export interface ClaimsCarrier {
  claims: Readonly<Record<string, unknown>>;
}

type ClaimsSource = ClaimsCarrier | Readonly<Record<string, unknown>> | null | undefined;

const asStrings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === 'string' && entry.length > 0) : []);

const asString = (value: unknown): string | undefined => (typeof value === 'string' && value.length > 0 ? value : undefined);

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

const claimsOf = (subject: ClaimsSource): Readonly<Record<string, unknown>> => {
  if (!subject) return {};

  return isRecord((subject as ClaimsCarrier).claims) ? (subject as ClaimsCarrier).claims : (subject as Readonly<Record<string, unknown>>);
};

/** Builds a v2.0 issuer from a tenant ID or alias. An alias also needs `entra({ multiTenant })`. */
export function entraIssuer(tenant: string, authority: string = ENTRA_AUTHORITY): string {
  const normalized = tenant.toLowerCase();
  if (!MULTI_TENANT_ALIASES.has(normalized) && !GUID.test(tenant)) throw new Error(`entraIssuer(): "${tenant}" is not a tenant ID. Use the directory (tenant) ID GUID, because a domain name gives an issuer that does not match the tokens.`);

  return `${authority.replace(/\/+$/, '')}/${normalized}/v2.0`;
}

/** The tenant ID in a v2.0 issuer, if any. */
export function tenantFromIssuer(issuer: string): string | undefined {
  const match = /^\/([^/]+)\/v2\.0\/?$/.exec(new URL(issuer).pathname);
  return match && GUID.test(match[1]) ? match[1].toLowerCase() : undefined;
}

/** Whether the token's groups overflowed and must be read from Graph. */
export function hasGroupsOverage(subject: ClaimsSource): boolean {
  const claims = claimsOf(subject);
  const names = claims._claim_names;
  return claims.hasgroups === true || claims.hasgroups === 'true' || (isRecord(names) && 'groups' in names);
}

/** Whether this is an app-only token: `idtyp` if present, else no `scp` and `sub` equal to `oid`. */
export function isEntraMachineToken(claims: Readonly<Record<string, unknown>>): boolean {
  if (claims.idtyp === 'app') return true;
  if (claims.idtyp === 'user') return false;

  const oid = asString(claims.oid);
  return claims.scp === undefined && oid !== undefined && oid === claims.sub;
}

/** The token's client: `azp` (v2.0) or `appid` (v1.0). */
export function entraClientId(claims: Readonly<Record<string, unknown>>): string | undefined {
  return asString(claims.azp) ?? asString(claims.appid);
}

/** Whether a multi-tenant app accepts the issuer. With claims, `iss` must be the issuer of an allowed `tid`. */
export function acceptsEntraIssuer(issuer: string, claims: Readonly<Record<string, unknown>> | undefined, options: EntraProfileOptions): boolean {
  if (!options.multiTenant) return false;

  const authority = (options.authority ?? ENTRA_AUTHORITY).replace(/\/+$/, '');
  if (!claims) return issuer === `${authority}/${TENANT_PLACEHOLDER}/v2.0`;

  const tid = asString(claims.tid)?.toLowerCase();
  if (!tid || !GUID.test(tid) || issuer !== `${authority}/${tid}/v2.0`) return false;

  return options.multiTenant === true || options.multiTenant.tenants.some((allowed) => allowed.toLowerCase() === tid);
}

/** Maps Entra ID's roles, groups and IDs onto a user. */
export function mapEntraUser(claims: Readonly<Record<string, unknown>>, options: EntraProfileOptions = {}): EntraUserFields {
  const directoryRoleIds = asStrings(claims.wids);
  const groupsOverage = hasGroupsOverage(claims);

  return {
    roles: [...new Set([...asStrings(claims.roles), ...(options.directoryRoles ? directoryRoleIds : [])])],
    objectId: asString(claims.oid),
    tenantId: asString(claims.tid),
    groups: groupsOverage ? [] : asStrings(claims.groups),
    groupsOverage,
    directoryRoleIds,
    username: asString(claims.preferred_username)
  };
}

/**
 * The Microsoft Entra ID profile.
 *
 * ```ts
 * const client = createAuthClient({ issuer: entraIssuer(tenantId), clientId, apiAudience: apiClientId, profile: entra() });
 * ```
 */
export function entra(options: EntraProfileOptions = {}): ProviderProfile<'entra', EntraExtensions, EntraUserFields> {
  const profile = defineProfile({
    name: 'entra',
    mapUser: (claims) => mapEntraUser(claims, options),
    isMachineToken: isEntraMachineToken,
    clientIdOf: entraClientId,
    acceptIssuer: (issuer, claims) => acceptsEntraIssuer(issuer, claims, options),
    extend: (ctx: ProfileContext): EntraExtensions => {
      const issuer = ctx.config.expectedIssuer ?? ctx.config.issuer;
      const tenantId = tenantFromIssuer(issuer);
      const alias = /^\/([^/]+)\/v2\.0\/?$/.exec(new URL(issuer).pathname)?.[1]?.toLowerCase();
      const multiTenant = Boolean(options.multiTenant);

      if (tenantId && multiTenant) throw new Error(`entra(): "${issuer}" is a single tenant's issuer, so \`multiTenant\` would let other tenants' tokens in. Use entraIssuer("organizations") for a multi-tenant app.`);
      if (!tenantId && !(alias && MULTI_TENANT_ALIASES.has(alias))) throw new Error(`entra(): "${issuer}" is not a v2.0 issuer. Build it with entraIssuer(tenantId).`);
      if (!tenantId && !multiTenant) throw new Error(`entra(): "${issuer}" signs users in from many tenants. Pass entra({ multiTenant: { tenants } }) to say which to accept, or entraIssuer(tenantId) for one.`);

      return { tenantId: tenantId ?? null, multiTenant };
    }
  });
  return Object.freeze(profile);
}
