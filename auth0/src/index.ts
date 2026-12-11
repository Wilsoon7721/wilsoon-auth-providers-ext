import { type AuthenticatedUser, defineProfile, type ProfileContext, type ProfileUserFields, type ProfileUserOf, type ProviderProfile } from '@wilsoon/auth-core';

/** Options for {@link auth0}. All optional. */
export interface Auth0ProfileOptions {
  /** The namespaced claim an Action writes roles to, e.g. `https://example.com/roles`. Read as-is, not as a dot path. */
  rolesClaim?: string;
}

/** The fields `auth0()` adds to a verified user. */
export interface Auth0UserFields extends ProfileUserFields {
  /** The Organization ID (`org_id`). */
  organizationId?: string;
  /** The Organization name (`org_name`). */
  organizationName?: string;
  /** The connection type from the `sub` prefix, e.g. `google-oauth2`. */
  identityProvider?: string;
}

/** Options for {@link Auth0Extensions.logoutUrl}. */
export interface Auth0LogoutOptions {
  /** Also sign out of the upstream identity provider. */
  federated?: boolean;
}

/** A verified user with the fields `auth0()` adds, as `createAuthClient` returns it. For annotating your own functions. */
export type Auth0User = AuthenticatedUser & ProfileUserOf<ProviderProfile<'auth0', Auth0Extensions, Auth0UserFields>>;

/** Everything `auth0()` adds under `client.auth0`. */
export interface Auth0Extensions {
  /** The tenant's domain. */
  readonly domain: string;
  /** Authorize params that request a JWT access token for `apiAudience`. Pass as `extraParams`. */
  authorizeParams(options?: { organization?: string; }): Record<string, string>;
  /** Builds a `/v2/logout` URL. */
  logoutUrl(returnTo: string, options?: Auth0LogoutOptions): string;
}

const asStrings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === 'string' && entry.length > 0) : []);

const asString = (value: unknown): string | undefined => (typeof value === 'string' && value.length > 0 ? value : undefined);

/** Builds `https://<domain>/`. */
export function auth0Issuer(domain: string): string {
  return `${new URL(/^https?:\/\//.test(domain) ? domain : `https://${domain}`).origin}/`;
}

/** Whether this is an M2M token: `gty` or a `sub` of `<azp>@clients`. */
export function isAuth0MachineToken(claims: Readonly<Record<string, unknown>>): boolean {
  if (claims.gty === 'client-credentials') return true;

  const sub = asString(claims.sub);
  return sub !== undefined && sub.endsWith('@clients') && sub.slice(0, -'@clients'.length) === claims.azp;
}

/** Maps Auth0's permissions, roles and Organization onto a user. */
export function mapAuth0User(claims: Readonly<Record<string, unknown>>, options: Auth0ProfileOptions = {}): Auth0UserFields {
  const sub = asString(claims.sub);
  const separator = sub?.indexOf('|') ?? -1;

  return {
    roles: options.rolesClaim ? asStrings(claims[options.rolesClaim]) : [],
    permissions: asStrings(claims.permissions),
    organizationId: asString(claims.org_id),
    organizationName: asString(claims.org_name),
    identityProvider: sub && separator > 0 ? sub.slice(0, separator) : undefined
  };
}

/**
 * The Auth0 profile.
 *
 * ```ts
 * const client = createAuthClient({ issuer: auth0Issuer("acme.us.auth0.com"), clientId, apiAudience: "https://api.example.com", profile: auth0() });
 * ```
 */
export function auth0(options: Auth0ProfileOptions = {}): ProviderProfile<'auth0', Auth0Extensions, Auth0UserFields> {
  const profile = defineProfile({
    name: 'auth0',
    mapUser: (claims) => mapAuth0User(claims, options),
    isMachineToken: isAuth0MachineToken,
    extend: (ctx: ProfileContext): Auth0Extensions => {
      const origin = new URL(ctx.config.expectedIssuer ?? ctx.config.issuer).origin;

      return {
        domain: new URL(origin).host,
        authorizeParams: (authorize = {}) => {
          const params: Record<string, string> = {};
          if (ctx.config.apiAudience) params.audience = ctx.config.apiAudience;
          else ctx.warnOnce('auth0-no-audience', 'auth0(): no `apiAudience` is set, so Auth0 will issue an opaque access token that cannot be verified.');
          if (authorize.organization) params.organization = authorize.organization;

          return params;
        },
        logoutUrl: (returnTo, logout = {}) => {
          const url = new URL('/v2/logout', origin);
          url.searchParams.set('client_id', ctx.config.clientId);
          url.searchParams.set('returnTo', returnTo);
          if (logout.federated) url.searchParams.set('federated', '');

          return url.toString();
        }
      };
    }
  });
  return Object.freeze(profile);
}
