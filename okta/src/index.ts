import { type AuthenticatedUser, defineProfile, type ProfileContext, type ProfileUserFields, type ProfileUserOf, type ProviderProfile } from '@wilsoon/auth-core';

/** Options for {@link okta}. All optional. */
export interface OktaProfileOptions {
  /** Add groups to `roles` (default `true`). */
  groupsAsRoles?: boolean;
  /** Groups kept out of `roles` (default `["Everyone"]`). */
  ignoreGroups?: readonly string[];
}

/** The fields `okta()` adds to a verified user, on top of `roles`. */
export interface OktaUserFields extends ProfileUserFields {
  /** The Okta user ID (`00u…`). */
  userId?: string;
  /** Group names, when the authorization server has a groups claim. */
  groups: string[];
  /** The Okta login. */
  username?: string;
}

/** A verified user with the fields `okta()` adds, as `createAuthClient` returns it. For annotating your own functions. */
export type OktaUser = AuthenticatedUser & ProfileUserOf<ProviderProfile<'okta', OktaExtensions, OktaUserFields>>;

/** Everything `okta()` adds under `client.okta`. */
export interface OktaExtensions {
  /** The Okta org URL, e.g. `https://acme.okta.com`. */
  readonly orgUrl: string;
  /** The authorization server ID, or `null` for the org server. */
  readonly authorizationServerId: string | null;
}

const asStrings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === 'string' && entry.length > 0) : []);

const asString = (value: unknown): string | undefined => (typeof value === 'string' && value.length > 0 ? value : undefined);

/** Builds `https://<domain>/oauth2/<id>`, or the org server's `https://<domain>` for `null`. Only custom servers issue access tokens your API can verify. */
export function oktaIssuer(domain: string, authorizationServerId: string | null = 'default'): string {
  const origin = new URL(/^https?:\/\//.test(domain) ? domain : `https://${domain}`).origin;
  return authorizationServerId === null ? origin : `${origin}/oauth2/${encodeURIComponent(authorizationServerId)}`;
}

/** Splits an Okta issuer into org URL and authorization server ID. */
export function parseOktaIssuer(issuer: string): { orgUrl: string; authorizationServerId: string | null; } {
  const url = new URL(issuer);
  const match = /^\/oauth2\/([^/]+)\/?$/.exec(url.pathname);
  return { orgUrl: url.origin, authorizationServerId: match ? decodeURIComponent(match[1]) : null };
}

/** The token's client (`cid`). */
export function oktaClientId(claims: Readonly<Record<string, unknown>>): string | undefined {
  return asString(claims.cid);
}

/** An access token's user (`uid`), since its `sub` is the login. */
export function oktaUserId(claims: Readonly<Record<string, unknown>>): string | undefined {
  return asString(claims.uid);
}

/** Whether this is a service app token: `sub` is `cid` and there is no `uid`. */
export function isOktaMachineToken(claims: Readonly<Record<string, unknown>>): boolean {
  const cid = asString(claims.cid);
  return cid !== undefined && claims.sub === cid && claims.uid === undefined;
}

/** Maps Okta's groups and user ID onto a user. */
export function mapOktaUser(claims: Readonly<Record<string, unknown>>, options: OktaProfileOptions = {}): OktaUserFields {
  const groups = asStrings(claims.groups);
  const ignored = new Set(options.ignoreGroups ?? ['Everyone']);
  // Access tokens carry the ID in `uid`; ID tokens in `sub`.
  const userId = asString(claims.uid) ?? (claims.cid === undefined ? asString(claims.sub) : undefined);

  return {
    roles: options.groupsAsRoles === false ? [] : groups.filter((group) => !ignored.has(group)),
    userId,
    groups,
    username: asString(claims.preferred_username)
  };
}

/**
 * The Okta profile.
 *
 * ```ts
 * const client = createAuthClient({ issuer: oktaIssuer("acme.okta.com"), clientId, apiAudience: "api://default", profile: okta() });
 * ```
 */
export function okta(options: OktaProfileOptions = {}): ProviderProfile<'okta', OktaExtensions, OktaUserFields> {
  const profile = defineProfile({
    name: 'okta',
    mapUser: (claims) => mapOktaUser(claims, options),
    isMachineToken: isOktaMachineToken,
    clientIdOf: oktaClientId,
    userIdOf: oktaUserId,
    extend: (ctx: ProfileContext): OktaExtensions => {
      const parsed = parseOktaIssuer(ctx.config.expectedIssuer ?? ctx.config.issuer);
      if (parsed.authorizationServerId === null)
        ctx.warnOnce('okta-org-authorization-server', "okta(): this is Okta's org authorization server, whose access tokens are only for Okta's own APIs. Use a custom authorization server, such as oktaIssuer(domain), to verify access tokens.");

      return parsed;
    }
  });
  return Object.freeze(profile);
}
