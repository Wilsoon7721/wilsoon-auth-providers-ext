import { type AuthenticatedUser, defineProfile, type ProfileContext, type ProfileUserFields, type ProfileUserOf, type ProviderProfile } from '@wilsoon/auth-core';

/** Options for {@link cognito}. All optional. */
export interface CognitoProfileOptions {
  /** Add groups to `roles` (default `true`). */
  groupsAsRoles?: boolean;
  /** The hosted UI domain for logout (default: the authorization endpoint's host). */
  domain?: string;
}

/** The fields `cognito()` adds to a verified user, on top of `roles`. */
export interface CognitoUserFields extends ProfileUserFields {
  /** Group names from `cognito:groups`. */
  groups: string[];
  /** The user pool username. */
  username?: string;
  /** IAM role ARNs from `cognito:roles`. */
  iamRoles: string[];
  /** The IAM role ARN from `cognito:preferred_role`. */
  preferredIamRole?: string;
  /** The federated provider, e.g. `Google`. */
  identityProvider?: string;
}

/** A verified user with the fields `cognito()` adds, as `createAuthClient` returns it. For annotating your own functions. */
export type CognitoUser = AuthenticatedUser & ProfileUserOf<ProviderProfile<'cognito', CognitoExtensions, CognitoUserFields>>;

/** Everything `cognito()` adds under `client.cognito`. */
export interface CognitoExtensions {
  /** The AWS region. */
  readonly region: string;
  /** The user pool ID. */
  readonly userPoolId: string;
  /** Builds a hosted UI `/logout` URL. `logoutUri` must be an allowed sign-out URL. */
  logoutUrl(logoutUri: string): Promise<string>;
}

const asStrings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === 'string' && entry.length > 0) : []);

const asString = (value: unknown): string | undefined => (typeof value === 'string' && value.length > 0 ? value : undefined);

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

const USER_POOL_ID = /^([a-z]{2}(?:-[a-z]+)+-\d+)_[A-Za-z0-9]+$/;

/** Builds a user pool's issuer from its ID. */
export function cognitoIssuer(userPoolId: string): string {
  const match = USER_POOL_ID.exec(userPoolId);
  if (!match) throw new Error(`cognitoIssuer(): "${userPoolId}" is not a user pool ID, which looks like "eu-west-1_AbC123".`);

  return `https://cognito-idp.${match[1]}.amazonaws.com/${userPoolId}`;
}

/** The region and pool ID in a Cognito issuer, if any. */
export function parseCognitoIssuer(issuer: string): { region: string; userPoolId: string; } | undefined {
  const userPoolId = new URL(issuer).pathname.replace(/^\/|\/$/g, '');
  const match = USER_POOL_ID.exec(userPoolId);
  return match ? { region: match[1], userPoolId } : undefined;
}

/** The `apiAudience` for an app client's access tokens. Prefixed so an ID token's `aud` never matches it. */
export function cognitoAudience(clientId: string): string {
  return `cognito:client_id:${clientId}`;
}

/** An access token's audience, built from its `client_id`. */
export function cognitoAccessTokenAudience(claims: Readonly<Record<string, unknown>>): string | undefined {
  const clientId = asString(claims.client_id);
  return claims.token_use === 'access' && clientId ? cognitoAudience(clientId) : undefined;
}

/** Maps Cognito's groups, username and IAM roles onto a user. */
export function mapCognitoUser(claims: Readonly<Record<string, unknown>>, options: CognitoProfileOptions = {}): CognitoUserFields {
  const groups = asStrings(claims['cognito:groups']);
  const identities = Array.isArray(claims.identities) ? claims.identities : [];
  const identity = identities.find(isRecord);

  return {
    roles: options.groupsAsRoles === false ? [] : groups,
    groups,
    username: asString(claims['cognito:username']) ?? asString(claims.username),
    iamRoles: asStrings(claims['cognito:roles']),
    preferredIamRole: asString(claims['cognito:preferred_role']),
    identityProvider: identity ? asString(identity.providerName) : undefined
  };
}

/**
 * The Amazon Cognito profile.
 *
 * ```ts
 * const client = createAuthClient({ issuer: cognitoIssuer("eu-west-1_AbC123"), clientId, apiAudience: cognitoAudience(clientId), profile: cognito() });
 * ```
 */
export function cognito(options: CognitoProfileOptions = {}): ProviderProfile<'cognito', CognitoExtensions, CognitoUserFields> {
  const profile = defineProfile({
    name: 'cognito',
    mapUser: (claims) => mapCognitoUser(claims, options),
    accessTokenAudience: cognitoAccessTokenAudience,
    extend: (ctx: ProfileContext): CognitoExtensions => {
      const issuer = ctx.config.expectedIssuer ?? ctx.config.issuer;
      const pool = parseCognitoIssuer(issuer);
      if (!pool) throw new Error(`cognito(): "${issuer}" is not a Cognito user pool issuer. Build it with cognitoIssuer(userPoolId).`);
      if (ctx.config.apiAudience === ctx.config.clientId)
        throw new Error(`cognito(): \`apiAudience\` is the bare client ID, which an ID token's \`aud\` matches, so ID tokens would pass as access tokens. Use cognitoAudience("${ctx.config.clientId}").`);

      return {
        ...pool,
        logoutUrl: async (logoutUri) => {
          const origin = options.domain ? new URL(options.domain).origin : new URL((await ctx.getEndpoints()).authorization_endpoint).origin;
          const url = new URL('/logout', origin);
          url.searchParams.set('client_id', ctx.config.clientId);
          url.searchParams.set('logout_uri', logoutUri);
          return url.toString();
        }
      };
    }
  });
  return Object.freeze(profile);
}
