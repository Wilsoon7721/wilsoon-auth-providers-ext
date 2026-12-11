import { type AuthenticatedUser, defineProfile, type ProfileContext, type ProfileUserFields, type ProfileUserOf, type ProviderProfile } from '@wilsoon/auth-core';

/** Realm roles Keycloak grants every user. `default-roles-<realm>` is matched separately. */
export const KEYCLOAK_BUILT_IN_ROLES: readonly string[] = Object.freeze(['offline_access', 'uma_authorization']);

/** Options for {@link keycloak}. All optional. */
export interface KeycloakProfileOptions {
  /** Clients whose roles go in `roles` (default: the token's `azp`). */
  clients?: readonly string[];
  /** Add realm roles to `roles` (default `true`). */
  realmRoles?: boolean;
  /** Keep built-in realm roles in `roles` (default `false`). */
  keepBuiltInRoles?: boolean;
  /** Prefix client roles as `<client>:<role>` so they can't pass for realm roles (default `false`). */
  prefixClientRoles?: boolean;
}

/** The fields `keycloak()` adds to a verified user, on top of `roles`. */
export interface KeycloakUserFields extends ProfileUserFields {
  /** All realm roles, built-ins included. */
  realmRoles: string[];
  /** Client roles from `resource_access`, keyed by client ID. */
  clientRoles: Record<string, string[]>;
  /** Group paths, when the realm has a group membership mapper. */
  groups: string[];
  /** The `preferred_username` claim. */
  username?: string;
}

/** A verified user with the fields `keycloak()` adds, as `createAuthClient` returns it. For annotating your own functions. */
export type KeycloakUser = AuthenticatedUser & ProfileUserOf<ProviderProfile<'keycloak', KeycloakExtensions, KeycloakUserFields>>;

/** Everything `keycloak()` adds under `client.keycloak`. */
export interface KeycloakExtensions {
  /** The realm name. */
  readonly realm: string;
  /** The realm's account console URL. */
  accountConsoleUrl(): string;
}

/** Anything that carries verified claims, such as an `AuthenticatedUser` or `AccessTokenClaims`. */
export interface ClaimsCarrier {
  claims: Readonly<Record<string, unknown>>;
}

const asStrings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === 'string' && entry.length > 0) : []);

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

const claimsOf = (subject: ClaimsCarrier | Readonly<Record<string, unknown>> | null | undefined): Readonly<Record<string, unknown>> => {
  if (!subject) return {};

  return isRecord((subject as ClaimsCarrier).claims) ? (subject as ClaimsCarrier).claims : (subject as Readonly<Record<string, unknown>>);
};

const isBuiltInRole = (role: string): boolean => KEYCLOAK_BUILT_IN_ROLES.includes(role) || role.startsWith('default-roles-');

/** Builds `<baseUrl>/realms/<realm>`. For Keycloak 16 and older, include `/auth` in `baseUrl`. */
export function keycloakIssuer(baseUrl: string, realm: string): string {
  if (!realm) throw new Error('keycloakIssuer(): a realm name is required.');

  return `${baseUrl.replace(/\/+$/, '')}/realms/${encodeURIComponent(realm)}`;
}

/** The realm name in a Keycloak issuer, if any. */
export function realmFromIssuer(issuer: string): string | undefined {
  const match = /\/realms\/([^/]+)\/?$/.exec(new URL(issuer).pathname);
  return match ? decodeURIComponent(match[1]) : undefined;
}

/** The token's realm roles, built-ins included. */
export function getRealmRoles(subject: ClaimsCarrier | Readonly<Record<string, unknown>> | null | undefined): string[] {
  const access = claimsOf(subject).realm_access;
  return isRecord(access) ? asStrings(access.roles) : [];
}

/** The token's roles for one client. */
export function getClientRoles(subject: ClaimsCarrier | Readonly<Record<string, unknown>> | null | undefined, clientId: string): string[] {
  const access = claimsOf(subject).resource_access;
  const entry = isRecord(access) ? access[clientId] : undefined;
  return isRecord(entry) ? asStrings(entry.roles) : [];
}

/** Whether the token has the realm role, read from the raw claims. */
export function hasRealmRole(subject: ClaimsCarrier | Readonly<Record<string, unknown>> | null | undefined, role: string): boolean {
  return getRealmRoles(subject).includes(role);
}

/** Whether the token has the client's role. */
export function hasClientRole(subject: ClaimsCarrier | Readonly<Record<string, unknown>> | null | undefined, clientId: string, role: string): boolean {
  return getClientRoles(subject, clientId).includes(role);
}

/** Whether this is a service account token: its `client_id` (`clientId` in older releases) equals `azp`. */
export function isKeycloakMachineToken(claims: Readonly<Record<string, unknown>>): boolean {
  const clientId = claims.client_id ?? claims.clientId;
  return typeof clientId === 'string' && clientId.length > 0 && clientId === claims.azp;
}

/** Maps Keycloak's roles and groups onto a user. */
export function mapKeycloakUser(claims: Readonly<Record<string, unknown>>, options: KeycloakProfileOptions = {}): KeycloakUserFields {
  const realmRoles = getRealmRoles(claims);
  const access = claims.resource_access;
  const clientRoles: Record<string, string[]> = {};
  if (isRecord(access)) {
    for (const [client, entry] of Object.entries(access)) {
      if (isRecord(entry)) clientRoles[client] = asStrings(entry.roles);
    }
  }

  const roles = new Set<string>();
  if (options.realmRoles !== false) {
    for (const role of realmRoles) if (options.keepBuiltInRoles || !isBuiltInRole(role)) roles.add(role);
  }

  const azp = typeof claims.azp === 'string' ? claims.azp : undefined;
  for (const client of options.clients ?? (azp ? [azp] : [])) {
    for (const role of clientRoles[client] ?? []) roles.add(options.prefixClientRoles ? `${client}:${role}` : role);
  }

  return {
    roles: [...roles],
    realmRoles,
    clientRoles,
    groups: asStrings(claims.groups),
    username: typeof claims.preferred_username === 'string' ? claims.preferred_username : undefined
  };
}

/**
 * The Keycloak profile.
 *
 * ```ts
 * const client = createAuthClient({ issuer: keycloakIssuer("https://sso.example.com", "acme"), clientId, profile: keycloak() });
 * ```
 */
export function keycloak(options: KeycloakProfileOptions = {}): ProviderProfile<'keycloak', KeycloakExtensions, KeycloakUserFields> {
  const profile = defineProfile({
    name: 'keycloak',
    mapUser: (claims) => mapKeycloakUser(claims, options),
    isMachineToken: isKeycloakMachineToken,
    extend: (ctx: ProfileContext): KeycloakExtensions => {
      const issuer = ctx.config.expectedIssuer ?? ctx.config.issuer;
      const realm = realmFromIssuer(issuer);
      if (!realm) throw new Error(`keycloak(): "${issuer}" is not a Keycloak realm issuer. Build it with keycloakIssuer(baseUrl, realm).`);

      return {
        realm,
        accountConsoleUrl: () => `${issuer.replace(/\/+$/, '')}/account`
      };
    }
  });
  return Object.freeze(profile);
}
