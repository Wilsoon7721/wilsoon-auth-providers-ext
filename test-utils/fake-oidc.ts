import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';

/** Options for the fake provider. */
export interface FakeOidcOptions {
  /** The issuer's path, e.g. `/oauth2/default`. */
  issuerPath?: string;
  /** Appended to the issuer, e.g. `"/"` for Auth0. */
  issuerSuffix?: string;
  /** Discovery overrides; `undefined` drops a field. */
  discovery?: (issuer: string) => Record<string, unknown>;
}

/** A fake OIDC provider. */
export interface FakeOidc {
  baseUrl: string;
  /** The advertised issuer. */
  issuer: string;
  /** Signs claims, filling in `iss`, `iat` and `exp`. */
  sign(claims: Record<string, unknown>): Promise<string>;
  close(): Promise<void>;
}

export async function startFakeOidc(options: FakeOidcOptions = {}): Promise<FakeOidc> {
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  const jwk = { ...(await exportJWK(publicKey)), kid: 'fake-kid', alg: 'RS256', use: 'sig' };
  const issuerPath = options.issuerPath ?? '';

  let issuer = '';
  const server = createServer((request, response) => {
    const path = request.url ?? '';
    const send = (body: unknown) => {
      response.setHeader('content-type', 'application/json');
      response.end(JSON.stringify(body));
    };
    if (path === `${issuerPath}/.well-known/openid-configuration`) {
      const base = issuer.replace(/\/+$/, '');
      return send(JSON.parse(JSON.stringify({
        issuer,
        authorization_endpoint: `${base}/authorize`,
        token_endpoint: `${base}/token`,
        userinfo_endpoint: `${base}/userinfo`,
        jwks_uri: `${base}/keys`,
        ...options.discovery?.(issuer)
      })));
    }
    if (path === `${issuerPath}/keys`) return send({ keys: [jwk] });

    response.statusCode = 404;
    response.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  issuer = `${baseUrl}${issuerPath}${options.issuerSuffix ?? ''}`;

  return {
    baseUrl,
    issuer,
    sign: (claims) => {
      const now = Math.floor(Date.now() / 1000);
      return new SignJWT({ iss: issuer, iat: now, exp: now + 300, ...claims }).setProtectedHeader({ alg: 'RS256', kid: 'fake-kid', typ: 'JWT' }).sign(privateKey);
    },
    close: () => new Promise((resolve) => server.close(() => resolve()))
  };
}
