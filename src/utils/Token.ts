// All of the cool JWT stuffs
import {
  importX509,
  importPKCS8,
  SignJWT,
  jwtVerify,
  exportJWK,
  calculateJwkThumbprint,
  type KeyObject,
} from 'jose';
// We need this to read the JWT public and private keypair
import { readFile } from 'node:fs/promises';
// We need this to see if the keypair files exist
import { existsSync } from 'node:fs';
// Those Constants that are constant that we need
import {
  TOKEN_ALGORITHM,
  LONG_LIVED_SESSION_EXPIRY,
  SHORT_LIVED_SESSION_EXPIRY,
  TOKEN_TYPE,
  EMAIL_VERIFICATION_TOKEN_EXPIRY,
  SECOND_FACTOR_INTERMEDIATE_TOKEN_EXPIRY,
  PASSWORD_RESET_TOKEN_EXPIRY,
} from './Constants.js';
import logger from './LogMachine.js';
import { Request } from 'express';
import { randomUUID } from 'node:crypto';

export enum TokenPurpose {
  SESSION,
  EMAIL_VERIFICATION,
  TOTP_INTERMEDIATE,
  WEBAUTHN_INTERMEDIATE,
  REVERIFY_IDENTITY,
  PASSWORD_RESET,
}

// This is the structure of the token
export declare interface TokenStructure<T = Record<string, string>> {
  header: {
    alg: typeof TOKEN_ALGORITHM;
    typ: 'JWT';
  };
  payload: {
    sub: string;
    iat: number;
    exp: number;
    iss: string;
    jti: string;
    purpose: string;
  } & T;
}

export declare interface TokenGenerationResult<T = Record<string, string>> {
  token: string;
  data: TokenStructure<T>;
}

// After we import the keys, store them to reduce disk activity
let pubKey: KeyObject,
  privKey: KeyObject,
  kid: Awaited<ReturnType<typeof calculateJwkThumbprint>>;

function generateBaseToken(
  data: Record<string, string> = {},
  purpose: TokenPurpose,
): SignJWT {
  return new SignJWT({ ...data, purpose: TokenPurpose[purpose] })
    .setProtectedHeader({ alg: TOKEN_ALGORITHM, typ: TOKEN_TYPE, kid })
    .setIssuedAt()
    .setIssuer(
      process.env.TOKEN_ISSUERS.split(',')
        .map((x) => x.trim())
        .filter(Boolean)[0],
    );
}

async function blessToken<T = Record<string, string>>(
  token: SignJWT,
): Promise<TokenGenerationResult<T>> {
  const signedToken = await token.sign(privKey);
  return { token: signedToken, data: extractToken(signedToken) };
}

// Import the certificates from disk
export async function importCertificates() {
  // Do not re-import certificates if we already have them
  if (pubKey && privKey) {
    logger.debug('Certificates already imported, skipping re-import.');
    return;
  }
  // Check if the certificates exist
  if (!existsSync('./certs/jwt.crt') || !existsSync('./certs/jwt.pem')) {
    throw new Error(
      'Certificates not found. Please run "npm run generate-certificates" or run "gencerts.sh" in the root directory of the project.',
    );
  }
  try {
    pubKey = await importX509(
      await readFile('./certs/jwt.crt', 'utf8'),
      'ES256',
    );

    privKey = await importPKCS8(
      await readFile('./certs/jwt.pem', 'utf8'),
      'ES256',
    );
    kid = await calculateJwkThumbprint(await exportJWK(pubKey));
  } catch (e) {
    throw new Error('Failed to import certificates: ' + e);
  }
  return;
}

// Generate a session token for the provided user.
export async function generateSessionToken(
  subject: string,
  jti: string,
  longLived: boolean = false,
): Promise<TokenGenerationResult> {
  // Import certificates if they aren't already imported.
  await importCertificates();
  // Generate the token.
  let token = generateBaseToken({}, TokenPurpose.SESSION)
    .setSubject(subject)
    .setJti(jti)
    .setExpirationTime(
      longLived ? LONG_LIVED_SESSION_EXPIRY : SHORT_LIVED_SESSION_EXPIRY,
    );
  return await blessToken(token);
}

// Generate an email verification token for the provided email.
export async function generateEmailVerificationToken(
  userID: string,
  email: string,
): Promise<TokenGenerationResult> {
  // Import certificates if they aren't already imported.
  await importCertificates();
  // Generate the token.
  let token = generateBaseToken({}, TokenPurpose.EMAIL_VERIFICATION)
    .setJti(email)
    .setSubject(userID)
    .setExpirationTime(EMAIL_VERIFICATION_TOKEN_EXPIRY);

  return await blessToken(token);
}

// Generate a TOTP generation confirmation token for the provided user and TOTP secret.
export async function generateTOTPGenerationConfirmationToken(
  subject: string,
  secret: string,
): Promise<TokenGenerationResult<{ secret: string }>> {
  // Import certificates if they aren't already imported.
  await importCertificates();
  // Generate the token.
  let token = generateBaseToken({ secret }, TokenPurpose.TOTP_INTERMEDIATE)
    .setJti(randomUUID())
    .setSubject(subject)
    .setExpirationTime(SECOND_FACTOR_INTERMEDIATE_TOKEN_EXPIRY);
  return await blessToken(token);
}

// Generate a WebAuthn generation confirmation token for the provided user and WebAuthn registration challenge.
export async function generateWebAuthnGenerationConfirmationToken(
  subject: string,
  challenge: string,
): Promise<TokenGenerationResult<{ challenge: string }>> {
  // Import certificates if they aren't already imported.
  await importCertificates();
  // Generate the token.
  let token = generateBaseToken(
    { challenge },
    TokenPurpose.WEBAUTHN_INTERMEDIATE,
  )
    .setJti(randomUUID())
    .setSubject(subject)
    .setExpirationTime(SECOND_FACTOR_INTERMEDIATE_TOKEN_EXPIRY);
  return await blessToken(token);
}

// Generate a 2FA intermediate token for the provided user.
// We put the challenge in the token so that we can verify it later
// if they decide to use WebAuthn.
export async function generateSecondFactorIntermediateToken(
  subject: string,
  challenge?: string, // Optional challenge for WebAuthn
): Promise<TokenGenerationResult> {
  // Import certificates if they aren't already imported.
  await importCertificates();
  // Generate the token.
  let token = generateBaseToken(
    challenge ? { challenge } : {},
    TokenPurpose.REVERIFY_IDENTITY,
  )
    .setJti(randomUUID())
    .setSubject(subject)
    .setExpirationTime(SECOND_FACTOR_INTERMEDIATE_TOKEN_EXPIRY);
  return await blessToken(token);
}

// Generate a password reset token for the provided user.
export async function generatePasswordResetToken(
  subject: string,
): Promise<TokenGenerationResult<{ secret: string }>> {
  // Import certificates if they aren't already imported.
  await importCertificates();
  // Generate the token.
  let token = generateBaseToken({}, TokenPurpose.PASSWORD_RESET)
    .setJti(randomUUID())
    .setSubject(subject)
    .setExpirationTime(PASSWORD_RESET_TOKEN_EXPIRY);
  return await blessToken(token);
}

export async function validateToken(
  token: string,
  purpose: TokenPurpose,
): Promise<TokenStructure | Error> {
  await importCertificates();
  try {
    const { protectedHeader, payload }: any = await jwtVerify(token, pubKey, {
      algorithms: [TOKEN_ALGORITHM],
      typ: TOKEN_TYPE,
      requiredClaims: ['iss', 'sub', 'exp', 'iss', 'jti', 'purpose'],
    });

    if (payload.purpose !== TokenPurpose[purpose])
      throw new Error('Token purpose does not match the expected purpose.');
    if (
      typeof payload.sub !== 'string' ||
      !payload.sub ||
      typeof payload.jti !== 'string' ||
      !payload.jti ||
      typeof payload.iat !== 'number' ||
      !Number.isSafeInteger(payload.iat) ||
      typeof payload.exp !== 'number' ||
      !Number.isSafeInteger(payload.exp) ||
      payload.exp <= payload.iat ||
      payload.iat > Math.floor(Date.now() / 1000) ||
      process.env.TOKEN_ISSUERS.split(',')
        .map((x) => x.trim())
        .filter(Boolean)
        .indexOf(payload.iss) === -1
    )
      throw new Error('Token payload is invalid.');
    return { payload: payload as any, header: protectedHeader as any };
  } catch (error) {
    return error as Error;
  }
}

export function extractToken<T = Record<string, string>>(
  token: string,
): TokenStructure<T> {
  let t = token
    .split('.')
    .filter((_, i) => i !== 2)
    .map((p) => JSON.parse(Buffer.from(p, 'base64').toString('utf8')));
  return { header: t[0], payload: t[1] };
}

// A function that constructs a pretty user readable name for a session
// The name is based on the device that the user is using.
// Example: "Chrome on Windows 10 Desktop"
export function nameSession(req: Request): string {
  if (!req.useragent) return req.headers['user-agent'] ?? 'Unknown User Agent';
  // If req.useragent.os and req.useragent.device are empty objects, fallback to the user agent string
  if (
    Object.keys(req.useragent.os).length === 0 &&
    req.useragent.device === undefined
  )
    return req.headers['user-agent'] ?? 'Unknown User Agent';
  let name = '';
  // If only req.useragent.client is empty, call it an "Unknown Browser"
  if (Object.keys(req.useragent.client).length === 0) name += 'Unknown Browser';
  else {
    // Use the name of the browser
    name += req.useragent.client.name;

    // Don't bother including the browser version, it will change with updates and is not crucial for identifying the session
    // If the browser version is available, use the major version depending on the browser]
    /* switch (req.useragent.client.name.toLowerCase()) {
      case 'mobile safari':
      case 'safari':
        // The version of Safari is both the browser version and the OS version, so we will just display it later as the OS version
        break;
    } */
  }

  name += ' on ';

  // If only req.useragent.os is empty, call it "an Unknown OS"
  if (Object.keys(req.useragent.os).length === 0) name += 'an Unknown OS';
  else {
    // Use the name of the OS
    name += req.useragent.os.name;
    // If the OS version is available, use the major version unless it is an OS that provides an older version to confuse everyone
    if (req.useragent.os.version !== '')
      switch (req.useragent.os.name.toLowerCase()) {
        case 'android':
          // Android always reports Android 10, so its better to omit it than to include it and confuse the user
          break;
        case 'ios':
        case 'mac':
          // iOS and macOS always reports the major version as 18 and 10 respectively, but the browser version happens to correspond with the OS version, so we will use that
          name +=
            ' v' +
            (req.useragent.client.version ?? req.useragent.os.version).split(
              '.',
            )[0];
          break;
        default:
          name += ' v' + req.useragent.os.version.split('.')[0];
          break;
      }
  }

  return name;
}

// Import the certificates when the module is loaded
importCertificates();
