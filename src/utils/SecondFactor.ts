import { redisClient } from './app.js';
import {
  SECOND_FACTOR_TOTP_ALGORITHM,
  SECOND_FACTOR_BACKUP_CODE_ALGORITHM,
  SECOND_FACTOR_BACKUP_CODE_LENGTH,
  SECOND_FACTOR_INTERMEDIATE_TOKEN_EXPIRY,
  SECOND_FACTOR_TOTP_DIGITS,
  SECOND_FACTOR_TOTP_STEP,
  SECOND_FACTOR_TOTP_MIN_SECRET_BYTES,
} from './Constants.js';
import User from '../DB/User.js';
import SecondFactor from '../DB/SecondFactor.js';
import { Errors } from './TemplateResponses.js';
import logger from './LogMachine.js';
import {
  generateSecondFactorIntermediateToken,
  validateToken,
  TokenPurpose,
} from './Token.js';
import TokenBurner from './TokenBurner.js';
import { sendAccountBackupCodeUsedEmail } from '../mail/Templates.js';

import { generateSecret, generate, verify, createGuardrails } from 'otplib';
import type { VerifyResult } from '@otplib/totp';
import { randomBytes, createHash } from 'crypto';
import { errors as JoseErrors } from 'jose';
import { Request, Response } from 'express';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  VerifiedRegistrationResponse,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { isoUint8Array } from '@simplewebauthn/server/helpers';
import { AuthenticationResponseJSON } from '@simplewebauthn/server';
import ms from 'ms';

const intermediateTokenBurner = new TokenBurner(
  redisClient,
  TokenPurpose.REVERIFY_IDENTITY,
);

export interface BaseSecondFactorChallengeResponse {
  token: string;
  type: string;
}

export interface TOTPSecondFactorChallengeResponse extends BaseSecondFactorChallengeResponse {
  type: 'totp';
  code: string;
}

export interface BackupCodeSecondFactorChallengeResponse extends BaseSecondFactorChallengeResponse {
  type: 'backup';
  code: string;
}

export interface WebAuthnSecondFactorChallengeResponse extends BaseSecondFactorChallengeResponse {
  type: 'webauthn';
  response: AuthenticationResponseJSON;
}

export type SecondFactorChallengeResponse =
  | TOTPSecondFactorChallengeResponse
  | BackupCodeSecondFactorChallengeResponse
  | WebAuthnSecondFactorChallengeResponse;

const guardrails = createGuardrails({
  MIN_SECRET_BYTES: SECOND_FACTOR_TOTP_MIN_SECRET_BYTES,
});

export async function generateTOTPSecret(): Promise<string> {
  return generateSecret({ length: 20 });
}

export async function generateTOTP(secret: string): Promise<string> {
  return await generate({
    secret,
    digits: SECOND_FACTOR_TOTP_DIGITS,
    period: SECOND_FACTOR_TOTP_STEP,
    algorithm: SECOND_FACTOR_TOTP_ALGORITHM,
    guardrails,
  });
}

export async function verifyTOTP(
  token: string,
  secret: string,
  afterTimeStep: number,
): Promise<VerifyResult | null> {
  try {
    return (await verify({
      token,
      secret,
      afterTimeStep,
      digits: SECOND_FACTOR_TOTP_DIGITS,
      period: SECOND_FACTOR_TOTP_STEP,
      algorithm: SECOND_FACTOR_TOTP_ALGORITHM,
      epochTolerance: [30, 30],
      guardrails,
    })) as VerifyResult;
  } catch (error) {
    return null;
  }
}

function generateBackupCode(): Promise<{
  code: string;
  hashed: string;
}> {
  return new Promise((resolve, reject) => {
    randomBytes(SECOND_FACTOR_BACKUP_CODE_LENGTH, (err, buf) => {
      if (err) return reject(err);
      const code = buf.toString('hex');
      const hashed = createHash(SECOND_FACTOR_BACKUP_CODE_ALGORITHM)
        .update(code)
        .digest('hex');
      resolve({ code, hashed });
    });
  });
}

export async function generateBackupCodes(): Promise<{
  codes: string[];
  hashed: string[];
}> {
  const codes = [];
  const hashed = [];
  for (let i = 0; i < 10; i++) {
    const { code, hashed: h } = await generateBackupCode();
    codes.push(code);
    hashed.push(h);
  }
  return { codes, hashed };
}

export function verifyBackupCode(code: string, hashed: string): boolean {
  return (
    createHash(SECOND_FACTOR_BACKUP_CODE_ALGORITHM)
      .update(code)
      .digest('hex') === hashed
  );
}

export async function generateWebAuthnRegistrationObject(user: User) {
  const excludeCredentials = (
    await SecondFactor.findAll({
      where: {
        user: user.id,
        type: 'webauthn',
      },
    })
  )
    .map((cred) => cred.toJSON())
    .map((cred) => ({
      id: cred.keyId,
      type: 'public-key',
      transports: cred.transports,
    }));
  return await generateRegistrationOptions({
    rpName: 'Cumulonimbus',
    rpID: process.env.WEBAUTHN_RPID,
    userID: isoUint8Array.fromUTF8String(user.id),
    userName: user.username,
    timeout: ms(SECOND_FACTOR_INTERMEDIATE_TOKEN_EXPIRY),
    attestationType: 'none',
    excludeCredentials,
    authenticatorSelection: {
      userVerification: 'discouraged',
    },
  });
}

export async function generateWebAuthnChallenge(user: User) {
  const allowCredentials = (
    await SecondFactor.findAll({
      where: {
        user: user.id,
        type: 'webauthn',
      },
    })
  )
    .map((cred) => cred.toJSON())
    .map((cred) => ({
      id: cred.keyId,
      type: 'public-key',
      transports: cred.transports,
    }));
  return await generateAuthenticationOptions({
    rpID: process.env.WEBAUTHN_RPID,
    timeout: ms(SECOND_FACTOR_INTERMEDIATE_TOKEN_EXPIRY),
    allowCredentials,
    userVerification: 'discouraged',
  });
}

export async function generateSecondFactorChallenge(
  user: User,
): Promise<Errors.SecondFactorChallengeRequired> {
  const secondFactors = await SecondFactor.findAll({
    where: { user: user.id },
  });

  if (secondFactors.length === 0) {
    throw new Error('User does not have any second factors!');
  }

  const availableFactors = secondFactors
    // Sort by most recently used, falling back to creation date if never used,
    // This allows clients to recommend the most recently used second factor first.
    .sort(
      (a, b) =>
        new Date(b.usedAt ?? b.createdAt).getTime() -
        new Date(a.usedAt ?? a.createdAt).getTime(),
    )
    .map((factor) => factor.type)
    .filter((t, i, a) => a.indexOf(t) === i);

  let challenge;

  if (availableFactors.includes('webauthn'))
    challenge = await generateWebAuthnChallenge(user);

  const token = await generateSecondFactorIntermediateToken(
    user.id,
    challenge?.challenge,
  );

  return new Errors.SecondFactorChallengeRequired(
    token.token,
    new Date(token.data.payload.exp * 1000).toISOString(),
    [...availableFactors, 'backup'],
    challenge,
  );
}

export async function verifyWebAuthnRegistration(
  req: Request,
  res: Response,
  user: User,
): Promise<VerifiedRegistrationResponse | null> {
  const result = await validateToken(
    req.body.token,
    TokenPurpose.WEBAUTHN_INTERMEDIATE,
  );

  if (result instanceof Error) {
    if (result instanceof JoseErrors.JWTExpired) {
      logger.debug(
        `User ${user.username} (${user.id}) attempted to use an expired 2FA WebAuthn registration token.`,
      );
      res.status(400).json(new Errors.InvalidSecondFactorResponse());
      return null;
    } else {
      logger.error(
        `User ${user.username} (${user.id}) attempted to use an invalid 2FA WebAuthn registration token: ${result.message}`,
      );
      res.status(400).json(new Errors.InvalidSecondFactorResponse());
      return null;
    }
  } else if (!result.payload.challenge) {
    logger.warn(
      `User ${user.username} (${user.id}) attempted to use a non-2FA WebAuthn registration token (no challenge).`,
    );
    res.status(400).json(new Errors.InvalidSecondFactorResponse());
    return null;
  } else if (result.payload.sub !== user.id) {
    logger.warn(
      `User ${user.username} (${user.id}) attempted to use a 2FA WebAuthn registration token that does not belong to them.`,
    );
    res.status(400).json(new Errors.InvalidSecondFactorResponse());
    return null;
  } else {
    const verification = await verifyRegistrationResponse({
      response: req.body.response,
      expectedChallenge: result.payload.challenge,
      expectedOrigin: process.env.FRONTEND_BASE_URL,
      expectedRPID: process.env.WEBAUTHN_RPID,
      requireUserVerification: false,
    });

    if (verification.verified) {
      return verification;
    } else {
      logger.debug(
        `User ${user.username} (${user.id}) attempted to register a WebAuthn credential, but it was not able to be verified.`,
      );
      res.status(400).json(new Errors.InvalidSecondFactorResponse());
      return null;
    }
  }
}

export async function verifyWebAuthnAuthentication(
  response: AuthenticationResponseJSON,
  token: string,
  res: Response,
  user: User,
): Promise<boolean> {
  const result = await validateToken(token, TokenPurpose.REVERIFY_IDENTITY);

  if (result instanceof Error) {
    if (result instanceof JoseErrors.JWTExpired) {
      logger.debug(
        `User ${user.username} (${user.id}) attempted to use an expired 2FA intermediate token.`,
      );
      res.status(400).json(new Errors.InvalidSecondFactorResponse());
      return false;
    } else {
      logger.error(
        `User ${user.username} (${user.id}) attempted to use an invalid 2FA intermediate token: ${result.message}`,
      );
      res.status(400).json(new Errors.InvalidSecondFactorResponse());
      return false;
    }
  } else if (result.payload.sub !== user.id) {
    logger.warn(
      `User ${user.username} (${user.id}) attempted to use a 2FA intermediate token that does not belong to them.`,
    );
    res.status(400).json(new Errors.InvalidSecondFactorResponse());
    return false;
  } else {
    try {
      // Find the WebAuthn credential that was used
      const credential = await SecondFactor.findOne({
        where: {
          user: user.id,
          type: 'webauthn',
          keyId: response.id,
        },
      });

      // Check if the credential exists
      if (!credential) {
        logger.warn(
          `User ${user.username} (${user.id}) attempted to authenticate with a WebAuthn credential that does not exist.`,
        );
        res.status(400).json(new Errors.InvalidSecondFactorResponse());
        return false;
      }

      const verification = await verifyAuthenticationResponse({
        credential: credential.toJSON(),
        response,
        expectedChallenge: result.payload.challenge,
        expectedOrigin: process.env.FRONTEND_BASE_URL,
        expectedRPID: process.env.WEBAUTHN_RPID,
        requireUserVerification: false,
      });

      if (verification.verified) {
        // Update the usedAt field of the WebAuthn factor
        await credential.update({ usedAt: new Date() });
        return true;
      } else {
        logger.warn(
          `User ${user.username} (${user.id}) attempted to authenticate with a WebAuthn credential, but it was not able to be verified.`,
        );
        res.status(400).json(new Errors.InvalidSecondFactorResponse());
        return false;
      }
    } catch (e) {
      logger.error(
        `User ${user.username} (${user.id}) attempted to authenticate with a WebAuthn credential, but an error occurred: ${e}`,
      );
      res.status(500).json(new Errors.Internal());
      return false;
    }
  }
}

// This will handle all second factor challenge verification logic
export async function verifySecondFactor(
  challenge: SecondFactorChallengeResponse,
  user: User,
  res: Response,
): Promise<boolean> {
  // Validate the token.
  const tokenValidationResult = await validateToken(
    challenge.token,
    TokenPurpose.REVERIFY_IDENTITY,
  );

  if (tokenValidationResult instanceof Error) {
    if (tokenValidationResult instanceof JoseErrors.JWTExpired) {
      logger.debug(
        `User ${user.username} (${user.id}) attempted to use an expired 2FA intermediate token.`,
      );
      res.status(400).json(new Errors.InvalidSecondFactorResponse());
      return false;
    } else {
      logger.error(
        `User ${user.username} (${user.id}) attempted to use an invalid 2FA intermediate token: ${tokenValidationResult.message}`,
      );
      res.status(400).json(new Errors.InvalidSecondFactorResponse());
      return false;
    }
  } else if (tokenValidationResult.payload.sub !== user.id) {
    logger.warn(
      `User ${user.username} (${user.id}) attempted to use a 2FA intermediate token that does not belong to them.`,
    );
    res.status(400).json(new Errors.InvalidSecondFactorResponse());
    return false;
  } else if (
    await intermediateTokenBurner.isBurned(tokenValidationResult.payload.jti)
  ) {
    logger.warn(
      `User ${user.username} (${user.id}) attempted to use a burned 2FA intermediate token.`,
    );
    res.status(400).json(new Errors.InvalidSecondFactorResponse());
    return false;
  } else
    switch (challenge.type) {
      case 'backup':
        // Check if required fields are present
        if (!challenge.code) {
          logger.debug(
            `User ${user.username} (${user.id}) attempted to use a backup code without providing a code.`,
          );
          res.status(400).json(new Errors.MissingFields(['code']));
          return false;
        }
        // Check if the user has backup codes
        if (!user.twoFactorBackupCodes) {
          logger.error(
            `User ${user.username} (${user.id}) was challenged for a second factor and attempted to use a backup code, but they do not have any backup codes! This should not happen!`,
          );
          res.status(500).json(new Errors.Internal());
          return false;
        }
        // Check if the backup code is valid
        if (
          !user.twoFactorBackupCodes.some((hash) =>
            verifyBackupCode(challenge.code, hash),
          )
        ) {
          logger.debug(
            `User ${user.username} (${user.id}) attempted to use an invalid backup code.`,
          );
          res.status(400).json(new Errors.InvalidSecondFactorResponse());
          return false;
        } else {
          // Find the backup code that was used and remove it, as well as update the twoFactorBackupCodeUsedAt field
          await user.update({
            twoFactorBackupCodes: user.twoFactorBackupCodes.filter(
              (hash) => !verifyBackupCode(challenge.code, hash),
            ),
            twoFactorBackupCodeUsedAt: new Date(),
          });
          await intermediateTokenBurner.burn(tokenValidationResult.payload.jti);
          await sendAccountBackupCodeUsedEmail(user);
          return true;
        }
      case 'totp':
        // Check if required fields are present
        if (!challenge.code) {
          logger.debug(
            `User ${user.username} (${user.id}) attempted to use a TOTP code without providing a code.`,
          );
          res.status(400).json(new Errors.MissingFields(['code']));
          return false;
        }
        // Go through each TOTP second factor and check if the code is valid
        const secondFactors = await SecondFactor.findAll({
          where: {
            user: user.id,
            type: 'totp',
          },
        });
        // If the user has no TOTP second factors, we will send an error response.
        if (secondFactors.length === 0) {
          logger.error(
            `User ${user.username} (${user.id}) was challenged for a second factor and attempted to use a TOTP code, but they do not have any TOTP second factors.`,
          );
          res.status(400).json(new Errors.InvalidSecondFactorMethod());
          return false;
        }
        for (const factor of secondFactors) {
          // Calculate the time step when this particular TOTP factor was last used, if applicable.
          const afterTimeStep = factor.usedAt
            ? Math.floor(
                factor.usedAt.getTime() / 1000 / SECOND_FACTOR_TOTP_STEP,
              )
            : 0;
          // Verify the TOTP code against the factor's secret
          const totpVerificationResult = await verifyTOTP(
            challenge.code,
            factor.secret!,
            afterTimeStep,
          );
          if (totpVerificationResult?.valid) {
            // Update the usedAt field of the TOTP factor and factor in the TOTP delta
            await factor.update({
              usedAt: new Date(totpVerificationResult.epoch * 1000),
            });
            logger.debug(
              `User ${user.username} (${user.id}) successfully used a TOTP code.`,
            );
            await intermediateTokenBurner.burn(
              tokenValidationResult.payload.jti,
            );
            return true;
          }
        }
        logger.debug(
          `User ${user.username} (${user.id}) attempted to use an invalid TOTP code.`,
        );
        res.status(400).json(new Errors.InvalidSecondFactorResponse());
        return false;
      case 'webauthn':
        // Check if required fields are present
        if (!challenge.response) {
          logger.debug(
            `User ${user.username} (${user.id}) attempted to use a WebAuthn response without providing a response.`,
          );
          res.status(400).json(new Errors.MissingFields(['response']));
          return false;
        }

        // Check if the challenge is in the token
        if (!tokenValidationResult.payload.challenge) {
          logger.error(
            `User ${user.username} (${user.id}) attempted to use a WebAuthn response without a challenge in the token.`,
          );
          res.status(400).json(new Errors.InvalidSecondFactorResponse());
          return false;
        }

        // Verify the WebAuthn response
        if (
          await verifyWebAuthnAuthentication(
            challenge.response,
            challenge.token,
            res,
            user,
          )
        ) {
          logger.debug(
            `User ${user.username} (${user.id}) successfully used a WebAuthn credential.`,
          );
          await intermediateTokenBurner.burn(tokenValidationResult.payload.jti);
          return true;
        } else {
          logger.debug(
            `User ${user.username} (${user.id}) attempted to use an invalid WebAuthn response.`,
          );
          res.status(400).json(new Errors.InvalidSecondFactorResponse());
          return false;
        }
      default:
        logger.error(
          `User ${user.username} (${
            user.id
          }) attempted to use an invalid second factor type. Challenge response body: ${JSON.stringify(
            challenge,
          )}`,
        );
        res.status(400).json(new Errors.InvalidSecondFactorMethod());
        return false;
    }
}
