import { app, ratelimitStore, redisClient } from '../utils/app.js';
import logger from '../utils/LogMachine.js';
import { Errors, Success } from '../utils/TemplateResponses.js';
import User from '../DB/User.js';
import {
  generatePasswordResetToken,
  TokenPurpose,
  validateToken,
} from '../utils/Token.js';
import {
  USERNAME_REGEX,
  MAX_PASSWORD_LENGTH_BYTES,
  PASSWORD_HASH_ROUNDS,
} from '../utils/Constants.js';
import AutoTrim from '../middleware/AutoTrim.js';
import BodyValidator from '../middleware/BodyValidator.js';
import {
  sendPasswordResetRequest,
  sendPasswordResetCompleteEmail,
} from '../mail/Templates.js';
import KillSwitch from '../middleware/KillSwitch.js';
import { Enums } from 'cumulonimbus-types';
import Ratelimit from '../middleware/Ratelimit.js';
import TokenBurner from '../utils/TokenBurner.js';

import { Request, Response } from 'express';
import Bcrypt from 'bcrypt';
import { Op } from 'sequelize';
import ms from 'ms';

logger.debug('Loading: Account Recovery Routes...');

const tokenBurner = new TokenBurner(redisClient, TokenPurpose.PASSWORD_RESET);

app.post(
  // MARK: POST /api/request-password-reset
  '/api/request-password-reset',
  KillSwitch([Enums.KillSwitches.ACCOUNT_REQUEST_PASSWORD_RESET]),
  AutoTrim(),
  BodyValidator({
    username: 'string',
  }),
  Ratelimit({
    max: 10,
    window: ms('24h'),
    ignoreStatusCodes: [500],
    storage: ratelimitStore,
    bucket: 'request-password-reset',
    ipAddrIsPreferredSubject: true,
    burst: {
      max: 1,
      window: ms('1m'),
    },
  }),
  async (
    req: Request<
      {},
      {},
      {
        username: string;
      }
    >,
    res: Response<
      Cumulonimbus.Structures.Success | Cumulonimbus.Structures.Error
    >,
  ) => {
    // If the user has a session they don't need to be making the password reset request.
    if (req.session || req.user)
      return res.status(401).json(new Errors.InvalidSession());
    // If the username doesn't match the required format, return an error.
    if (!USERNAME_REGEX.test(req.body.username))
      return res.status(400).json(new Errors.InvalidUsername());

    const user = await User.findOne({
      where: {
        username: {
          [Op.iLike]: req.body.username.toLowerCase().replace(/[_%]/g, '\\$&'),
        },
      },
    });

    if (!user) return res.status(404).json(new Errors.InvalidUser());

    if (user.bannedAt) return res.status(403).json(new Errors.Banned());

    const { token } = await generatePasswordResetToken(user.id);
    await sendPasswordResetRequest(user, token);
    logger.debug(
      `Password reset requested for user ${user.username} (${user.id}).`,
    );
    return res.status(201).json(new Success.SendPasswordReset());
  },
);

app.put(
  // MARK: PUT /api/password-reset
  '/api/password-reset',
  KillSwitch([Enums.KillSwitches.ACCOUNT_PERFORM_PASSWORD_RESET]),
  AutoTrim(['password']),
  BodyValidator({
    token: 'string',
    password: 'string',
  }),
  Ratelimit({
    max: 10,
    window: ms('24h'),
    ignoreStatusCodes: [500],
    storage: ratelimitStore,
    bucket: 'password-reset',
    ipAddrIsPreferredSubject: true,
    burst: {
      max: 1,
      window: ms('1m'),
    },
  }),
  async (
    req: Request<
      {},
      {},
      {
        token: string;
        password: string;
      }
    >,
    res: Response<
      Cumulonimbus.Structures.Success | Cumulonimbus.Structures.Error
    >,
  ) => {
    const resetToken = await validateToken(
      req.body.token,
      TokenPurpose.PASSWORD_RESET,
    );
    if (resetToken instanceof Error) {
      console.debug(resetToken);
      return res.status(404).json(new Errors.InvalidVerificationToken());
    }
    if (await tokenBurner.isBurned(req.body.token))
      return res.status(404).json(new Errors.InvalidVerificationToken());

    const user = await User.findByPk(resetToken.payload.sub);
    if (!user) return res.status(404).json(new Errors.InvalidUser());

    if (user.bannedAt) return res.status(403).json(new Errors.Banned());

    if (
      Buffer.byteLength(req.body.password, 'utf-8') > MAX_PASSWORD_LENGTH_BYTES
    )
      return res.status(400).json(new Errors.BodyTooLarge());

    const hashedPassword = await Bcrypt.hash(
      req.body.password,
      PASSWORD_HASH_ROUNDS,
    );
    await user.update({ password: hashedPassword });

    await tokenBurner.burn(req.body.token);

    await sendPasswordResetCompleteEmail(user);

    logger.debug(
      `Password reset performed for user ${user.username} (${user.id}).`,
    );

    return res.status(200).json(new Success.PasswordReset());
  },
);
