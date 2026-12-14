import { app, ratelimitStore } from '../utils/app.js';
import logger from '../utils/LogMachine.js';
import { Errors, Success } from '../utils/TemplateResponses.js';
import {
  USERNAME_REGEX,
  EMAIL_REGEX,
  PASSWORD_HASH_ROUNDS,
  MAX_PASSWORD_LENGTH_BYTES,
  OMITTED_USER_FIELDS,
} from '../utils/Constants.js';
import SubdomainFormatter from '../utils/SubdomainFormatter.js';
import AutoTrim from '../middleware/AutoTrim.js';
import Domain from '../DB/Domain.js';
import User from '../DB/User.js';
import SecondFactor from '../DB/SecondFactor.js';
import {
  generateSessionToken,
  generateEmailVerificationToken,
  nameSession,
  validateToken,
  TokenPurpose,
} from '../utils/Token.js';
import KVExtractor from '../utils/KVExtractor.js';
import SessionChecker from '../middleware/SessionChecker.js';
import BodyValidator, {
  ExtendedValidBodyTypes,
} from '../middleware/BodyValidator.js';
import LimitOffset from '../middleware/LimitOffset.js';
import { sendVerificationEmail, sendBannedNotice } from '../mail/Templates.js';
import KillSwitch from '../middleware/KillSwitch.js';
import { Enums } from 'cumulonimbus-types';
import ReverifyIdentity from '../middleware/ReverifyIdentity.js';
import Session from '../DB/Session.js';
import SessionPermissionChecker, {
  PermissionFlags,
} from '../middleware/SessionPermissionChecker.js';
import Ratelimit from '../middleware/Ratelimit.js';
import startAccountDeletionWorker from '../workers/AccountDeletion.js';

import { Request, Response } from 'express';
import Bcrypt from 'bcrypt';
import { Op } from 'sequelize';
import ms from 'ms';
import { randomUUID } from 'node:crypto';

logger.debug('Loading: Account Routes...');

// TODO: add a way for users to undo unauthorized account changes

app.post(
  // MARK: POST /api/register
  '/api/register',
  KillSwitch([
    Enums.KillSwitches.ACCOUNT_CREATE,
    Enums.KillSwitches.ACCOUNT_EMAIL_VERIFY,
  ]),
  AutoTrim(['password']),
  BodyValidator({
    username: 'string',
    email: 'string',
    password: 'string',
    rememberMe: new ExtendedValidBodyTypes().boolean().notRequired(),
  }),
  Ratelimit({
    max: 1,
    window: ms('6h'),
    ignoreStatusCodes: [500, 409],
    storage: ratelimitStore,
    bucket: 'account-register',
    ipAddrIsPreferredSubject: true,
  }),
  async (
    req: Request<
      {},
      {},
      {
        username: string;
        email: string;
        password: string;
        rememberMe?: boolean;
      }
    >,
    res: Response<
      Cumulonimbus.Structures.SuccessfulAuth | Cumulonimbus.Structures.Error
    >,
  ) => {
    // If someone attempts to register while logged in, return an InvalidSession error.
    if (req.user) return res.status(401).json(new Errors.InvalidSession());

    // If the username or email do not match their respective RegExp, return an InvalidUsername or InvalidEmail error.
    if (!USERNAME_REGEX.test(req.body.username))
      return res.status(400).json(new Errors.InvalidUsername());

    if (!EMAIL_REGEX.test(req.body.email))
      return res.status(400).json(new Errors.InvalidEmail());

    // Is the password longer than the maximum allowed length.
    if (
      Buffer.byteLength(req.body.password, 'utf-8') > MAX_PASSWORD_LENGTH_BYTES
    )
      return res.status(400).json(new Errors.BodyTooLarge());

    // If the password is empty, return an error.
    if (req.body.password.length === 0) {
      return res.status(400).json(new Errors.MissingFields(['password']));
    }

    // Check if the username or email are already in use.
    const existingUser = await User.findOne({
      where: {
        [Op.or]: [
          {
            username: {
              [Op.iLike]: req.body.username
                .toLowerCase()
                .replace(/[_%]/g, '\\$&'),
            },
          },
          {
            email: {
              [Op.iLike]: req.body.email.toLowerCase().replace(/[_%]/g, '\\$&'),
            },
          },
        ],
      },
    });

    // If a user with the same username or email exists, return UserExists error.
    if (existingUser) return res.status(409).json(new Errors.UserExists());

    try {
      const userID = randomUUID();
      // Hash the password.
      const hashedPassword = await Bcrypt.hash(
        req.body.password,
        PASSWORD_HASH_ROUNDS,
      );

      const tokenName =
          (req.headers['x-session-name'] as string) ?? nameSession(req),
        tokenID = randomUUID();

      // Generate a session token.
      const token = await generateSessionToken(
        userID,
        tokenID,
        req.body.rememberMe,
      );

      // Generate the email verification token.
      const { token: verificationToken } = await generateEmailVerificationToken(
        userID,
        req.body.email,
      );

      // Send the verification email.
      const { success, error } = await sendVerificationEmail(
        req.body.email,
        req.body.username,
        verificationToken,
      );

      // If the email failed to send, return an error 500.
      if (!success) {
        logger.error(error);
        return res.status(500).json(new Errors.Internal());
      }

      // Create the user.
      const user = await User.create({
        id: userID,
        username: req.body.username,
        password: hashedPassword,
        email: req.body.email.toLowerCase(),
        domain: process.env.DEFAULT_DOMAIN,
        subdomain: null,
      });

      // Create a corresponding session.
      await Session.create({
        id: tokenID,
        user: user.id,
        name: tokenName,
        exp: new Date(token.data.payload.exp * 1000),
      });

      logger.debug(`User ${user.username} (${user.id}) account created.`);
      // Send the user object
      return res.status(201).json({
        token: token.token,
        exp: new Date(token.data.payload.exp * 1000).toISOString(),
      });
    } catch (e) {
      logger.error(e);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.get(
  // MARK: GET /api/users
  '/api/users',
  SessionChecker(true),
  SessionPermissionChecker(PermissionFlags.STAFF_READ_ACCOUNTS),
  LimitOffset(0, 50),
  async (
    req: Request<
      {},
      null,
      null,
      {
        limit?: string;
        offset?: string;
      }
    >,
    res: Response<
      | Cumulonimbus.Structures.List<Cumulonimbus.Structures.User>
      | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Get the users.
      const { count, rows: users } = await User.findAndCountAll({
        limit: req.limit,
        offset: req.offset,
        order: [['createdAt', 'DESC']],
      });

      logger.debug(
        `User ${req.user.username} (${req.user.id}) fetched users. (offset: ${req.offset}, limit: ${req.limit})`,
      );

      // Send the users.
      return res.status(200).json({
        count,
        items: users.map((user) =>
          KVExtractor(user.toJSON(), ['id', 'username']),
        ),
      });
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.get(
  // MARK: GET /api/users/me
  '/api/users/me',
  SessionChecker(),
  SessionPermissionChecker(PermissionFlags.ACCOUNT_READ),
  async (
    req: Request,
    res: Response<Cumulonimbus.Structures.User | Cumulonimbus.Structures.Error>,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    logger.debug(
      `User ${req.user.username} (${req.user.id}) fetched their own user object.`,
    );
    // Send the user object.
    return res
      .status(200)
      .json(KVExtractor(req.user.toJSON(), OMITTED_USER_FIELDS, true));
  },
);

app.get(
  // MARK: GET /api/users/:id
  '/api/users/:id',
  SessionChecker(true),
  SessionPermissionChecker(PermissionFlags.STAFF_READ_ACCOUNTS),
  async (
    req: Request<{ id: string }>,
    res: Response<Cumulonimbus.Structures.User | Cumulonimbus.Structures.Error>,
  ) => {
    try {
      if (!req.user) return res.status(401).json(new Errors.InvalidSession());
      // Get the user.
      const user = await User.findByPk(req.params.id);

      // If the user does not exist, return a InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      logger.debug(
        `User ${req.user.username} (${req.user.id}) fetched user ${user.username} (${user.id}).`,
      );

      // Send the user object.
      return res
        .status(200)
        .json(KVExtractor(user.toJSON(), OMITTED_USER_FIELDS, true));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.put(
  // MARK: PUT /api/users/me/username
  '/api/users/me/username',
  KillSwitch(Enums.KillSwitches.ACCOUNT_MODIFY),
  SessionPermissionChecker(PermissionFlags.ACCOUNT_MODIFY),
  ReverifyIdentity(),
  AutoTrim(),
  BodyValidator({
    username: 'string',
  }),
  Ratelimit({
    max: 3,
    window: ms('1d'),
    ignoreStatusCodes: [409, 500],
    storage: ratelimitStore,
    bucket: 'username-change',
  }),
  async (
    req: Request<{}, null, { username: string }>,
    res: Response<Cumulonimbus.Structures.User | Cumulonimbus.Structures.Error>,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Check if the username meets username character requirements
      if (!USERNAME_REGEX.test(req.body.username))
        return res.status(400).json(new Errors.InvalidUsername());

      // Check if the username is already taken.
      if (
        await User.findOne({
          where: {
            username: {
              [Op.iLike]: req.body.username
                .toLowerCase()
                .replace(/[_%\\]/g, '\\$&'),
            },
          },
        })
      )
        return res.status(409).json(new Errors.UserExists());

      logger.debug(
        `User ${req.user.username} (${req.user.id}) changed their username to ${req.body.username}.`,
      );

      // Update the username.
      await req.user.update({ username: req.body.username });

      // Send the user object.
      return res
        .status(200)
        .json(KVExtractor(req.user.toJSON(), OMITTED_USER_FIELDS, true));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.put(
  // MARK: PUT /api/users/:id/username
  '/api/users/:id/username',
  ReverifyIdentity(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_ACCOUNTS),
  AutoTrim(),
  BodyValidator({
    username: 'string',
  }),
  async (
    req: Request<{ id: string }, null, { username: string }>,
    res: Response<Cumulonimbus.Structures.User | Cumulonimbus.Structures.Error>,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Get the user.
      const user = await User.findByPk(req.params.id);

      // If the user does not exist, return a InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      // Check if the username meets username character requirements
      if (!USERNAME_REGEX.test(req.body.username))
        return res.status(400).json(new Errors.InvalidUsername());

      // Check if the username is already taken.
      if (
        await User.findOne({
          where: {
            username: {
              [Op.iLike]: req.body.username
                .toLowerCase()
                .replace(/[_%\\]/g, '\\$&'),
            },
          },
        })
      )
        return res.status(409).json(new Errors.UserExists());

      logger.debug(
        `User ${req.user.username} (${req.user.id}) changed user ${user.username} (${user.id})'s username to ${req.body.username}.`,
      );

      // Update the username.
      await user.update({ username: req.body.username });

      // Send the user object.
      return res
        .status(200)
        .json(KVExtractor(user.toJSON(), OMITTED_USER_FIELDS, true));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.put(
  // MARK: PUT /api/users/me/email
  '/api/users/me/email',
  KillSwitch([
    Enums.KillSwitches.ACCOUNT_MODIFY,
    Enums.KillSwitches.ACCOUNT_EMAIL_VERIFY,
  ]),
  ReverifyIdentity(),
  SessionPermissionChecker(PermissionFlags.ACCOUNT_MODIFY),
  AutoTrim(),
  BodyValidator({
    email: 'string',
  }),
  Ratelimit({
    max: 3,
    window: ms('1d'),
    ignoreStatusCodes: [409, 500],
    storage: ratelimitStore,
    bucket: 'email-change',
  }),
  async (
    req: Request<{}, null, { email: string }>,
    res: Response<Cumulonimbus.Structures.User | Cumulonimbus.Structures.Error>,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Check if the email is a valid email
      if (!EMAIL_REGEX.test(req.body.email))
        return res.status(400).json(new Errors.InvalidEmail());

      // Check if the email is already taken.
      if (
        await User.findOne({
          where: {
            email: {
              [Op.iLike]: req.body.email
                .toLowerCase()
                .replace(/[_%\\]/g, '\\$&'),
            },
          },
        })
      )
        return res.status(409).json(new Errors.UserExists());

      logger.debug(
        `User ${req.user.username} (${req.user.id}) changed their email to ${req.body.email}. (Previously: ${req.user.email})`,
      );

      const { success, error } = await sendVerificationEmail(
        req.body.email.toLowerCase(),
        req.user.username,
        req.user.id,
      );

      // If the email failed to send, return an error 500.
      if (!success) {
        logger.error(error);
        return res.status(500).json(new Errors.Internal());
      }

      // Update the email.
      await req.user.update({
        email: req.body.email.toLowerCase(),
        verifiedAt: null,
      });

      // Send the user object.
      return res
        .status(200)
        .json(KVExtractor(req.user.toJSON(), OMITTED_USER_FIELDS, true));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.put(
  // MARK: PUT /api/users/:id/email
  '/api/users/:id/email',
  ReverifyIdentity(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_ACCOUNTS),
  AutoTrim(),
  BodyValidator({
    email: 'string',
  }),
  async (
    req: Request<{ id: string }, null, { email: string; password?: string }>,
    res: Response<Cumulonimbus.Structures.User | Cumulonimbus.Structures.Error>,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Get the user.
      const user = await User.findByPk(req.params.id);

      // If the user does not exist, return a InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      // Check if the email is a valid email
      if (!EMAIL_REGEX.test(req.body.email))
        return res.status(400).json(new Errors.InvalidEmail());

      // Check if the email is already taken.
      if (
        await User.findOne({
          where: {
            email: {
              [Op.iLike]: req.body.email
                .toLowerCase()
                .replace(/[_%\\]/g, '\\$&'),
            },
          },
        })
      )
        return res.status(409).json(new Errors.UserExists());

      logger.debug(
        `User ${req.user.username} (${req.user.id}) changed user ${user.username} (${user.id})'s email to ${req.body.email}. (Previously: ${user.email})`,
      );

      // Don't send a verification email, staff can verify emails without user interaction.
      // And if the staff wants to send an email, they can use the /api/users/:id/verify endpoint.

      // Update the email.
      await user.update({
        email: req.body.email.toLowerCase(),
        verifiedAt: null,
      });

      // Send the user object.
      return res
        .status(200)
        .json(KVExtractor(user.toJSON(), OMITTED_USER_FIELDS, true));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.put(
  // MARK: PUT /api/users/me/verify
  '/api/users/me/verify',
  KillSwitch(Enums.KillSwitches.ACCOUNT_MODIFY),
  SessionChecker(),
  BodyValidator({
    token: 'string',
  }),
  SessionPermissionChecker(PermissionFlags.ACCOUNT_MODIFY),
  async (
    req: Request<{}, null, { token: string }>,
    res: Response<
      Cumulonimbus.Structures.Success | Cumulonimbus.Structures.Error
    >,
  ) => {
    try {
      const result = await validateToken(
        req.body.token,
        TokenPurpose.EMAIL_VERIFICATION,
      );

      if (result instanceof Error) {
        logger.error(result);
        return res.status(400).json(new Errors.InvalidVerificationToken());
      } else {
        // Ensure the token belongs to the currently authenticated user.
        if (req.user!.id !== result.payload.sub)
          return res.status(403).json(new Errors.InvalidUser());

        if (req.user!.verifiedAt)
          return res.status(400).json(new Errors.EmailAlreadyVerified());

        if (req.user!.email !== result.payload.jti) {
          logger.debug(
            `User email ${req.user!.email} does not match the email in the verification token ${result.payload.jti}.`,
          );
          return res.status(400).json(new Errors.InvalidVerificationToken());
        }

        // Update the user's email verification status.
        await req.user!.update({
          verifiedAt: new Date(),
        });

        logger.debug(
          `User ${req.user!.username} (${req.user!.id}) verified their email.`,
        );

        return res.status(200).json(new Success.VerifyEmail());
      }
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.put(
  // MARK: PUT /api/users/:id/verify
  '/api/users/:id/verify',
  ReverifyIdentity(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_ACCOUNTS),
  async (
    req: Request<{ id: string }>,
    res: Response<Cumulonimbus.Structures.User | Cumulonimbus.Structures.Error>,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Get the user.
      const user = await User.findByPk(req.params.id);

      // If the user does not exist, return a InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      // Check if the user's email is already verified.
      if (user.verifiedAt)
        return res.status(400).json(new Errors.EmailAlreadyVerified());

      // Verify the user's email.
      await user.update({
        verifiedAt: new Date(),
      });

      logger.debug(
        `User ${req.user.username} (${req.user.id}) verified user ${user.username} (${user.id})'s email.`,
      );

      // Send the user object.
      return res
        .status(200)
        .json(KVExtractor(user.toJSON(), OMITTED_USER_FIELDS, true));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.delete(
  // MARK: DELETE /api/users/:id/verify
  '/api/users/:id/verify',
  ReverifyIdentity(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_ACCOUNTS),
  async (
    req: Request<{ id: string }>,
    res: Response<Cumulonimbus.Structures.User | Cumulonimbus.Structures.Error>,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Get the user.
      const user = await User.findByPk(req.params.id);

      // If the user does not exist, return a InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      // Check if the user's email is already unverified.
      if (!user.verifiedAt)
        return res.status(400).json(new Errors.EmailNotVerified());

      logger.debug(
        `User ${req.user.username} (${req.user.id}) unverified user ${user.username} (${user.id})'s email.`,
      );

      // Update the user's email verification status.
      await user.update({ verifiedAt: null });

      // Send the user object.
      return res
        .status(200)
        .json(KVExtractor(user.toJSON(), OMITTED_USER_FIELDS, true));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.get(
  // MARK: GET /api/users/me/verify
  '/api/users/me/verify',
  KillSwitch([
    Enums.KillSwitches.ACCOUNT_MODIFY,
    Enums.KillSwitches.ACCOUNT_EMAIL_VERIFY,
  ]),
  SessionPermissionChecker(PermissionFlags.ACCOUNT_MODIFY),
  SessionChecker(),
  Ratelimit({
    max: 1,
    window: ms('5m'),
    ignoreStatusCodes: [500],
    storage: ratelimitStore,
    bucket: 'email-verify',
  }),
  async (
    req: Request,
    res: Response<
      Cumulonimbus.Structures.Success | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Check if the user's email is already verified.
      if (req.user.verifiedAt)
        return res.status(400).json(new Errors.EmailAlreadyVerified());

      // Send the verification email.
      const { success, error } = await sendVerificationEmail(
        req.user.email,
        req.user.username,
        req.user.id,
      );

      // If the email failed to send, return an error 500.
      if (!success) {
        logger.error(error);
        return res.status(500).json(new Errors.Internal());
      }

      logger.debug(
        `User ${req.user.username} (${req.user.id}) requested a new verification email.`,
      );

      // Send a success response.
      return res.status(201).json(new Success.SendVerificationEmail());
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.get(
  // MARK: GET /api/users/:id/verify
  '/api/users/:id/verify',
  SessionChecker(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_ACCOUNTS),
  async (
    req: Request<{ id: string }>,
    res: Response<
      Cumulonimbus.Structures.Success | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Get the user.
      const user = await User.findByPk(req.params.id);

      // If the user does not exist, return a InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      // Check if the user's email is already verified.
      if (user.verifiedAt)
        return res.status(400).json(new Errors.EmailAlreadyVerified());

      // Send the verification email.
      const { success, error } = await sendVerificationEmail(
        user.email,
        user.username,
        user.id,
      );

      // If the email failed to send, return an error 500.
      if (!success) {
        logger.error(error);
        return res.status(500).json(new Errors.Internal());
      }

      logger.debug(
        `User ${req.user.username} (${req.user.id}) requested a new verification email for user ${user.username} (${user.id}).`,
      );

      // Send a success response.
      return res.status(201).json(new Success.SendVerificationEmail());
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.put(
  // MARK: PUT /api/users/me/password
  '/api/users/me/password',
  ReverifyIdentity(),
  BodyValidator({
    newPassword: 'string',
  }),
  KillSwitch(Enums.KillSwitches.ACCOUNT_MODIFY),
  SessionPermissionChecker(PermissionFlags.ACCOUNT_MODIFY),
  Ratelimit({
    max: 5,
    window: ms('1d'),
    ignoreStatusCodes: [500],
    storage: ratelimitStore,
    bucket: 'password-change',
  }),
  async (
    req: Request<{}, null, { newPassword: string }>,
    res: Response<Cumulonimbus.Structures.User | Cumulonimbus.Structures.Error>,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      if (
        Buffer.byteLength(req.body.newPassword, 'utf-8') >
        MAX_PASSWORD_LENGTH_BYTES
      )
        return res.status(400).json(new Errors.BodyTooLarge());

      logger.debug(
        `User ${req.user.username} (${req.user.id}) changed their password.`,
      );

      // Update the password.
      await req.user.update({
        password: await Bcrypt.hash(req.body.newPassword, PASSWORD_HASH_ROUNDS),
      });

      // Send the user object.
      return res
        .status(200)
        .json(KVExtractor(req.user.toJSON(), OMITTED_USER_FIELDS, true));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.put(
  // MARK: PUT /api/users/:id/password
  '/api/users/:id/password',
  ReverifyIdentity(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_ACCOUNTS),
  BodyValidator({
    newPassword: 'string',
  }),
  async (
    req: Request<{ id: string }, null, { newPassword: string }>,
    res: Response<Cumulonimbus.Structures.User | Cumulonimbus.Structures.Error>,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Get the user.
      const user = await User.findByPk(req.params.id);

      // If the user does not exist, return a InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      if (
        Buffer.byteLength(req.body.newPassword, 'utf-8') >
        MAX_PASSWORD_LENGTH_BYTES
      )
        return res.status(400).json(new Errors.BodyTooLarge());

      logger.debug(
        `User ${req.user.username} (${req.user.id}) changed user ${user.username} (${user.id})'s password.`,
      );

      // Update the password.
      await user.update({
        password: await Bcrypt.hash(req.body.newPassword, PASSWORD_HASH_ROUNDS),
      });

      // Send the user object.
      return res
        .status(200)
        .json(KVExtractor(user.toJSON(), OMITTED_USER_FIELDS, true));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.put(
  // MARK: PUT /api/users/:id/staff
  '/api/users/:id/staff',
  ReverifyIdentity(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_ACCOUNTS),
  async (
    req: Request<{ id: string }>,
    res: Response<Cumulonimbus.Structures.User | Cumulonimbus.Structures.Error>,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Get the user.
      const user = await User.findByPk(req.params.id);

      // If the user does not exist, return a InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      // If the user does not have any second factors, return an Invalid2FAMethod error.
      const secondFactors = await SecondFactor.findAndCountAll({
        where: { user: user.id },
      });

      if (secondFactors.count === 0)
        return res.status(400).json(new Errors.UserRequiresSecondFactor());

      logger.debug(
        `User ${req.user.username} (${req.user.id}) granted user ${user.username} (${user.id}) staff privileges.`,
      );

      // Update the staff status.
      await user.update({ staff: true });

      // Send the user object.
      return res
        .status(200)
        .json(KVExtractor(user.toJSON(), OMITTED_USER_FIELDS, true));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.delete(
  // MARK: DELETE /api/users/:id/staff
  '/api/users/:id/staff',
  ReverifyIdentity(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_ACCOUNTS),
  async (
    req: Request<{ id: string }>,
    res: Response<Cumulonimbus.Structures.User | Cumulonimbus.Structures.Error>,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Get the user.
      const user = await User.findByPk(req.params.id);

      // If the user does not exist, return a InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      logger.debug(
        `User ${req.user.username} (${req.user.id}) revoked user ${user.username} (${user.id})'s staff privileges.`,
      );

      // Update the staff status.
      await user.update({ staff: false });

      // Send the user object.
      return res
        .status(200)
        .json(KVExtractor(user.toJSON(), OMITTED_USER_FIELDS, true));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.put(
  // MARK: PUT /api/users/:id/ban
  '/api/users/:id/ban',
  ReverifyIdentity(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_ACCOUNTS),
  BodyValidator({
    reason: 'string',
  }),
  async (
    req: Request<{ id: string }, null, { reason: string }>,
    res: Response<Cumulonimbus.Structures.User | Cumulonimbus.Structures.Error>,
  ) => {
    try {
      if (!req.user) return res.status(401).json(new Errors.InvalidSession());
      // Get the user.
      const user = await User.findByPk(req.params.id);

      // If the user does not exist, return a InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      logger.debug(
        `User ${req.user.username} (${req.user.id}) banned user ${user.username} (${user.id}).`,
      );

      // Notify the user that they have been banned.
      const { success, error } = await sendBannedNotice(
        user.email,
        user.username,
        req.body.reason,
      );

      // If the email failed to send, return an error 500.
      if (!success) {
        logger.error(error);
        return res.status(500).json(new Errors.Internal());
      }

      // Update the banned status.
      await user.update({ bannedAt: new Date() });

      // Send the user object.
      return res
        .status(200)
        .json(KVExtractor(user.toJSON(), OMITTED_USER_FIELDS, true));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.delete(
  // MARK: DELETE /api/users/:id/ban
  '/api/users/:id/ban',
  ReverifyIdentity(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_ACCOUNTS),
  async (
    req: Request<{ id: string }>,
    res: Response<Cumulonimbus.Structures.User | Cumulonimbus.Structures.Error>,
  ) => {
    try {
      if (!req.user) return res.status(401).json(new Errors.InvalidSession());
      // Get the user.
      const user = await User.findByPk(req.params.id);

      // If the user does not exist, return a InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      logger.debug(
        `User ${req.user.username} (${req.user.id}) unbanned user ${user.username} (${user.id}).`,
      );

      // Update the banned status.
      await user.update({ bannedAt: null });

      // Send the user object.
      return res
        .status(200)
        .json(KVExtractor(user.toJSON(), OMITTED_USER_FIELDS, true));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.put(
  // MARK: PUT /api/users/me/domain
  '/api/users/me/domain',
  SessionChecker(),
  SessionPermissionChecker(PermissionFlags.ACCOUNT_MODIFY),
  AutoTrim(),
  BodyValidator({
    domain: 'string',
    subdomain: new ExtendedValidBodyTypes().string().notRequired(),
  }),
  KillSwitch(Enums.KillSwitches.ACCOUNT_MODIFY),
  Ratelimit({
    max: 20,
    window: ms('1h'),
    ignoreStatusCodes: [400, 500],
    storage: ratelimitStore,
    bucket: 'domain-change',
  }),
  async (
    req: Request<{}, null, { domain: string; subdomain?: string }>,
    res: Response<Cumulonimbus.Structures.User | Cumulonimbus.Structures.Error>,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Check if the domain is valid.
      let domain = await Domain.findByPk(req.body.domain);
      if (!domain) return res.status(404).json(new Errors.InvalidDomain());

      // Check if the domain permits subdomains.
      if (!domain.subdomains && req.body.subdomain)
        return res.status(400).json(new Errors.SubdomainNotAllowed());

      // Format the subdomain to comply with URL standards.
      let subdomain = req.body.subdomain
        ? SubdomainFormatter(req.body.subdomain)
        : null;

      // If the subdomain contains punycode, return an error.
      if (subdomain && subdomain.startsWith('xn--'))
        return res.status(400).json(new Errors.InvalidSubdomain());

      // Check if the subdomain exceeds the maximum length.
      if (subdomain && subdomain.length > 63)
        return res.status(400).json(new Errors.SubdomainTooLong());

      logger.debug(
        `User ${req.user.username} (${req.user.id}) changed their domain to ${domain.id} and subdomain to ${subdomain}.`,
      );

      // Update the user's domain and subdomain.
      await req.user.update({ domain: domain.id, subdomain });

      // Send the user object.
      return res
        .status(200)
        .json(KVExtractor(req.user.toJSON(), OMITTED_USER_FIELDS, true));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.put(
  // MARK: PUT /api/users/:id/domain
  '/api/users/:id/domain',
  SessionChecker(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_ACCOUNTS),
  AutoTrim(),
  BodyValidator({
    domain: 'string',
    subdomain: new ExtendedValidBodyTypes().string().notRequired(),
  }),
  async (
    req: Request<{ id: string }, null, { domain: string; subdomain?: string }>,
    res: Response<Cumulonimbus.Structures.User | Cumulonimbus.Structures.Error>,
  ) => {
    try {
      // Get the user.
      const user = await User.findByPk(req.params.id);

      // If the user does not exist, return a InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      // Check if the domain is valid.
      let domain = await Domain.findByPk(req.body.domain);
      if (!domain) return res.status(404).json(new Errors.InvalidDomain());

      // Check if the domain permits subdomains.
      if (!domain.subdomains && req.body.subdomain)
        return res.status(400).json(new Errors.SubdomainNotAllowed());

      // Format the subdomain to comply with URL standards.
      let subdomain = req.body.subdomain
        ? SubdomainFormatter(req.body.subdomain)
        : null;

      // Check if the subdomain exceeds the maximum length.
      if (subdomain && subdomain.length > 63)
        return res.status(400).json(new Errors.SubdomainTooLong());

      // Update the user's domain and subdomain.
      await user.update({ domain: domain.id, subdomain });

      // Send the user object.
      return res
        .status(200)
        .json(KVExtractor(user.toJSON(), OMITTED_USER_FIELDS, true));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.delete(
  // MARK: DELETE /api/users/me
  '/api/users/me',
  ReverifyIdentity(),
  SessionPermissionChecker(), // Require a standard browser session
  KillSwitch(Enums.KillSwitches.ACCOUNT_DELETE),
  async (
    req: Request,
    res: Response<
      Cumulonimbus.Structures.Success | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Mark the user's account as deleting.
      await req.user.update({ deletingAt: new Date() });
      await startAccountDeletionWorker(req.user);
      return res.status(202).json(new Success.DeleteUser());
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.delete(
  // MARK: DELETE /api/users/:id
  '/api/users/:id',
  ReverifyIdentity(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_ACCOUNTS),
  async (
    req: Request<{ id: string }>,
    res: Response<
      Cumulonimbus.Structures.Success | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Get the user.
      const user = await User.findByPk(req.params.id);

      // If the user does not exist, return a InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      // Mark the user's account as deleting.
      await user.update({ deletingAt: new Date() });
      await startAccountDeletionWorker(user, req.user);

      return res.status(202).json(new Success.DeleteUser());
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.delete(
  // MARK: DELETE /api/users
  '/api/users',
  ReverifyIdentity(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_ACCOUNTS),
  AutoTrim(),
  BodyValidator({
    ids: new ExtendedValidBodyTypes().array('string'),
  }),
  async (
    req: Request<{}, null, { ids: string[] }>,
    res: Response<
      Cumulonimbus.Structures.Success | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Check if they're attempting to delete more than 50 users
      if (req.body.ids.length > 50)
        return res.status(400).json(new Errors.BodyTooLarge());

      // Get the users.
      const { count, rows: users } = await User.findAndCountAll({
        where: { id: { [Op.in]: req.body.ids } },
      });

      // If there are no users, return a InvalidUser error.
      if (!count) return res.status(404).json(new Errors.InvalidUser());

      // Delete the users.
      await Promise.all(
        users.map(async (user) => {
          // Mark the user's account as deleting.
          await user.update({ deletingAt: new Date() });
          await startAccountDeletionWorker(user, req.user!);
        }),
      );

      logger.debug(
        `User ${req.user.username} (${req.user.id}) deleted ${count} users.`,
      );

      return res.status(202).json(new Success.DeleteUsers(count));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);
