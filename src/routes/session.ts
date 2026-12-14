import { app, ratelimitStore } from '../utils/app.js';
import logger from '../utils/LogMachine.js';
import { Errors, Success } from '../utils/TemplateResponses.js';
import User from '../DB/User.js';
import AutoTrim from '../middleware/AutoTrim.js';
import {
  extractToken,
  generateSessionToken,
  nameSession,
} from '../utils/Token.js';
import SessionChecker from '../middleware/SessionChecker.js';
import BodyValidator, {
  ExtendedValidBodyTypes,
} from '../middleware/BodyValidator.js';
import LimitOffset from '../middleware/LimitOffset.js';
import KillSwitch from '../middleware/KillSwitch.js';
import { Enums } from 'cumulonimbus-types';
import {
  generateSecondFactorChallenge,
  type SecondFactorChallengeResponse,
  verifySecondFactor,
} from '../utils/SecondFactor.js';
import Ratelimit from '../middleware/Ratelimit.js';
import SecondFactor from '../DB/SecondFactor.js';
import Session from '../DB/Session.js';
import SessionPermissionChecker, {
  PermissionFlags,
  PermissionGroups,
} from '../middleware/SessionPermissionChecker.js';
import ReverifyIdentity from '../middleware/ReverifyIdentity.js';
import { MAX_PASSWORD_LENGTH_BYTES } from '../utils/Constants.js';

import { Request, Response } from 'express';
import Bcrypt from 'bcrypt';
import { Op } from 'sequelize';
import ms from 'ms';
import { randomUUID } from 'node:crypto';

logger.debug('Loading: Session Routes...');

app.post(
  // MARK: POST /api/login
  '/api/login',
  KillSwitch(Enums.KillSwitches.ACCOUNT_LOGIN),
  AutoTrim(['password']),
  BodyValidator({
    'username': new ExtendedValidBodyTypes().string(),
    'password': new ExtendedValidBodyTypes().string().notRequired(),
    'rememberMe': new ExtendedValidBodyTypes().boolean().notRequired(),
    '2fa': new ExtendedValidBodyTypes()
      .object({
        token: new ExtendedValidBodyTypes().string(),
        type: new ExtendedValidBodyTypes().string().notRequired(),
        code: new ExtendedValidBodyTypes().string().notRequired(),
        response: new ExtendedValidBodyTypes().object().notRequired(),
      })
      .notRequired(),
  }),
  Ratelimit({
    max: 4,
    window: ms('5m'),
    storage: ratelimitStore,
    bucket: 'session-create',
    ipAddrIsPreferredSubject: true,
  }),
  async (
    req: Request<
      {},
      {},
      | {
          username: string;
          password: string;
          rememberMe?: boolean;
        }
      | {
          'username': string;
          '2fa': SecondFactorChallengeResponse;
          'rememberMe'?: boolean;
        }
    >,
    res: Response<
      | Cumulonimbus.Structures.SuccessfulAuth
      | Cumulonimbus.Structures.SecondFactorChallenge
      | Cumulonimbus.Structures.Error
    >,
  ) => {
    // If the user is already logged in, return an InvalidSession error.
    if (req.user) return res.status(401).json(new Errors.InvalidSession());
    const sessionName =
        (req.headers['x-session-name'] as string) || nameSession(req),
      sessionID = randomUUID();

    // If request doesn't have a 2fa challenge OR password, return an error.
    if (
      (!('password' in req.body) || req.body.password.length === 0) &&
      !('2fa' in req.body)
    ) {
      return res.status(400).json(new Errors.MissingFields(['password']));
    }
    if ('password' in req.body) {
      try {
        // Find a user with the given username.
        const user = await User.findOne({
          where: {
            username: {
              [Op.iLike]: req.body.username
                .toLowerCase()
                .replace(/[_%\\]/g, '\\$&'),
            },
          },
        });

        // If no user was found, return an InvalidUser error.
        if (!user) return res.status(404).json(new Errors.InvalidUser());

        // If the user's account is marked as deleting, return an InvalidUser error.
        if (user.deletingAt)
          return res.status(404).json(new Errors.InvalidUser());

        // If the user is banned, return a Banned error.
        if (user.bannedAt) return res.status(403).json(new Errors.Banned());

        // Is the password longer than the maximum allowed length.
        if (
          Buffer.byteLength(req.body.password, 'utf-8') >
          MAX_PASSWORD_LENGTH_BYTES
        )
          return res.status(400).json(new Errors.BodyTooLarge());

        // Compare the given password with the user's password.
        if (!(await Bcrypt.compare(req.body.password, user.password)))
          return res.status(401).json(new Errors.InvalidPassword());

        if (
          (await SecondFactor.findAll({ where: { user: user.id } })).length !==
          0
        ) {
          return res
            .status(401)
            .json(await generateSecondFactorChallenge(user));
        }

        // Generate a new token for the user.
        const token = await generateSessionToken(
          user.id,
          sessionID,
          req.body.rememberMe,
        );

        // Create a new session for the user.
        await Session.create({
          id: sessionID,
          user: user.id,
          exp: new Date(token.data.payload.exp * 1000),
          name: sessionName,
        });

        logger.debug(`User ${user.username} (${user.id}) logged in.`);

        // Return a SuccessfulAuth response.
        return res.status(201).json({
          token: token.token,
          exp: new Date(token.data.payload.exp * 1000).toISOString(),
        });
      } catch (error) {
        logger.error(error);
        return res.status(500).json(new Errors.Internal());
      }
    } else {
      try {
        const uid = extractToken(req.body['2fa'].token).payload.sub,
          user = await User.findByPk(uid);
        if (!user) return res.status(404).json(new Errors.InvalidUser());
        if (user.deletingAt)
          return res.status(404).json(new Errors.InvalidUser());
        if (user.bannedAt) return res.status(403).json(new Errors.Banned());
        if (await verifySecondFactor(req.body['2fa'], user, res)) {
          // Generate a new token for the user.
          const token = await generateSessionToken(
            user.id,
            sessionID,
            req.body.rememberMe,
          );

          // Create a new session for the user.
          await Session.create({
            id: sessionID,
            user: user.id,
            exp: new Date(token.data.payload.exp * 1000),
            name: sessionName,
          });

          logger.debug(
            `User ${user.username} (${user.id}) logged in after solving 2FA challenge.`,
          );

          // Return a SuccessfulAuth response.
          return res.status(201).json({
            token: token.token,
            exp: new Date(token.data.payload.exp * 1000).toISOString(),
          });
        }
        // verifySecondFactor will handle sending the error response, we're done here.
        else return;
      } catch (error) {
        logger.error(error);
        return res.status(500).json(new Errors.Internal());
      }
    }
  },
);

app.post(
  // MARK: POST /api/users/me/sessions
  '/api/users/me/sessions',
  KillSwitch(Enums.KillSwitches.ACCOUNT_MODIFY),
  KillSwitch(Enums.KillSwitches.ACCOUNT_LOGIN),
  ReverifyIdentity(),
  AutoTrim(),
  SessionPermissionChecker(), // Require a standard browser session
  BodyValidator({
    name: 'string',
    permissionFlags: 'number',
    longLived: new ExtendedValidBodyTypes().boolean().notRequired(),
  }),
  Ratelimit({
    max: 4,
    window: ms('5m'),
    storage: ratelimitStore,
    bucket: 'session-create-scoped',
  }),
  async (
    req: Request<
      {},
      null,
      { name: string; permissionFlags: number; longLived?: boolean }
    >,
    res: Response<
      | Cumulonimbus.Structures.ScopedSessionCreate
      | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    if (req.user.deletingAt)
      return res.status(404).json(new Errors.InvalidUser());
    const sessionID = randomUUID();
    // Generate a new token for the user.
    const token = await generateSessionToken(
      req.user.id,
      sessionID,
      req.body.longLived || false,
    );

    if (req.body.permissionFlags < 0)
      return res.status(400).json(new Errors.InvalidPermissionFlags());

    // If the user is not staff but tried including staff permission flags, return an error.
    if (!req.user.staff && req.body.permissionFlags & PermissionGroups.STAFF)
      return res.status(400).json(new Errors.InvalidPermissionFlags());

    // Create a new session for the user.
    const session = await Session.create({
      id: sessionID,
      user: req.user.id,
      exp: new Date(token.data.payload.exp * 1000),
      name: req.body.name,
      permissionFlags: req.body.permissionFlags,
    });

    logger.debug(
      `User ${req.user.username} (${req.user.id}) created a new session ${req.body.name} (${session.id}).`,
    );

    // Return the new session.
    return res.status(201).json({
      token: token.token,
      id: session.id,
      exp: session.exp.toISOString(),
      name: session.name,
      permissionFlags: session.permissionFlags,
      usedAt: null,
      createdAt: session.createdAt.toISOString(),
      updatedAt: session.updatedAt.toISOString(),
    });
  },
);

app.get(
  // MARK: GET /api/users/me/sessions/me
  '/api/users/me/sessions/me',
  SessionChecker(),
  SessionPermissionChecker(PermissionFlags.SESSION_READ),
  async (
    req: Request,
    res: Response<
      Cumulonimbus.Structures.Session | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user || !req.session)
      return res.status(401).json(new Errors.InvalidSession());
    logger.debug(
      `User ${req.user.username} (${req.user.id}) requested their current session.`,
    );

    return res.status(200).json({
      id: req.session.id,
      exp: req.session.exp.toISOString(),
      name: req.session.name,
      permissionFlags: req.session.permissionFlags,
      usedAt: req.session.usedAt?.toISOString() || null,
      createdAt: req.session.createdAt.toISOString(),
      updatedAt: req.session.updatedAt.toISOString(),
    });
  },
);

app.get(
  // MARK: GET /api/users/me/sessions/:sid
  '/api/users/me/sessions/:sid',
  SessionChecker(),
  SessionPermissionChecker(PermissionFlags.SESSION_READ),
  async (
    req: Request<{ sid: string }>,
    res: Response<
      Cumulonimbus.Structures.Session | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    // Find the session with the given ID.
    const session = await Session.findOne({
      where: {
        user: req.user.id,
        id: req.params.sid,
      },
    });

    // If no session was found, return an InvalidSession error.
    if (!session) return res.status(404).json(new Errors.InvalidSession());

    logger.debug(
      `User ${req.user.username} (${req.user.id}) requested their session ${session.name} (${session.id}).`,
    );

    // Return the session.
    return res.status(200).json({
      id: session.id,
      exp: session.exp.toISOString(),
      name: session.name,
      permissionFlags: session.permissionFlags,
      usedAt: session.usedAt?.toISOString() || null,
      createdAt: session.createdAt.toISOString(),
      updatedAt: session.updatedAt.toISOString(),
    });
  },
);

app.patch(
  // MARK: PATCH /api/users/me/sessions/:sid
  '/api/users/me/sessions/:sid',
  SessionChecker(),
  SessionPermissionChecker(PermissionFlags.SESSION_MODIFY),
  BodyValidator({
    name: 'string',
  }),
  async (
    req: Request<{ sid: string }, null, { name: string }>,
    res: Response<
      Cumulonimbus.Structures.Session | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    if (req.body.name.length > 255)
      return res.status(400).json(new Errors.BodyTooLarge());
    try {
      const session = await Session.findOne({
        where: {
          user: req.user.id,
          id: req.params.sid,
        },
      });

      if (!session) return res.status(404).json(new Errors.InvalidSession());

      session.name = req.body.name;
      await session.save();

      logger.debug(
        `User ${req.user.username} (${req.user.id}) updated their session ${session.name} (${session.id}).`,
      );

      return res.status(200).json({
        id: session.id,
        exp: session.exp.toISOString(),
        name: session.name,
        permissionFlags: session.permissionFlags,
        usedAt: session.usedAt?.toISOString() || null,
        createdAt: session.createdAt.toISOString(),
        updatedAt: session.updatedAt.toISOString(),
      });
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.get(
  // MARK: GET /api/users/:uid/sessions/:sid
  '/api/users/:uid/sessions/:sid',
  SessionChecker(true),
  SessionPermissionChecker(PermissionFlags.STAFF_READ_SESSIONS),
  async (
    req: Request<{ uid: string; sid: string }>,
    res: Response<
      Cumulonimbus.Structures.Session | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Find the user with the given ID.
      const user = await User.findByPk(req.params.uid);

      // If no user was found, return an InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      // Find the session with the given ID.
      const session = await Session.findOne({
        where: {
          user: user.id,
          id: req.params.sid,
        },
      });

      // If no session was found, return an InvalidSession error.
      if (!session) return res.status(404).json(new Errors.InvalidSession());

      logger.debug(
        `User ${req.user.username} (${req.user.id}) requested user ${user.username} (${user.id})'s session ${session.name} (${session.id}).`,
      );

      // Return the session.
      return res.status(200).json({
        id: session.id,
        exp: session.exp.toISOString(),
        name: session.name,
        permissionFlags: session.permissionFlags,
        usedAt: session.usedAt?.toISOString() || null,
        createdAt: session.createdAt.toISOString(),
        updatedAt: session.updatedAt.toISOString(),
      });
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.patch(
  // MARK: PATCH /api/users/:uid/sessions/:sid
  '/api/users/:uid/sessions/:sid',
  SessionChecker(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_SESSIONS),
  BodyValidator({
    name: 'string',
  }),
  async (
    req: Request<{ uid: string; sid: string }>,
    res: Response<
      Cumulonimbus.Structures.Session | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Find the user with the given ID.
      const user = await User.findByPk(req.params.uid);

      // If no user was found, return an InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      // Find the session with the given ID.
      const session = await Session.findOne({
        where: {
          user: user.id,
          id: req.params.sid,
        },
      });

      // If no session was found, return an InvalidSession error.
      if (!session) return res.status(404).json(new Errors.InvalidSession());

      // Update the session's name.
      session.name = req.body.name;
      await session.save();

      logger.debug(
        `User ${req.user.username} (${req.user.id}) updated user ${user.username} (${user.id})'s session ${session.name} (${session.id}).`,
      );

      // Return the updated session.
      return res.status(200).json({
        id: session.id,
        exp: session.exp.toISOString(),
        name: session.name,
        permissionFlags: session.permissionFlags,
        usedAt: session.usedAt?.toISOString() || null,
        createdAt: session.createdAt.toISOString(),
        updatedAt: session.updatedAt.toISOString(),
      });
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.get(
  // MARK: GET /api/users/me/sessions
  '/api/users/me/sessions',
  SessionChecker(),
  SessionPermissionChecker(PermissionFlags.SESSION_READ),
  LimitOffset(0, 50),
  async (
    req: Request,
    res: Response<
      | Cumulonimbus.Structures.List<{ id: string; name: string }>
      | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    logger.debug(
      `User ${req.user.username} (${req.user.id}) requested their sessions.`,
    );

    const sessions = await Session.findAndCountAll({
      where: {
        user: req.user.id,
      },
      order: [['createdAt', 'DESC']],
      limit: req.limit,
      offset: req.offset,
    });

    // Return the user's sessions.
    return res.status(200).json({
      count: sessions.count,
      items: sessions.rows.map((session) => ({
        id: session.id,
        name: session.name,
      })),
    });
  },
);

app.get(
  // MARK: GET /api/users/:uid/sessions
  '/api/users/:uid/sessions',
  SessionChecker(true),
  SessionPermissionChecker(PermissionFlags.STAFF_READ_SESSIONS),
  LimitOffset(0, 50),
  async (
    req: Request<{ uid: string }, null, null>,
    res: Response<
      | Cumulonimbus.Structures.List<{ id: string; name: string }>
      | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Find the user with the given ID.
      const user = await User.findByPk(req.params.uid);

      // If no user was found, return an InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      const sessions = await Session.findAndCountAll({
        where: {
          user: user.id,
        },
        order: [['createdAt', 'DESC']],
        limit: req.limit,
        offset: req.offset,
      });

      logger.debug(
        `User ${req.user.username} (${req.user.id}) requested user ${user.username} (${user.id})'s sessions.`,
      );

      // Return the user's sessions.
      return res.status(200).json({
        count: sessions.count,
        items: sessions.rows.map((session) => ({
          id: session.id,
          name: session.name,
        })),
      });
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.delete(
  // MARK: DELETE /api/users/me/sessions/me
  '/api/users/me/sessions/me',
  KillSwitch(Enums.KillSwitches.ACCOUNT_MODIFY),
  SessionChecker(),
  SessionPermissionChecker(PermissionFlags.SESSION_MODIFY),
  async (
    req: Request,
    res: Response<
      Cumulonimbus.Structures.Success | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user || !req.session)
      return res.status(401).json(new Errors.InvalidSession());
    try {
      // Delete the current session.
      await req.session.destroy();

      logger.debug(
        `User ${req.user.username} (${req.user.id}) requested to remove their current session.`,
      );

      // Return a success.
      return res.status(200).json(new Success.DeleteSession());
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.delete(
  // MARK: DELETE /api/users/me/sessions/all
  '/api/users/me/sessions/all',
  KillSwitch(Enums.KillSwitches.ACCOUNT_MODIFY),
  SessionChecker(),
  SessionPermissionChecker(PermissionFlags.SESSION_MODIFY),
  async (
    req: Request,
    res: Response<
      Cumulonimbus.Structures.Success | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user || !req.session)
      return res.status(401).json(new Errors.InvalidSession());
    // Find the sessions that belong to the user.
    const { rows, count } = await Session.findAndCountAll({
      where: {
        user: req.user.id,
        ...{
          id: req.query['include-self']
            ? { [Op.ne]: null }
            : { [Op.ne]: req.session.id },
        },
      },
    });

    // Remove the sessions.
    await Promise.all(rows.map((session) => session.destroy()));

    logger.debug(
      `User ${req.user.username} (${
        req.user.id
      }) requested to remove all of their sessions. (they did${
        req.query['include-self'] ? '' : ' not'
      } include the current session)`,
    );

    // Return a success.
    return res.status(200).json(new Success.DeleteSessions(count));
  },
);

app.delete(
  // MARK: DELETE /api/users/:uid/sessions/all
  '/api/users/:uid/sessions/all',
  ReverifyIdentity(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_SESSIONS),
  async (
    req: Request<{ uid: string }>,
    res: Response<
      Cumulonimbus.Structures.Success | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Find the user with the given ID.
      const user = await User.findByPk(req.params.uid);

      // If no user was found, return an InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      // Find the user's sessions.
      const { count, rows } = await Session.findAndCountAll({
        where: {
          user: user.id,
        },
      });

      // Remove the sessions.
      await Promise.all(rows.map((session) => session.destroy()));

      logger.debug(
        `User ${req.user.username} (${req.user.id}) requested to remove all of user ${user.username} (${user.id})'s sessions.`,
      );

      // Return a success.
      return res.status(200).json(new Success.DeleteSessions(count));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.delete(
  // MARK: DELETE /api/users/me/sessions/:sid
  '/api/users/me/sessions/:sid',
  SessionChecker(),
  SessionPermissionChecker(PermissionFlags.SESSION_MODIFY),
  KillSwitch(Enums.KillSwitches.ACCOUNT_MODIFY),
  async (
    req: Request<{ sid: string }>,
    res: Response<
      Cumulonimbus.Structures.Success | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    // Find the session with the given ID.
    const session = await Session.findOne({
      where: {
        user: req.user.id,
        id: req.params.sid,
      },
    });

    // If no session was found, return an InvalidSession error.
    if (!session) return res.status(404).json(new Errors.InvalidSession());

    logger.debug(
      `User ${req.user.username} (${req.user.id}) requested to remove their session ${session.name} (${session.id}).`,
    );

    try {
      // Delete the session.
      await session.destroy();

      // Return a success.
      return res.status(200).json(new Success.DeleteSession());
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.delete(
  // MARK: DELETE /api/users/:uid/sessions/:sid
  '/api/users/:uid/sessions/:sid',
  SessionChecker(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_SESSIONS),
  async (
    req: Request<{ uid: string; sid: string }>,
    res: Response<
      Cumulonimbus.Structures.Success | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      // Find the user with the given ID.
      const user = await User.findByPk(req.params.uid);

      // If no user was found, return an InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      // Find the session with the given ID.
      const session = await Session.findOne({
        where: {
          user: user.id,
          id: req.params.sid,
        },
      });

      // If no session was found, return an InvalidSession error.
      if (!session) return res.status(404).json(new Errors.InvalidSession());

      await session.destroy();

      logger.debug(
        `User ${req.user.username} (${req.user.id}) requested to remove user ${user.username} (${user.id})'s session ${session.name} (${session.id}).`,
      );

      // Return a success.
      return res.status(200).json(new Success.DeleteSession());
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);

app.delete(
  // MARK: DELETE /api/users/me/sessions
  '/api/users/me/sessions',
  KillSwitch(Enums.KillSwitches.ACCOUNT_MODIFY),
  SessionChecker(),
  SessionPermissionChecker(PermissionFlags.SESSION_MODIFY),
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
    // Check if they are trying to remove more than 50 sessions.
    if (req.body.ids.length > 50)
      return res.status(400).json(new Errors.BodyTooLarge());

    // Remove the sessions.
    const { count, rows } = await Session.findAndCountAll({
      where: {
        user: req.user.id,
        id: {
          [Op.in]: req.body.ids,
        },
      },
    });

    await Promise.all(rows.map((session) => session.destroy()));

    logger.debug(
      `User ${req.user.username} (${req.user.id}) requested to remove ${count} of their sessions.`,
    );

    // Return a success.
    return res.status(200).json(new Success.DeleteSessions(count));
  },
);

app.delete(
  // MARK: DELETE /api/users/:uid/sessions
  '/api/users/:uid/sessions',
  SessionChecker(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_SESSIONS),
  BodyValidator({
    ids: new ExtendedValidBodyTypes().array('string'),
  }),
  async (
    req: Request<{ uid: string }, null, { ids: string[] }>,
    res: Response<
      Cumulonimbus.Structures.Success | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    // Check if they are trying to remove more than 50 sessions.
    if (req.body.ids.length > 50)
      return res.status(400).json(new Errors.BodyTooLarge());

    try {
      // Find the user with the given ID.
      const user = await User.findByPk(req.params.uid);

      // If no user was found, return an InvalidUser error.
      if (!user) return res.status(404).json(new Errors.InvalidUser());

      // Find all of the requested sessions.
      const { rows, count } = await Session.findAndCountAll({
        where: {
          user: user.id,
          id: {
            [Op.in]: req.body.ids,
          },
        },
      });

      // Delete the sessions.
      await Promise.all(rows.map((session) => session.destroy()));

      logger.debug(
        `User ${req.user.username} (${req.user.id}) requested to remove ${count} of user ${user.username} (${user.id})'s sessions.`,
      );

      // Return a success.
      return res.status(200).json(new Success.DeleteSessions(count));
    } catch (error) {
      logger.error(error);
      return res.status(500).json(new Errors.Internal());
    }
  },
);
