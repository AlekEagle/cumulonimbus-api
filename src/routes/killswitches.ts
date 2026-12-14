import { app } from '../utils/app.js';
import logger from '../utils/LogMachine.js';
import { Errors } from '../utils/TemplateResponses.js';
import ReverifyIdentity from '../middleware/ReverifyIdentity.js';
import { setKillSwitch, getKillSwitches } from '../utils/GlobalKillSwitches.js';
import { Enums } from 'cumulonimbus-types';
import SessionPermissionChecker, {
  PermissionFlags,
} from '../middleware/SessionPermissionChecker.js';
import SessionChecker from '../middleware/SessionChecker.js';

import { Request, Response } from 'express';

logger.debug('Loading: Kill switches Route...');

app.get(
  // MARK: GET /api/killswitches
  '/api/killswitches',
  SessionChecker(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_KILLSWITCHES),
  async (
    req: Request,
    res: Response<
      | Cumulonimbus.Structures.List<Cumulonimbus.Structures.KillSwitch>
      | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      const killSwitches = await getKillSwitches();

      logger.debug(
        `User ${req.user.username} (${req.user.id}) fetched kill switches`,
      );

      res.status(200).json({
        count: killSwitches.length,
        items: killSwitches,
      });
    } catch (e) {
      logger.error(e);
      res.status(500).json(new Errors.Internal());
    }
  },
);

app.put(
  // MARK: PUT /api/killswitches/:id
  '/api/killswitches/:id',
  ReverifyIdentity(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_KILLSWITCHES),
  async (
    req: Request<{ id: string }>,
    res: Response<
      | Cumulonimbus.Structures.List<Cumulonimbus.Structures.KillSwitch>
      | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      const killSwitch = Number(req.params.id);

      logger.info(
        `User ${req.user.username} (${req.user.id}) enabled kill switch ${Enums.KillSwitches[killSwitch]}(${killSwitch})`,
      );

      const result = await setKillSwitch(killSwitch, true);

      res.status(200).json({
        count: result.length,
        items: result,
      });
    } catch (e) {
      logger.error(e);
      res.status(500).json(new Errors.Internal());
    }
  },
);

app.delete(
  // MARK: DELETE /api/killswitches/:id
  '/api/killswitches/:id',
  ReverifyIdentity(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_KILLSWITCHES),
  async (
    req: Request<{ id: string }>,
    res: Response<
      | Cumulonimbus.Structures.List<Cumulonimbus.Structures.KillSwitch>
      | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      const killSwitch = Number(req.params.id);

      logger.info(
        `User ${req.user.username} (${req.user.id}) disabled kill switch ${Enums.KillSwitches[killSwitch]}(${killSwitch})`,
      );

      const result = await setKillSwitch(killSwitch, false);

      res.status(200).json({
        count: result.length,
        items: result,
      });
    } catch (e) {
      logger.error(e);
      res.status(500).json(new Errors.Internal());
    }
  },
);

app.delete(
  // MARK: DELETE /api/killswitches
  '/api/killswitches',
  ReverifyIdentity(true),
  SessionPermissionChecker(PermissionFlags.STAFF_MODIFY_KILLSWITCHES),
  async (
    req: Request,
    res: Response<
      | Cumulonimbus.Structures.List<Cumulonimbus.Structures.KillSwitch>
      | Cumulonimbus.Structures.Error
    >,
  ) => {
    if (!req.user) return res.status(401).json(new Errors.InvalidSession());
    try {
      logger.info(
        `User ${req.user.username} (${req.user.id}) disabled all kill switches`,
      );

      await Promise.all(
        Object.keys(Enums.KillSwitches)
          .filter((a) => !isNaN(Number(a)))
          .map((key) => setKillSwitch(Number(key), false)),
      );

      const result = await getKillSwitches();

      res.status(200).json({
        count: result.length,
        items: result,
      });
    } catch (e) {
      logger.error(e);
      res.status(500).json(new Errors.Internal());
    }
  },
);
