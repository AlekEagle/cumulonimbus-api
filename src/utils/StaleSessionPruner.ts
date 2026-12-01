import User from '../DB/User.js';
import Session from '../DB/Session.js';
import logger from './LogMachine.js';

import { Op } from 'sequelize';

let safePruner: NodeJS.Timeout | undefined;

async function pruneAllStaleSessions(): Promise<void> {
  const users = await User.findAll();
  let pruned = 0;
  for (const user of users) {
    const staleSessions = await Session.findAndCountAll({
      where: {
        user: user.id,
        exp: {
          [Op.lt]: new Date(),
        },
      },
    });

    pruned += staleSessions.count;

    await Promise.all(
      staleSessions.rows.map((session) => {
        logger.debug(
          `Destroying ${user.username}'s (${user.id}) expired session: ${session.name} (${session.id})`,
        );
        return session.destroy();
      }),
    );
    logger.debug(
      `Pruned ${staleSessions.count} expired session(s) for user ${user.username} (${user.id})`,
    );
  }
  logger.info(`Pruned ${pruned} expired session(s)`);
  return;
}

export function startSafePruner(interval: number): boolean {
  const wasRunning = !!safePruner;
  if (safePruner) clearInterval(safePruner);
  safePruner = setInterval(pruneAllStaleSessions, interval);
  // Return true if the pruner was stopped when calling this function
  return !wasRunning;
}

export function stopSafePruner(): boolean {
  // If the pruner is already stopped, return false
  if (!safePruner) return false;
  clearInterval(safePruner);
  safePruner = undefined;
  return true;
}

export function isSafePrunerRunning(): boolean {
  return !!safePruner;
}

export function pruneStaleSessionsNow(): Promise<void> {
  return pruneAllStaleSessions();
}
