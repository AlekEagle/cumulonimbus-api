import GlobalKillSwitches from '../DB/GlobalKillSwitches.js';
import { Enums } from 'cumulonimbus-types';
import logger from './LogMachine.js';

export type KillSwitch<T extends Enums.KillSwitches = Enums.KillSwitches> = {
  id: T;
  name: (keyof typeof Enums.KillSwitches)[T];
  state: boolean;
};

export type KillSwitchList = Array<KillSwitch>;

// Find or create all the kill switches in the database and log their state
export async function initKillSwitches() {
  logger.info('Initializing kill switches...');
  // Filter out the enum keys that are not numbers
  for (const killSwitch in Object.keys(Enums.KillSwitches).filter(
    (v) => !isNaN(Number(v)),
  )) {
    await GlobalKillSwitches.findOrCreate({
      where: { id: killSwitch },
    }).then(([killSwitchDB, created]) => {
      if (created) {
        logger.info(
          `KillSwitch ${Enums.KillSwitches[killSwitch]}(${killSwitch}): ${killSwitchDB.state}`,
        );
      } else {
        logger.info(
          `KillSwitch ${Enums.KillSwitches[killSwitch]}(${killSwitch}): ${killSwitchDB.state}`,
        );
      }
    });
  }
  logger.info('All kill switches initialized.');
}

// Set the state of a kill switch in the database and cache
export async function setKillSwitch(
  killSwitch: Enums.KillSwitches,
  state: boolean,
): Promise<KillSwitchList> {
  if (Enums.KillSwitches[killSwitch] === undefined) {
    throw new Error('Invalid kill switch');
  }
  await GlobalKillSwitches.upsert({ id: killSwitch, state });
  logger.info(
    `KillSwitch ${Enums.KillSwitches[killSwitch]}(${killSwitch}) set to: ${state}`,
  );
  return await getKillSwitches();
}

// Get the state of a kill switch from the cache
export async function getKillSwitch(
  killSwitch: Enums.KillSwitches,
): Promise<boolean> {
  return (await GlobalKillSwitches.findByPk(killSwitch))!.state;
}

// Get all the kill switches from the cache
export async function getKillSwitches(): Promise<KillSwitchList> {
  return (await GlobalKillSwitches.findAll())
    .map((ks) => {
      return {
        id: ks.id,
        name: Enums.KillSwitches[ks.id],
        state: ks.state,
      };
    })
    .sort((a, b) => a.id - b.id);
}
