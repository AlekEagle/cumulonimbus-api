import { redisClient } from './app.js';
import RedisMessaging from './RedisMessaging.js';
import logger from './LogMachine.js';

let redisMessagingMachine: RedisMessaging;

function getRedisMessagingMachine(): RedisMessaging {
  if (!redisMessagingMachine) {
    logger.info('Initializing Redis messaging machine...');
    redisMessagingMachine = new RedisMessaging(redisClient);
    logger.info('Redis messaging machine initialized successfully.');
  }
  return redisMessagingMachine;
}

export default getRedisMessagingMachine();
