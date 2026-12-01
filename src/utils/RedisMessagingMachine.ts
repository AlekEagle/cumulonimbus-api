import RedisMessaging from './RedisMessaging.js';
import logger from './LogMachine.js';

let redisMessagingMachine: RedisMessaging;

function getRedisMessagingMachine(): RedisMessaging {
  if (!redisMessagingMachine) {
    logger.info('Initializing Redis messaging machine...');
    redisMessagingMachine = new RedisMessaging({
      host: process.env.REDIS_HOST,
      port: parseInt(process.env.REDIS_PORT, 10),
      user: process.env.REDIS_USER,
      pass: process.env.REDIS_PASS,
    });
    logger.info('Redis messaging machine initialized successfully.');
  }
  return redisMessagingMachine;
}

export default getRedisMessagingMachine();
