import RedisRatelimitStorage from './Ratelimit/Storage/Redis.js';

import { createClient } from 'redis';
import Express from 'express';

export const app = Express();

export const redisClient = createClient({
  socket: {
    host: process.env.REDIS_HOST,
    port: parseInt(process.env.REDIS_PORT, 10),
  },
  username: process.env.REDIS_USER,
  password: process.env.REDIS_PASS,
});

export let ratelimitStore = new RedisRatelimitStorage(redisClient);
