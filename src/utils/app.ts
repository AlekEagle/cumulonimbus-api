import Express from 'express';
import RedisRatelimitStorage from './Ratelimit/Storage/Redis.js';

export const app = Express();

export let ratelimitStore = new RedisRatelimitStorage({
  host: process.env.REDIS_HOST,
  port: parseInt(process.env.REDIS_PORT, 10),
  user: process.env.REDIS_USER,
  pass: process.env.REDIS_PASS,
});
