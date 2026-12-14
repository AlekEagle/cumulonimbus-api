import logger from './LogMachine.js';
import { extractToken, TokenPurpose } from './Token.js';

import type { RedisClientType } from 'redis';

export default class TokenBurner {
  protected burnCache: Map<string, boolean> = new Map();

  constructor(
    protected client: RedisClientType,
    public purpose: TokenPurpose,
  ) {
    logger.debug(
      `Initializing TokenBurner for ${TokenPurpose[this.purpose]} tokens.`,
    );

    if (!this.client.isOpen) {
      this.client.connect().catch((err) => {
        logger.error('Failed to connect to Redis client:', err);
      });
    }

    // Clear the burn cache for this token purpose in Redis.
    this.client.keys(`burned:${TokenPurpose[this.purpose]}:*`).then((keys) => {
      logger.debug(
        `Clearing burn cache for ${TokenPurpose[this.purpose]} tokens in Redis.`,
      );
      if (keys.length > 0) {
        this.client.del(keys);
      }
    });
  }

  public async isBurned(token: string): Promise<boolean> {
    if (!this.client.isOpen) throw new Error('Redis client is not connected');
    const extracted = extractToken(token);
    if (extracted.payload.purpose !== TokenPurpose[this.purpose]) {
      throw new Error(
        `Token purpose mismatch: expected ${this.purpose}, got ${extracted.payload.purpose}`,
      );
    }
    const cacheKey = `burned:${TokenPurpose[this.purpose]}:${extracted.payload.jti}`;
    if (this.burnCache.has(cacheKey)) {
      return this.burnCache.get(cacheKey)!;
    }
    const result =
      (await this.client.get(
        `burned:${TokenPurpose[this.purpose]}:${extracted.payload.jti}`,
      )) !== null;
    this.burnCache.set(cacheKey, result);
    return result;
  }

  public async burn(token: string): Promise<void> {
    if (!this.client.isOpen) throw new Error('Redis client is not connected');
    const extracted = extractToken(token);
    if (extracted.payload.purpose !== TokenPurpose[this.purpose]) {
      throw new Error(
        `Token purpose mismatch: expected ${this.purpose}, got ${extracted.payload.purpose}`,
      );
    }

    await this.client.set(
      `burned:${TokenPurpose[this.purpose]}:${extracted.payload.jti}`,
      '1',
    );
    this.burnCache.set(
      `burned:${TokenPurpose[this.purpose]}:${extracted.payload.jti}`,
      true,
    );
  }
}
