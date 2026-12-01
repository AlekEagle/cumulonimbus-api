import { app } from './app.js';
import logger from './LogMachine.js';

// Expect the environment variables to be initialized already.

if (process.env.ENV === 'production') {
  if (process.env.OVERRIDE_CLOUDFLARE_TRUST_PROXY) {
    const overrideIPs = process.env.OVERRIDE_CLOUDFLARE_TRUST_PROXY.split(',')
      .map((ip) => ip.trim())
      .filter(Boolean);
    logger.info(
      `Overriding Cloudflare trust proxy with IPs: ${overrideIPs.join(', ')}`,
    );
    app.set('trust proxy', overrideIPs);
  } else {
    try {
      logger.info('Fetching Cloudflare IP ranges...');
      const cloudflareIPRanges: {
        result: {
          ipv4_cidrs: string[];
          ipv6_cidrs: string[];
        };
        success: boolean;
        errors?: any[];
        messages?: string[];
      } = await (
        await fetch('https://api.cloudflare.com/client/v4/ips')
      ).json();
      logger.debug('Cloudflare IP ranges fetched successfully.');

      if (!cloudflareIPRanges.success) {
        throw new Error(
          cloudflareIPRanges.messages?.join(', ') ??
            'Failed to fetch Cloudflare IP ranges.',
        );
      }

      // Trust Cloudflare's IP ranges as proxies in production
      app.set('trust proxy', [
        'loopback',
        ...cloudflareIPRanges.result.ipv4_cidrs,
        ...cloudflareIPRanges.result.ipv6_cidrs,
      ]);
    } catch (error) {
      logger.error('Failed to fetch Cloudflare IP ranges:', error);
      process.exit(1);
    }
  }
} else {
  logger.info(
    'Non-production environment, not setting Cloudflare trust proxy.',
  );
}
