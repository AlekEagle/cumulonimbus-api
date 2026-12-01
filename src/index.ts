// Yummy yum yum imports, we love them

// In-house modules because we're cool like that
import './utils/Env.js';
import { app, ratelimitStore } from './utils/app.js';
import AuthProvider from './middleware/AuthProvider.js';
import Compression from './middleware/Compression.js';
import DevelopmentCORS from './middleware/DevelopmentCORS.js';
import DeviceDetector from './middleware/DeviceDetector.js';
import Domain from './DB/Domain.js';
import { Errors } from './utils/TemplateResponses.js';
import KillSwitch from './middleware/KillSwitch.js';
import initDBs from './DB/InitDBs.js';
import { Level } from './utils/Logger.js';
import logger from './utils/LogMachine.js';
import Ratelimit from './middleware/Ratelimit.js';
import BanHammer from './middleware/BanHammer.js';
import { startSafePruner } from './utils/StaleSessionPruner.js';
import { PORT, HOST, API_VERSION } from './utils/Constants.js';
import redisMessaging from './utils/RedisMessagingMachine.js';
import { initKillSwitches } from './utils/GlobalKillSwitches.js';

// Node modules that are huge and stinky and we don't want to look at them
// (JK we love the developers that made these awesome modules)
import { json } from 'express';
import ms from 'ms';

// Initialize the databases
await initDBs();

// Initialize the kill switches
await initKillSwitches();

// Handle Redis messaging errors
redisMessaging.onError((channel, error, message) => {
  logger.error(`Redis messaging error on channel ${channel}:`, error, message);
});
// Sync log level with Redis messaging
redisMessaging.on<{ level: Level }>('loglevel', (payload, channel) => {
  console.log(
    'Received loglevel change from instance:',
    payload.from,
    'with level:',
    Level[payload.data.level],
    'on channel:',
    channel,
  );
  logger.logLevel = payload.data.level;
});

// Remove the X-Powered-By header because it's stinky and we don't like it
app.disable('x-powered-by');

// Set up Cloudflare trust proxy
await import('./utils/CloudflareProxyTrust.js');

// Bloat the express instance with middleware
app.use(
  DevelopmentCORS(),
  Compression(),
  DeviceDetector(),
  json(),
  AuthProvider(),
  Ratelimit({
    storage: ratelimitStore,
    bucket: 'global',
  }),
  BanHammer(),
  KillSwitch(),
);

// Start the safe pruner to prune stale sessions every hour
startSafePruner(ms('1h'));

// Cute little hello world endpoint
app.all('/api/', (_, res) => {
  res.json({ hello: 'world', version: API_VERSION });
});
// Invoke the route importer
await import('./routes/index.js');

// Handle any errors that come from Express (apparently this doesn't feel the need to capture Multer errors.)
app.use((err: any, _: any, res: any, __: any) => {
  logger.error('Express error handler caught an error:', err);
  return res.status(500).json(new Errors.Internal());
  // No need to call next, we've handled everything we could possibly encounter here.
});

// listen to things from stuff and things
app.listen(PORT, HOST, () => {
  logger.info(`Listening on ${HOST}:${PORT}.`);
});

// Check if the default Domain exists, if not create it
const defaultDomain = await Domain.findByPk(process.env.DEFAULT_DOMAIN);
if (!defaultDomain) {
  await Domain.create({
    id: process.env.DEFAULT_DOMAIN,
    subdomains: false,
  });
  logger.info(
    `Default domain ${process.env.DEFAULT_DOMAIN} created in database.`,
  );
}
