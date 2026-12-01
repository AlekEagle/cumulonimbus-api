import logger from '../utils/LogMachine.js';
import { transport, init } from './index.js';
import parseTemplate from '../utils/TemplateParser.js';

await init();

export async function sendBannedNotice(
  to: string,
  username: string,
  reason: string,
): Promise<{ success: boolean; error?: Error }> {
  try {
    const { html, text, subject } = await parseTemplate('BannedNotice', {
      to,
      username,
      reason,
      frontendBaseUrl: process.env.FRONTEND_BASE_URL,
      smtpFromDomain: process.env.SMTP_FROM.split('@')[1],
    });
    await transport!.sendMail({
      to,
      subject,
      html,
      text,
    });
    return { success: true };
  } catch (err) {
    logger.error('Failed to send banned notice email', err);
    return { success: false, error: err as Error };
  }
}
