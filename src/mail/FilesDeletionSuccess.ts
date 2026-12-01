import logger from '../utils/LogMachine.js';
import { transport, init } from './index.js';
import type User from '../DB/User.js';
import parseTemplate from '../utils/TemplateParser.js';

await init();

export async function sendFilesDeletionSuccessEmail(
  user: User,
  staffInitiated: boolean = false,
): Promise<{ success: boolean; error?: Error }> {
  try {
    const { html, text, subject } = await parseTemplate(
      'FilesDeletionSuccess',
      {
        to: user.email,
        username: user.username,
        staffInitiated,
      },
    );
    await transport!.sendMail({
      to: user.email,
      subject,
      html,
      text,
    });
    return { success: true };
  } catch (error) {
    logger.error('Failed to send files deletion success email', error);
    return { success: false, error: error as Error };
  }
}
