import logger from '../utils/LogMachine.js';
import { transport, init } from './index.js';
import type User from '../DB/User.js';
import parseTemplate from '../utils/TemplateParser.js';

await init();

export async function sendFilesDeletionFailureEmail(
  user: User,
  staff?: User,
): Promise<{ success: boolean; error?: Error }> {
  try {
    if (!staff) {
      const { html, text, subject } = await parseTemplate(
        'FilesDeletionFailureUser',
        {
          to: user.email,
          username: user.username,
        },
      );
      await transport!.sendMail({
        to: user.email,
        subject,
        html,
        text,
      });
    }
    const { html, text, subject } = await parseTemplate(
      'FilesDeletionFailureStaff',
      {
        userId: user.id,
        userEmail: user.email,
      },
    );
    await transport!.sendMail({
      to: process.env.SMTP_USER, // The SMTP_USER is likely to be the email address of the system administrator
      subject,
      html,
      text,
    });
    return { success: true };
  } catch (error) {
    logger.error('Failed to send files deletion failure email', error);
    return { success: false, error: error as Error };
  }
}
