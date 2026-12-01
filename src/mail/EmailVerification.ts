import logger from '../utils/LogMachine.js';
import { transport, init } from './index.js';
import {
  generateEmailVerificationToken,
  TokenStructure,
} from '../utils/Token.js';
import parseTemplate from '../utils/TemplateParser.js';

await init();

export default async function sendVerificationEmail(
  to: string,
  username: string,
  id: string,
): Promise<
  | {
      success: true;
      token: string;
      tokenData: TokenStructure;
      error: undefined;
    }
  | {
      success: false;
      error: Error;
      token: undefined;
      tokenData: undefined;
    }
> {
  const { token, data } = await generateEmailVerificationToken(id, to),
    url = `${process.env.FRONTEND_BASE_URL}/verify?token=${token}`;

  try {
    const { html, text, subject } = await parseTemplate('EmailVerification', {
      to,
      username,
      url,
    });
    await transport!.sendMail({
      to,
      subject,
      html,
      text,
    });
    return { success: true, token, tokenData: data, error: undefined };
  } catch (err) {
    logger.error('Failed to send verification email', err);
    return {
      success: false,
      error: err as Error,
      token: undefined,
      tokenData: undefined,
    };
  }
}
