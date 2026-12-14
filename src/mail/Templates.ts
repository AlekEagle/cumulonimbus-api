import logger from '../utils/LogMachine.js';
import { transport, init } from './index.js';
import type User from '../DB/User.js';
import parseTemplate from '../utils/TemplateParser.js';

await init();

export async function sendAccountDeletionFailureEmail(
  user: User,
  staffInitiated?: User,
): Promise<{ success: boolean; error?: Error }> {
  try {
    if (!staffInitiated) {
      const { html, text, subject } = await parseTemplate(
        'AccountDeletionFailureUser',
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
      'AccountDeletionFailureStaff',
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
    logger.error('Failed to send account deletion failure email', error);
    return { success: false, error: error as Error };
  }
}

export async function sendAccountDeletionSuccessEmail(
  user: User,
  staffInitiated: boolean = false,
): Promise<{ success: boolean; error?: Error }> {
  try {
    const { html, text, subject } = await parseTemplate(
      'AccountDeletionSuccess',
      {
        username: user.username,
        userEmail: user.email,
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
    logger.error('Failed to send account deletion success email', error);
    return { success: false, error: error as Error };
  }
}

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

export async function sendVerificationEmail(
  to: string,
  username: string,
  verificationToken: string,
): Promise<{ success: boolean; error?: Error }> {
  const url = `${process.env.FRONTEND_BASE_URL}/verify?token=${verificationToken}`;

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
    return { success: true };
  } catch (err) {
    logger.error('Failed to send verification email', err);
    return {
      success: false,
      error: err as Error,
    };
  }
}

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

export async function sendPasswordResetRequest(
  user: User,
  resetToken: string,
): Promise<{ success: boolean; error?: Error }> {
  try {
    const { html, text, subject } = await parseTemplate(
      'PasswordResetRequest',
      {
        username: user.username,
        to: user.email,
        resetUrl: `${process.env.FRONTEND_BASE_URL}/auth/reset-password?token=${resetToken}&username=${user.username}`,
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
    logger.error('Failed to send password reset request email', error);
    return { success: false, error: error as Error };
  }
}

export async function sendPasswordResetCompleteEmail(
  user: User,
): Promise<{ success: boolean; error?: Error }> {
  try {
    const { html, text, subject } = await parseTemplate(
      'PasswordResetComplete',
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
    return { success: true };
  } catch (error) {
    logger.error('Failed to send password reset complete email', error);
    return { success: false, error: error as Error };
  }
}

export async function sendAccountBackupCodeUsedEmail(
  user: User,
): Promise<{ success: boolean; error?: Error }> {
  try {
    const { html, text, subject } = await parseTemplate(
      'AccountBackupCodeUsed',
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
    return { success: true };
  } catch (error) {
    logger.error('Failed to send account backup code used email', error);
    return { success: false, error: error as Error };
  }
}
