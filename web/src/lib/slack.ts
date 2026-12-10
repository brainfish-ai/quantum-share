/**
 * Slack helpers for the web app: reading a Slack request-flow link's rejection. Nothing here posts to Slack.
 */
import { ApiError } from './api';

/**
 * When the server refuses a Slack request-flow token, the reason for the /expired page; null for
 * anything else. A failed or missing human check is a 403 too, but the link still works, so the
 * page shows it in place rather than calling the link used or invalid.
 */
export function slackTokenRejection(err: unknown): 'used' | 'invalid' | null {
  if (!(err instanceof ApiError) || err.status !== 403) return null;
  if (err.code.startsWith('turnstile')) return null;
  return err.code === 'token_used' ? 'used' : 'invalid';
}

/** The message for a human-check refusal, which the server words for developers. */
export function humanCheckMessage(err: unknown): string | null {
  if (!(err instanceof ApiError) || err.status !== 403) return null;
  if (err.code === 'turnstile_required') {
    return "This secret needs a human check before it opens, and this server doesn't have one turned on. Ask whoever runs it to set up Turnstile.";
  }
  if (err.code.startsWith('turnstile')) return "The human check didn't pass. Try again.";
  return null;
}
