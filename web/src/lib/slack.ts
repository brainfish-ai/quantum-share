/**
 * Slack integration utilities for the web app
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

export interface SlackContext {
  workspaceId: string;
  userId: string;
  target?: string; // channel or user ID
}

/**
 * Parse slack_context token from URL query parameters and remove it from the URL
 */
export function parseAndClearSlackContext(): string | null {
  const params = new URLSearchParams(window.location.search);
  const token = params.get('slack_context');

  if (token) {
    // Remove slack_context from URL without reload
    params.delete('slack_context');
    const newSearch = params.toString();
    const newUrl = newSearch
      ? `${window.location.pathname}?${newSearch}${window.location.hash}`
      : `${window.location.pathname}${window.location.hash}`;
    window.history.replaceState({}, '', newUrl);
  }

  return token;
}

/**
 * Verify a slack context token with the server
 */
export async function verifySlackContext(token: string): Promise<SlackContext | null> {
  try {
    const response = await fetch('/slack/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
    });

    if (!response.ok) {
      return null;
    }

    const data = await response.json();
    if (!data.valid || !data.workspace_id || !data.user_id) {
      return null;
    }

    return {
      workspaceId: data.workspace_id,
      userId: data.user_id,
      target: data.target,
    };
  } catch {
    return null;
  }
}

/** Why posting to Slack failed: the server's code, and Slack's own code for `slack_error`. */
export class SlackPostError extends Error {
  constructor(
    readonly code: string,
    readonly detail: string,
  ) {
    super(slackPostMessage(code, detail));
    this.name = 'SlackPostError';
  }
}

/** What to tell the person for each way a post can fail. */
export function slackPostMessage(code: string, detail = ''): string {
  switch (code) {
    case 'workspace_not_installed':
      return "Quantum Share isn't connected to this workspace yet. Ask an admin to add it from share.brainfish.ai/slack/install.";
    case 'workspace_reinstall_needed':
      return 'Quantum Share needs to be added to this workspace again. Ask an admin to add it from share.brainfish.ai/slack/install.';
    case 'token_used':
      return 'This Slack button has already been used. Run /qshare again in Slack.';
    case 'token_expired':
      return 'This Slack button has expired. Run /qshare again in Slack.';
    case 'invalid_token':
      return "This page wasn't opened from a working Slack button. Run /qshare again in Slack.";
    case 'not_found':
      return 'The secret is gone (opened or expired), so there is nothing to post. Create a new one.';
    case 'slack_error':
      return slackApiMessage(detail);
    default:
      return "Couldn't post to Slack. Copy the link and paste it yourself.";
  }
}

function slackApiMessage(slackCode: string): string {
  const copy = 'Copy the link and paste it yourself.';
  switch (slackCode) {
    case 'not_in_channel':
    case 'channel_not_found':
      return `Quantum Share can't post in this conversation. Invite @Quantum Share to it, or copy the link and paste it yourself. (Slack: ${slackCode})`;
    case 'missing_scope':
    case 'not_allowed_token_type':
      return `Quantum Share doesn't have permission to post here. Ask an admin to add it again from share.brainfish.ai/slack/install. (Slack: ${slackCode})`;
    case 'invalid_auth':
    case 'token_revoked':
    case 'account_inactive':
      return `Quantum Share's access to this workspace was removed. Ask an admin to add it again from share.brainfish.ai/slack/install. (Slack: ${slackCode})`;
    case 'is_archived':
      return `This channel is archived, so nothing can be posted to it. ${copy}`;
    case 'expired_url':
    case 'used_url':
      return `This Slack button can't post any more. Run /qshare again, or ${copy.toLowerCase()} (Slack: ${slackCode})`;
    case 'ratelimited':
      return 'Slack is busy. Wait a moment and try again.';
    default:
      return slackCode ? `Slack said "${slackCode}". ${copy}` : `Slack didn't accept the message. ${copy}`;
  }
}

/**
 * Post a secret link to Slack. Throws a SlackPostError with a message for people.
 */
export async function postToSlack(token: string, link: string): Promise<void> {
  const response = await fetch('/slack/post', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token, link }),
  });

  if (!response.ok) {
    let code = 'unknown';
    let detail = '';
    try {
      const body = (await response.json()) as { error?: unknown; message?: unknown };
      if (typeof body.error === 'string') code = body.error;
      if (typeof body.message === 'string') detail = body.message;
    } catch {
      // Not JSON: keep the generic message.
    }
    throw new SlackPostError(code, detail);
  }
}
