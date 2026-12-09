/**
 * Slack integration utilities for the web app
 */

import { api } from './api';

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
    const response = await fetch(`${api.base}/slack/verify`, {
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

/**
 * Post a secret link to Slack
 */
export async function postToSlack(token: string, link: string): Promise<void> {
  const response = await fetch(`${api.base}/slack/post`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token, link }),
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(text || 'Failed to post to Slack');
  }
}
