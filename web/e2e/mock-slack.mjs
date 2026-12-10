#!/usr/bin/env node
/**
 * Mock Slack API server for e2e tests
 * Records API calls and returns canned responses
 */

import { createServer } from 'node:http';

const PORT = 4011;
const store = {
  messages: [],
  conversations: [],
};

function respond(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

const server = createServer((req, res) => {
  let body = '';
  req.on('data', (chunk) => { body += chunk; });
  req.on('end', () => {
    const url = new URL(req.url, `http://localhost:${PORT}`);
    
    // OAuth token exchange
    if (url.pathname === '/api/oauth.v2.access' && req.method === 'POST') {
      const params = new URLSearchParams(body);
      // A code of "team:<id>" installs that team, so a test can have a workspace of its own.
      const code = params.get('code') ?? '';
      const team = code.startsWith('team:') ? code.slice(5) : 'T123TEST';
      respond(res, 200, {
        ok: true,
        access_token: 'xoxb-test-bot-token',
        team: { id: team, name: 'Test Workspace' },
        bot_user_id: 'U123BOT',
        authed_user: { id: 'U123USER' },
      });
      return;
    }

    // A slash command's response_url: posts into the conversation the command came from.
    // Recorded with channel "response:<id>"; an id starting with "expired" answers like Slack does
    // after 30 minutes.
    if (url.pathname.startsWith('/response/') && req.method === 'POST') {
      const id = url.pathname.slice('/response/'.length);
      if (id.startsWith('expired')) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('expired_url');
        return;
      }
      const data = JSON.parse(body);
      store.messages.push({ channel: `response:${id}`, text: data.text, response_type: data.response_type, unfurl_links: data.unfurl_links, ts: `${Date.now()}.000000` });
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('ok');
      return;
    }

    // Post message (for DMs). A channel starting with CNOTIN fails as if the bot weren't in it.
    if (url.pathname === '/api/chat.postMessage' && req.method === 'POST') {
      const data = JSON.parse(body);
      if (String(data.channel).startsWith('CNOTIN')) {
        respond(res, 200, { ok: false, error: 'not_in_channel' });
        return;
      }
      const record = {
        channel: data.channel,
        text: data.text,
        blocks: data.blocks,
        thread_ts: data.thread_ts,
        ts: `${Date.now()}.000000`,
      };
      store.messages.push(record);
      
      respond(res, 200, {
        ok: true,
        channel: data.channel,
        ts: record.ts,
        message: {
          text: data.text,
          blocks: data.blocks,
        },
      });
      return;
    }

    // Open conversation (DM)
    if (url.pathname === '/api/conversations.open' && req.method === 'POST') {
      const data = JSON.parse(body);
      const channel = `D${data.users}`;
      store.conversations.push({ channel, users: data.users });
      
      respond(res, 200, {
        ok: true,
        channel: { id: channel },
      });
      return;
    }

    // Get recorded messages (test helper endpoint)
    if (url.pathname === '/test/messages' && req.method === 'GET') {
      respond(res, 200, store.messages);
      return;
    }

    // Clear recorded data (test helper endpoint)
    if (url.pathname === '/test/reset' && req.method === 'POST') {
      store.messages = [];
      store.conversations = [];
      respond(res, 200, { ok: true });
      return;
    }

    respond(res, 404, { ok: false, error: 'not_found' });
  });
});

server.listen(PORT, () => {
  console.log(`Mock Slack API listening on http://localhost:${PORT}`);
});
