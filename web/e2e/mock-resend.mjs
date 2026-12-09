// A stand-in for the Resend API in e2e tests. POST /emails records a message, GET /emails
// lists them and DELETE /emails clears them. Point RESEND_API_URL at http://127.0.0.1:4010/emails.
import { createServer } from 'node:http';

const port = Number(process.env.MOCK_RESEND_PORT ?? 4010);
let sent = [];

createServer((req, res) => {
  const reply = (status, body) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
  };
  if (req.url !== '/emails') return reply(404, { message: 'not found' });
  if (req.method === 'GET') return reply(200, sent);
  if (req.method === 'DELETE') {
    sent = [];
    return reply(200, {});
  }
  if (req.method !== 'POST') return reply(405, { message: 'method not allowed' });

  let raw = '';
  req.on('data', (chunk) => (raw += chunk));
  req.on('end', () => {
    if (req.headers.authorization !== 'Bearer test') return reply(401, { message: 'bad key' });
    const message = JSON.parse(raw);
    sent.push(message);
    reply(200, { id: `mock-${sent.length}` });
  });
}).listen(port, '127.0.0.1', () => console.log(`mock Resend on http://127.0.0.1:${port}/emails`));
