# Recipes

Short, tested ways to put befog where personal data usually leaks. Every recipe uses `createBefog()` or `befog()` from the package; options are described in the [README](../README.md#-api).

## Loggers

### pino

`hooks.logMethod` sees every argument of every log call, so both the object and the message are masked:

```js
import pino from 'pino';
import { createBefog } from 'befog';

const fog = createBefog();

export const logger = pino({
  hooks: {
    logMethod(args, method) {
      return method.apply(
        this,
        args.map((arg) => fog.befog(arg)),
      );
    },
  },
});

logger.info({ user: { email: 'jane@acme.com' } }, 'login for bob@acme.io');
// {"level":30,...,"user":{"email":"[EMAIL]"},"msg":"login for [EMAIL]"}
logger.error(new Error('failed for dan@acme.io'));
// {"level":50,...,"err":{"type":"Error","message":"failed for [EMAIL]","stack":"Error: failed for [EMAIL]\n ..."}}
```

Bindings given to `logger.child({ ... })` do not go through hooks; mask them where you create the child: `logger.child(fog.befog(bindings))`.

### winston

Add befog as the first format, before anything that turns the entry into text:

```js
import winston from 'winston';
import { befog } from 'befog';

const mask = winston.format((info) => befog(info));

export const logger = winston.createLogger({
  format: winston.format.combine(mask(), winston.format.json()),
  transports: [new winston.transports.Console()],
});
```

befog keeps winston's symbol keys (`Symbol.for('level')`) as they are.

### console

```js
import { befog } from 'befog';

for (const level of ['log', 'info', 'warn', 'error', 'debug']) {
  const original = console[level].bind(console);
  console[level] = (...args) => original(...args.map((arg) => befog(arg)));
}
```

## Error tracking

### Sentry

```js
import * as Sentry from '@sentry/node';
import { befog } from 'befog';

Sentry.init({
  dsn: process.env.SENTRY_DSN,
  beforeSend: (event) => befog(event),
  beforeBreadcrumb: (breadcrumb) => befog(breadcrumb),
});
```

The same works for any tool with a hook that receives the event before it is sent.

### Your own error responses

`befog(error)` returns a copy of the same class with the message, stack, `cause` and custom fields masked:

```js
app.use((err, req, res, next) => {
  logger.error(befog(err));
  res.status(500).json({ error: 'Something went wrong' });
});
```

## HTTP servers

### Express: log requests without personal data

```js
import { createBefog } from 'befog';

const fog = createBefog();

app.use((req, res, next) => {
  logger.info(fog.befog({ method: req.method, url: req.originalUrl, headers: req.headers, body: req.body }));
  next();
});
```

`authorization`, `cookie` and other credential headers are masked by name; emails, tokens and IDs in the URL and body are masked by format.

## AI models

### Mask a prompt, restore the answer

```js
import { mask } from 'befog';

const { value, restore } = mask(ticket.text);
const response = await client.messages.create({
  model: 'claude-sonnet-5-5',
  max_tokens: 1024,
  messages: [{ role: 'user', content: `Summarise this support ticket:\n\n${value}` }],
});
const summary = restore(response.content[0].text);
```

### Structured output and tool calls

`mask()` and `restore()` work on objects too, so a whole conversation or a tool call's arguments can go through them:

```js
const { value: messages, restore } = mask(conversation);
const reply = await callModel(messages);
const toolInput = restore(reply.toolCall.input); // real values again, only on your side
```

### An edge proxy (Cloudflare Workers, Vercel, Deno Deploy)

befog has no Node-only imports, so it runs in edge runtimes as is:

```js
import { mask } from 'befog';

export default {
  async fetch(request, env) {
    const { prompt } = await request.json();
    const { value, restore } = mask(prompt);
    const answer = await askModel(value, env); // your call to the model provider
    return Response.json({ answer: restore(answer) });
  },
};
```

## Browsers

From a CDN, with no build step:

```html
<script type="module">
  import befog from 'https://esm.sh/befog@1';

  analytics.track('signup_failed', befog({ email: form.email.value, reason }));
</script>
```

A HAR file can be cleaned entirely in the browser, so it never leaves the user's computer:

```js
import { befogHar } from 'befog';

const clean = befogHar(await file.text()); // JSON text in, JSON text out
```

## Data and test fixtures

### Realistic fixtures from a production export

```sh
befog users.csv --mode fake --key "$BEFOG_KEY" > test/fixtures/users.csv
```

With the same key, the same email always becomes the same fake one, across files and runs, so joins between tables still work.

### Stable snapshots

```js
expect(befog(response, { mode: 'fake', key: 'snapshot' })).toMatchSnapshot();
```

### Database dumps

Clean a JSON or NDJSON export line by line:

```sh
mongoexport --collection users | befog --format ndjson > users.clean.ndjson
```

### Hashes for analytics

`hash` mode turns each value into a stable token, so you can count unique users or join tables without keeping the values:

```js
const fog = createBefog({ mode: 'hash', key: process.env.BEFOG_KEY });
fog.befog({ email: 'jane@acme.com' }); // { email: 'email_…' }, the same token every time
```
