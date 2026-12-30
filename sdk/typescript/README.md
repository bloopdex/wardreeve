# wardreeve-client for TypeScript and JavaScript

```sh
npm install https://github.com/bloopdex/wardreeve/releases/download/v1.0.0-beta.3/wardreeve-client-1.0.0-beta.3.tgz
```

```ts
import { Client } from 'wardreeve-client';

const wardreeve = new Client('https://id.example.com/t/acme', { clientID, clientSecret, audience: 'https://docs.example.com' });
const decision = await wardreeve.check({ token, action: 'read', resource: { type: 'docs.document', id: '1' } });
if (!decision.allowed) { /* ... */ }
```

For servers only: a client secret does not belong in a browser. See
[the overview of all libraries](https://github.com/bloopdex/wardreeve/tree/main/sdk) and `example/app.ts`.
