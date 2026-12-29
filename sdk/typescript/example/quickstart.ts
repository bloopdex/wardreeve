// Gives a person a document and asks whether they may read it.
import { Client } from 'wardreeve-client';

const wardreeve = new Client(process.env.WARDREEVE_ISSUER!, {
  clientID: process.env.WARDREEVE_CLIENT_ID!,
  clientSecret: process.env.WARDREEVE_CLIENT_SECRET!,
});
const person = process.env.WARDREEVE_PERSON!; // the ID of a user, as in "sub"

await wardreeve.write('docs', {
  add: [{ object: { type: 'docs.document', id: '1' }, relation: 'owner', subject: { type: 'user', id: person } }],
});

// Throws if there is no answer: an error is never a permit.
const decision = await wardreeve.check({
  principal: person, // or token: the access token that came with a request
  action: 'read',
  resource: { type: 'docs.document', id: '1' },
});
console.log('allowed:', decision.allowed, decision.reason);
