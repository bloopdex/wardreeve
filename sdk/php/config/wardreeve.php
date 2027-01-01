<?php

return [
    'issuer' => env('WARDREEVE_ISSUER'), // the address of the tenant, such as https://id.example.com/t/acme
    'client_id' => env('WARDREEVE_CLIENT_ID'),
    'client_secret' => env('WARDREEVE_CLIENT_SECRET'),
    'audience' => env('WARDREEVE_AUDIENCE'), // what tokens for this application must name
    'scopes' => env('WARDREEVE_SCOPES', 'authz.check authz.write'), // of the application's own tokens
    // The cache store for the signing keys and the application's own token; null: the default one. Whoever can write into it can forge tokens.
    'cache' => env('WARDREEVE_CACHE'),
    'agent' => env('WARDREEVE_AGENT'), // an agent beside the application, such as http://127.0.0.1:8181
    'agent_token' => env('WARDREEVE_AGENT_TOKEN'),
    'authorities' => env('WARDREEVE_AUTHORITIES'), // a file with the certificates to trust, if not those of the system
    'described' => false, // true: the application serves what Client::describe returns, and refusals name it
];
