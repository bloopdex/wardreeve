<?php

/** Gives a person a document and asks whether they may read it. */

declare(strict_types=1);

use Wardreeve\Client;
use Wardreeve\Question;
use Wardreeve\Ref;
use Wardreeve\Relationship;
use Wardreeve\Resource;
use Wardreeve\Subject;

require __DIR__ . '/../vendor/autoload.php';

$wardreeve = new Client((string) getenv('WARDREEVE_ISSUER'), (string) getenv('WARDREEVE_CLIENT_ID'), (string) getenv('WARDREEVE_CLIENT_SECRET'));
$person = (string) getenv('WARDREEVE_PERSON'); // the ID of a user, as in "sub"

$wardreeve->write('docs', add: [new Relationship(new Ref('docs.document', '1'), 'owner', new Subject('user', $person))]);

// Throws if there is no answer: an error is never a permit.
$decision = $wardreeve->check(new Question('read', new Resource('docs.document', '1'), principal: $person)); // or token
echo 'allowed: ', var_export($decision->allowed, true), ' ', $decision->reason, "\n";
