<?php

declare(strict_types=1);

namespace Wardreeve;

/** An object, a person or a group by type and ID. */
final readonly class Ref implements \JsonSerializable
{
    public function __construct(public string $type, public string $id) {}

    /** @return array<string, string> */
    public function jsonSerialize(): array { return ['type' => $this->type, 'id' => $this->id]; }
}

/** What somebody wants to act on. The type is application.type, such as docs.document. */
final readonly class Resource implements \JsonSerializable
{
    /**
     * @param array<string, mixed> $attributes what policies may want to know about it
     * @param list<Ref> $parents objects that it lies in, if no relationship says so
     */
    public function __construct(public string $type, public string $id, public array $attributes = [], public array $parents = []) {}

    /** @return array<string, mixed> */
    public function jsonSerialize(): array { return ['type' => $this->type, 'id' => $this->id] + array_filter(['attributes' => $this->attributes, 'parents' => $this->parents]); }
}

/** May somebody do this? Give the person's access token, or the ID of a user or service as principal. */
final readonly class Question implements \JsonSerializable
{
    /**
     * @param array<string, mixed> $context what policies may want to know about the request
     * @param list<string> $supports the kinds of obligations that this application carries out
     * @param string $capability a signed capability that the caller brought
     * @param string $onBehalfOf the person whose delegation is used
     * @param bool $explain asks for the reasons in detail
     */
    public function __construct(
        public string $action,
        public Resource $resource,
        #[\SensitiveParameter] public string $token = '',
        public string $principal = '',
        public array $context = [],
        public array $supports = [],
        #[\SensitiveParameter] public string $capability = '',
        public string $onBehalfOf = '',
        public bool $explain = false,
    ) {}

    /** @return array<string, mixed> */
    public function jsonSerialize(): array
    {
        return ['action' => $this->action, 'resource' => $this->resource] + array_filter(['token' => $this->token, 'principal' => $this->principal, 'context' => $this->context, 'supports' => $this->supports, 'capability' => $this->capability, 'on_behalf_of' => $this->onBehalfOf, 'explain' => $this->explain], static fn ($v) => $v !== '' && $v !== [] && $v !== false);
    }

    /** @return array<string, mixed> Tokens do not belong in a log. */
    public function __debugInfo(): array { return ['action' => $this->action, 'resource' => $this->resource, 'principal' => $this->principal]; }
}

/** Something to be done with a permit, or something that would turn a refusal into one. */
final readonly class Obligation
{
    /** @param list<string> $args what exactly, such as the names of fields */
    public function __construct(public string $kind, public array $args = []) {}

    /**
     * @internal
     * @return list<self>
     */
    public static function list(mixed $all): array { return array_map(static fn (array $o) => new self(Json::text($o, 'kind'), Json::strings($o['args'] ?? null)), Json::list($all)); }
}

/** The answer. Only allowed permits anything, together with its obligations. */
final readonly class Decision
{
    /**
     * @param string $result allow, deny or indeterminate
     * @param string $reason why, as a code
     * @param string $message why, for the person, if a policy has a text for it
     * @param list<Obligation> $required what would turn a refusal into a permit
     * @param list<Obligation> $obligations what must be done with a permit
     * @param string $revision the state that the answer comes from
     * @param array<array-key, mixed>|null $explanation the reasons in detail, if they were asked for
     */
    public function __construct(
        public bool $allowed, public string $result = '', public string $reason = '', public string $message = '', public array $required = [], public array $obligations = [],
        public string $revision = '', public int $policyVersion = 0, public ?array $explanation = null,
    ) {}

    /**
     * @internal
     * @param array<array-key, mixed> $d
     */
    public static function of(array $d): self
    {
        if (!\is_bool($d['allowed'] ?? null)) throw new WardreeveException('the answer has no verdict');
        return new self($d['allowed'], Json::text($d, 'result'), Json::text($d, 'reason'), Json::text($d, 'message'), Obligation::list($d['required'] ?? null), Obligation::list($d['obligations'] ?? null), Json::text($d, 'revision'), \is_int($d['policy_version'] ?? null) ? $d['policy_version'] : 0, \is_array($d['explanation'] ?? null) ? $d['explanation'] : null);
    }

    /**
     * @internal this permit, with the obligations of an earlier one
     * @param list<Obligation> $earlier
     */
    public function after(array $earlier): self { return new self($this->allowed, $this->result, $this->reason, $this->message, $this->required, [...$earlier, ...$this->obligations], $this->revision, $this->policyVersion, $this->explanation); }

    /**
     * What the obligations mask_fields and limit_fields leave of a record: hidden fields are null, and if only some may be shown,
     * the others are missing. Name both kinds in supports. Only fields at the top are looked at.
     *
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     * @throws \LogicException for a refusal, which shows nothing
     */
    public function visible(array $record): array
    {
        if (!$this->allowed) throw new \LogicException('wardreeve: a refusal shows nothing');
        foreach ($this->obligations as $o) {
            if ($o->kind === 'limit_fields') $record = array_intersect_key($record, array_flip($o->args)); // no args: two policies have no field in common, so nothing is left
        }
        foreach ($this->obligations as $o) {
            if ($o->kind !== 'mask_fields') continue;
            if ($o->args === []) throw new \LogicException('wardreeve: the decision does not say which fields to hide');
            foreach ($o->args as $field) if (\array_key_exists($field, $record)) $record[$field] = null;
        }
        return $record;
    }
}

/** A filter for the application's own query: one of ids; or all, or inside one of under, but then neither one of except nor inside one. Check the conditional ones one by one, also if all or under would include them. allows() does this for one object. */
final readonly class Objects
{
    /**
     * @param list<string> $ids
     * @param list<string> $conditionalIds
     * @param list<Ref> $under
     * @param list<Ref> $underConditional
     * @param list<Ref> $except
     * @param bool $complete whether the list ends here; if not, there is more than it could hold
     */
    public function __construct(
        public bool $all, public bool $allConditional, public array $ids, public array $conditionalIds, public array $under, public array $underConditional, public array $except,
        public bool $complete, public string $revision,
    ) {}

    /**
     * @internal
     * @param array<array-key, mixed> $o
     */
    public static function of(array $o): self
    {
        if (!\is_bool($o['complete'] ?? null)) throw new WardreeveException('the answer cannot be understood');
        $refs = static fn (string $name) => array_map(static fn (array $r) => new Ref(Json::text($r, 'type'), Json::text($r, 'id')), Json::list($o[$name] ?? null));
        return new self(($o['all'] ?? false) === true, ($o['all_conditional'] ?? false) === true, Json::strings($o['ids'] ?? null), Json::strings($o['conditional_ids'] ?? null), $refs('under'), $refs('under_conditional'), $refs('except'), $o['complete'], Json::text($o, 'revision'));
    }

    /**
     * Whether an object is in the list. $inside names everything that it lies in, also the outer containers.
     * @return ?bool null: only check() can tell
     */
    public function allows(Ref $object, Ref ...$inside): ?bool
    {
        $key = static fn (Ref $x) => "$x->type:$x->id"; // no type has a colon
        $has = static fn (array $refs, array $of) => array_intersect(array_map($key, $refs), array_map($key, $of)) !== [];
        $under = $has($this->under, $inside);
        $maybe = $has($this->underConditional, $inside);
        $refused = $has($this->except, $inside);
        if (\in_array($object->id, $this->ids, true)) return $refused || $maybe ? null : true; // perhaps Wardreeve did not know that it lies there
        if (\in_array($object->id, $this->conditionalIds, true) || !$this->complete) return null;
        if ($refused || $has($this->except, [$object])) return $under || $maybe ? null : false; // what it lies in disagrees
        return $maybe || $this->allConditional ? null : $this->all || $under;
    }
}

/** A user, the members of a group (type group, relation member), or another object. */
final readonly class Subject implements \JsonSerializable
{
    public function __construct(public string $type, public string $id, public string $relation = '') {}

    /** @return array<string, string> */
    public function jsonSerialize(): array { return ['type' => $this->type, 'id' => $this->id] + ($this->relation === '' ? [] : ['relation' => $this->relation]); }
}

/** A subject has a relation to an object. */
final readonly class Relationship implements \JsonSerializable
{
    /** @param \DateTimeInterface|null $expiresAt when it ends by itself */
    public function __construct(public Ref $object, public string $relation, public Subject $subject, public ?\DateTimeInterface $expiresAt = null) {}

    /** @return array<string, mixed> */
    public function jsonSerialize(): array { return ['object' => $this->object, 'relation' => $this->relation, 'subject' => $this->subject] + ($this->expiresAt === null ? [] : ['expires_at' => $this->expiresAt->format(\DateTimeInterface::RFC3339_EXTENDED)]); }
}

/** An access token that is good. */
final readonly class AccessToken
{
    /**
     * @param string $subject the only stable name of the person or service
     * @param list<string> $scopes what the token may be used for
     * @param array<array-key, mixed> $claims all it says
     */
    public function __construct(public string $subject, public array $scopes, public array $claims) {}
}

/** A sign-in on its way. Keep it for this one browser, in its session, and give it to finish. Whoever can change it can sign a person in to someone else's account. */
final readonly class Login
{
    /** @param int $after seconds since 1970 after which the person must have signed in, or 0 */
    public function __construct(#[\SensitiveParameter] public string $state, #[\SensitiveParameter] public string $nonce, #[\SensitiveParameter] public string $verifier, public string $redirect, public bool $strong = false, public int $after = 0) {}

    /** @return array<string, mixed> */
    public function __debugInfo(): array { return ['redirect' => $this->redirect]; }
}

/** The tokens of a person. */
final readonly class Tokens
{
    /**
     * @param string $idToken needed again for signing out
     * @param string $refreshToken for new tokens, with the scope offline_access; it changes each time
     * @param int $expiresIn seconds that the access token is good for
     */
    public function __construct(#[\SensitiveParameter] public string $accessToken, #[\SensitiveParameter] public string $idToken, #[\SensitiveParameter] public string $refreshToken, public int $expiresIn, public string $scope) {}

    /** @return array<string, mixed> */
    public function __debugInfo(): array { return ['expiresIn' => $this->expiresIn, 'scope' => $this->scope]; }
}

/** The person who signed in. The subject is the only stable name. */
final readonly class Identity
{
    /**
     * @param list<string> $groups
     * @param list<string> $roles
     * @param array<array-key, mixed> $claims
     */
    public function __construct(public string $subject, public string $session, public string $username, public string $name, public string $email, public bool $emailVerified, public array $groups, public array $roles, public array $claims, public Tokens $tokens) {}
}

/** Whom a back-channel logout is about. Without a session (''), end all of the subject's. */
final readonly class SignedOut
{
    public function __construct(public string $session, public string $subject) {}
}

/** What the API answered: the JSON as arrays, or null, and the revision of the state. */
final readonly class Answer
{
    /** @param array<array-key, mixed>|null $body */
    public function __construct(public ?array $body, public string $revision) {}
}

/** What an API says about itself: the JSON to serve, to everybody, at the address. */
final readonly class Description
{
    public function __construct(public string $address, public string $json) {}
}

/** One request to the API and what came back. It holds no token and no body. */
final readonly class Exchange
{
    /**
     * @param int $attempt 1 for the first
     * @param int $status 0 without an answer
     * @param string $requestId under which the server's log and audit log have it
     * @param float $seconds until the answer was there
     */
    public function __construct(public string $method, public string $path, public int $attempt, public int $status, public string $requestId, public float $seconds, public ?\Throwable $error = null) {}
}

/** Something went wrong. It is never a permit. status is 0 if the server did not refuse but could not be reached or understood. */
class WardreeveException extends \RuntimeException
{
    /** @param list<Obligation> $required what the person would have to do */
    public function __construct(string $message, public readonly int $status = 0, public readonly string $problem = '', public readonly string $detail = '', public readonly string $requestId = '', public readonly array $required = [], ?\Throwable $cause = null)
    {
        parent::__construct('wardreeve: ' . $message, 0, $cause);
    }

    /**
     * @internal
     * @param array<array-key, mixed>|null $body
     */
    public static function refused(int $status, ?array $body, string $requestId): self
    {
        $code = Json::text($body, 'code') ?: 'http';
        $detail = Json::text($body, 'detail');
        return new self(($detail ?: 'the server answered with an error') . " ($code, $status)", $status, $code, $detail, $requestId, Obligation::list($body['required'] ?? null));
    }
}

/** The connection failed. */
final class ConnectionException extends WardreeveException {}

/** A token is not good, for whatever reason. */
final class TokenException extends WardreeveException
{
    public function __construct(?\Throwable $cause = null) { parent::__construct('the token is not valid', cause: $cause); }
}

/** A message that is not from Wardreeve, or not of these minutes. Answer it with 400. */
final class WebhookException extends WardreeveException
{
    public function __construct() { parent::__construct('the message of the webhook is not genuine'); }
}

/** Reads the messages of a webhook. */
final class Webhook
{
    /**
     * Returns the event: id, type (such as user.created), at, actor, target, outcome and data. Delivery is at least once: ignore an ID that you have seen.
     *
     * @param string $secret as it was shown when the webhook was made (whsec_...)
     * @param \Closure(string): ?string $header gives a header of the request by its name, such as $request->headers->get(...)
     * @param string $body of the request, as it came: file_get_contents('php://input')
     * @return array<array-key, mixed>
     * @throws WebhookException
     */
    public static function read(#[\SensitiveParameter] string $secret, \Closure $header, string $body): array
    {
        $key = base64_decode(str_starts_with($secret, 'whsec_') ? substr($secret, 6) : $secret, true);
        if ($key === false || $key === '') throw new \InvalidArgumentException('wardreeve: this is no secret of a webhook');
        $at = $header('webhook-timestamp') ?? '';
        if (preg_match('/^\d{1,12}$/D', $at) !== 1 || abs(time() - (int) $at) > 300) throw new WebhookException();
        $want = 'v1,' . base64_encode(hash_hmac('sha256', ($header('webhook-id') ?? '') . ".$at.$body", $key, true));
        foreach (explode(' ', $header('webhook-signature') ?? '') as $s) { // two while a secret changes
            if (!hash_equals($want, $s)) continue;
            $event = Json::parse($body);
            if ($event !== null && Json::text($event, 'type') !== '') return $event;
        }
        throw new WebhookException();
    }
}

/** A refusal by the token or authorization endpoint. Only invalid_grant means that a session is over. */
final class OAuthException extends WardreeveException
{
    public function __construct(public readonly string $error, string $detail) { parent::__construct("$detail ($error)"); }
}

/** @internal */
final class Json
{
    /** @return array<array-key, mixed>|null */
    public static function parse(string $s): ?array
    {
        $v = json_decode($s, true);
        return \is_array($v) ? $v : null;
    }

    public static function text(mixed $o, string $name): string { return \is_array($o) && \is_string($o[$name] ?? null) ? $o[$name] : ''; }

    /** @return list<string> */
    public static function strings(mixed $v): array { return \is_array($v) ? array_values(array_filter($v, \is_string(...))) : []; }

    /** @return list<array<array-key, mixed>> */
    public static function list(mixed $v): array { return \is_array($v) ? array_values(array_filter($v, \is_array(...))) : []; }

    /** @param array<array-key, mixed>|object $v */
    public static function write(array|object $v): string { return json_encode($v, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES | \JSON_UNESCAPED_UNICODE | \JSON_PRESERVE_ZERO_FRACTION); }
}
