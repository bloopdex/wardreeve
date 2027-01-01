<?php

declare(strict_types=1);

namespace Wardreeve;

/** What a request with an access token may do. */
final readonly class Access
{
    /** @param Decision|null $decision the permit, with its obligations; null if nothing was asked */
    public function __construct(#[\SensitiveParameter] public string $token, public AccessToken $who, public ?Decision $decision = null) {}

    /** @return array<string, mixed> Tokens do not belong in a log. */
    public function __debugInfo(): array { return ['who' => $this->who->subject, 'decision' => $this->decision]; }
}

/** A request that must not go on, and how to answer it: 401, 403, or 503 if Wardreeve cannot be asked. */
final class Refusal extends \RuntimeException
{
    /** @param string $challenge for the header WWW-Authenticate, or '' */
    public function __construct(public readonly int $status, public readonly string $problem, string $detail, public readonly string $challenge = '', ?\Throwable $cause = null) { parent::__construct($detail, 0, $cause); }

    /** @return array<string, string> */
    public function headers(): array { return ['Content-Type' => 'application/problem+json'] + ($this->challenge === '' ? [] : ['WWW-Authenticate' => $this->challenge]); }

    public function body(): string { return Json::write(['type' => 'about:blank', 'title' => [401 => 'Unauthorized', 403 => 'Forbidden', 503 => 'Service Unavailable'][$this->status] ?? 'Error', 'status' => $this->status, 'code' => $this->problem, 'detail' => $this->getMessage()]); }
}

/** Lets requests through that bring a good access token. The middleware for Laravel uses it; any other framework can. */
final readonly class Bearer
{
    /** @param bool $described the application serves what Client::describe returns, so that a refusal can name it */
    public function __construct(private Client $wardreeve, private bool $described = false) {}

    /**
     * @param string $authorization the header of the request
     * @throws Refusal
     */
    public function authenticate(#[\SensitiveParameter] string $authorization): Access
    {
        $where = $this->described ? 'resource_metadata="' . $this->wardreeve->describe()->address . '"' : '';
        $token = strncasecmp($authorization, 'Bearer ', 7) === 0 ? trim(substr($authorization, 7)) : '';
        if ($token === '') throw new Refusal(401, 'invalid_token', 'An access token is needed.', trim("Bearer $where"));
        try {
            return new Access($token, $this->wardreeve->verify($token));
        } catch (TokenException $e) {
            throw new Refusal(401, 'invalid_token', 'The access token is not valid.', 'Bearer error="invalid_token"' . ($where === '' ? '' : ", $where"), $e);
        } catch (WardreeveException $e) {
            throw new Refusal(503, 'unavailable', 'Access tokens cannot be checked right now.', cause: $e);
        }
    }

    /**
     * @param list<string> $supports the kinds of obligations that the application carries out, from Access::$decision, which also has those of an earlier permit in $a
     * @throws Refusal
     */
    public function authorize(Access $a, string $action, Resource $resource, array $supports = []): Access
    {
        try {
            $d = $this->wardreeve->check(new Question($action, $resource, token: $a->token, supports: $supports));
        } catch (WardreeveException $e) {
            throw new Refusal(503, 'unavailable', 'Access cannot be decided right now.', cause: $e);
        }
        if ($d->allowed) return new Access($a->token, $a->who, $a->decision === null ? $d : $d->after($a->decision->obligations));
        $why = $d->message ?: 'You may not do this.';
        foreach ($d->required as $o) { // RFC 9470: the application can ask the person to sign in again
            $how = $o->kind === 'require_aal' ? 'acr_values="aal2"' : ($o->kind === 'reauthenticate' && \count($o->args) === 1 && ctype_digit($o->args[0]) ? "max_age=\"{$o->args[0]}\"" : '');
            if ($how !== '') throw new Refusal(401, 'step_up_required', $why, "Bearer error=\"insufficient_user_authentication\", $how");
        }
        throw new Refusal(403, $d->reason ?: 'forbidden', $why);
    }
}
