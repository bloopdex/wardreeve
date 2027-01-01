<?php

declare(strict_types=1);

namespace Wardreeve;

/** What the application knows about the browser that it serves. Limits, risk rules, mails and the audit log go by it. */
final readonly class Browser
{
    /**
     * @param string $device a random value of at least 20 characters that the application keeps in a cookie of this browser
     * @param string $languages its header Accept-Language, or the language of the application's pages: reasons and mails come in it
     */
    public function __construct(public string $ip = '', public string $userAgent = '', public string $device = '', public string $languages = '') {}

    /**
     * @internal
     * @return \stdClass
     */
    public function json(): \stdClass { return (object) array_filter(['ip' => $this->ip, 'user_agent' => $this->userAgent, 'device' => $this->device]); }

    /**
     * @internal
     * @return array<string, string>
     */
    public function language(): array { return array_filter(['Accept-Language' => $this->languages]); }
}

/** A sign-in on the application's own pages. Keep it for this one browser, in its session. */
final readonly class Attempt
{
    public function __construct(#[\SensitiveParameter] public string $flow, #[\SensitiveParameter] public string $nonce, #[\SensitiveParameter] public string $verifier, public bool $strong = false) {}

    /** @return array<string, mixed> Secrets do not belong in a log. */
    public function __debugInfo(): array { return ['strong' => $this->strong]; }
}

/** An account elsewhere that people can sign in with. */
final readonly class Provider
{
    /** @param string $provider whose sign it is, for an icon: google, github, microsoft, okta, oidc for any other ... */
    public function __construct(public string $id, public string $slug, public string $name, public string $provider) {}

    /**
     * @internal
     * @return list<self>
     */
    public static function list(mixed $all): array { return array_map(static fn (array $p) => new self(Json::text($p, 'id'), Json::text($p, 'slug'), Json::text($p, 'name'), Json::text($p, 'provider')), Json::list($all)); }
}

/** Where a sign-in on the application's own pages stands, for its page to show. */
final readonly class Stage
{
    /**
     * @param Attempt|null $attempt to be kept for this browser; null when it is over
     * @param string $step identify, second, confirm_email, password, enroll, blocked, done or linked
     * @param list<string> $methods what answer takes now: password, passkey, email, provider, totp, sms, recovery, new_password, enroll_passkey, enroll_totp
     * @param string $kind login, invite or recover
     * @param string $username once it is known who it is
     * @param list<Provider> $providers
     * @param bool $signUp people can register themselves
     * @param list<string> $recoveryCodes of a new second factor: show them once
     * @param Identity|null $person when it is done
     */
    public function __construct(
        public ?Attempt $attempt, public string $step, public array $methods, public string $kind, public string $username, public string $name, public array $providers,
        public bool $signUp, public int $minPassword, #[\SensitiveParameter] public array $recoveryCodes, public ?Identity $person,
    ) {}

    /** @return array<string, mixed> Recovery codes do not belong in a log. */
    public function __debugInfo(): array { return ['step' => $this->step, 'methods' => $this->methods]; }
}

/** What became of a link: its purpose, what happened, and how it goes on, if it does. */
final readonly class Opened
{
    public function __construct(public string $purpose, public string $done, public ?Stage $stage) {}
}

/**
 * Signs people in, registers them and gets them back in on the application's own pages. All of this happens on the application's server; the browser sees only
 * what the application shows. The client needs the scope login, in its registration and in new Client(scopes: ...).
 *
 *     $at = $wardreeve->signIn($browser)->begin('openid profile email account account.manage');
 *     // keep $at->attempt for this browser, show $at->methods, and with what the person gave:
 *     $at = $wardreeve->signIn($browser)->answer($at->attempt, 'password', login: $login, password: $password);
 *     if ($at->person) ... // signed in; otherwise show $at->step, such as "second"
 *
 * The problem of a WardreeveException is "wrong" if the answer was, "too_many_attempts" after too many, and "login_expired" if the person has to begin again.
 */
final readonly class SignIn
{
    /**
     * @internal
     * @param \Closure(string, array<string, mixed>): array<array-key, mixed> $send
     * @param \Closure(string, Attempt): Identity $person
     */
    public function __construct(private Browser $browser, private \Closure $send, private \Closure $person) {}

    /**
     * @param array<string, mixed> $body
     * @return array<array-key, mixed>
     */
    private function post(string $path, array $body): array { return ($this->send)($path, ['browser' => $this->browser->json()] + $body); }

    /**
     * @param array<string, string> $more
     * @return array{Attempt, array<string, string>}
     */
    private static function wanted(string $scope, bool $strong, string $resource, array $more = []): array
    {
        $at = new Attempt('', Client::random(), Client::random(), $strong);
        return [$at, array_filter(['scope' => $scope, 'nonce' => $at->nonce, 'code_challenge' => Client::challenge($at->verifier), 'acr_values' => $strong ? 'aal2' : '', 'resource' => $resource] + $more, static fn ($v) => $v !== '')];
    }

    /** @param array<array-key, mixed> $s */
    private function stage(Attempt $at, array $s): Stage
    {
        $step = Json::text($s, 'step');
        if ($step === '') throw new WardreeveException('the answer cannot be understood');
        $person = $step === 'done' ? ($this->person)(Json::text($s, 'code'), $at) : null;
        $next = \in_array($step, ['done', 'linked'], true) ? null : new Attempt(Json::text($s, 'flow') ?: $at->flow, $at->nonce, $at->verifier, $at->strong);
        $user = $s['user'] ?? null;
        return new Stage($next, $step, Json::strings($s['methods'] ?? null), Json::text($s, 'kind'), Json::text($user, 'username'), Json::text($user, 'name'), Provider::list($s['providers'] ?? null), ($s['sign_up'] ?? false) === true, \is_int($s['min_password'] ?? null) ? $s['min_password'] : 0, Json::strings($s['recovery_codes'] ?? null), $person);
    }

    /**
     * Begins.
     *
     * @param bool $strong with two factors
     * @param string $resource the API that the access token is for, if not the application's own
     * @param string $hint a username or email address
     * @param string $accessToken of somebody who is signed in. They confirm that it is them, and their session goes on
     */
    public function begin(string $scope = 'openid profile email', bool $strong = false, string $resource = '', string $hint = '', #[\SensitiveParameter] string $accessToken = ''): Stage
    {
        [$at, $body] = self::wanted($scope, $strong, $resource, ['login_hint' => $hint, 'access_token' => $accessToken]);
        return $this->stage($at, $this->post('', $body));
    }

    /** Where it stands, for a page that was loaded again. */
    public function step(Attempt $at): Stage { return $this->stage($at, $this->post('/step', ['flow' => $at->flow])); }

    /**
     * What a method needs first: options for a passkey (passkey, enroll_passkey), key, uri and qr for an authenticator app (enroll_totp), or a code that goes
     * out (email, sms).
     *
     * @param string $login for email, of somebody not yet known
     * @return array<array-key, mixed>
     */
    public function prepare(Attempt $at, string $method, string $login = ''): array { return $this->post('/prepare', ['flow' => $at->flow, 'method' => $method] + array_filter(['login' => $login])); }

    /**
     * The address of a provider to send the browser to, or '' if none speaks for the domain of the login.
     *
     * @param string $slug of the provider, or '' to find it by the login
     * @param string $returnTo a redirect address of the client
     */
    public function provider(Attempt $at, string $returnTo, string $slug = '', string $login = ''): string { return Json::text($this->post('/prepare', ['flow' => $at->flow, 'method' => 'provider', 'return_to' => $returnTo] + array_filter(['provider' => $slug, 'login' => $login])), 'location'); }

    /**
     * Answers the step with one of its methods: password with login (if it is not known who it is) and password; totp, sms, email, recovery and enroll_totp with
     * code; passkey with response, what the browser returned; enroll_passkey with name and response; new_password with password; provider with query, what came
     * from the provider to the return address. Decode a response with json_decode($text) and not as an array, which would lose what is empty in it.
     *
     * @param string|array<array-key, mixed>|object ...$with
     */
    public function answer(Attempt $at, string $method, #[\SensitiveParameter] string|array|object ...$with): Stage
    {
        if (\is_array($with['query'] ?? null)) $with['query'] = (object) $with['query'];
        return $this->stage($at, $this->post('/answer', ['flow' => $at->flow, 'method' => $method] + array_combine(array_map(strval(...), array_keys($with)), array_values($with))));
    }

    /** Registers somebody. A link to finish it goes to their address; the answer is the same if they already have an account. */
    public function register(string $username, string $email, #[\SensitiveParameter] string $password, string $name = ''): void { $this->post('/register', ['username' => $username, 'email' => $email, 'password' => $password] + array_filter(['name' => $name])); }

    /** Sends a recovery link, if there is such an account. The answer does not say. */
    public function recover(string $login): void { $this->post('/recover', ['login' => $login]); }

    /** What a link from a mail is for: invite, recover, signup or verify. Ask this when the page opens, and open the link after a click: mail scanners visit links too. */
    public function look(#[\SensitiveParameter] string $token): string { return Json::text($this->post('/link', ['token' => $token]), 'purpose'); }

    /** Opens a link from a mail, once. */
    public function open(#[\SensitiveParameter] string $token, string $scope = 'openid profile email', bool $strong = false, string $resource = ''): Opened
    {
        [$at, $body] = self::wanted($scope, $strong, $resource);
        $r = $this->post('/link', ['token' => $token, 'open' => true] + $body);
        return new Opened(Json::text($r, 'purpose'), Json::text($r, 'done'), \is_array($r['login'] ?? null) ? $this->stage($at, $r['login']) : null);
    }

    /** Signs out: ends the session (Identity::$session), here and in other applications. */
    public function end(string $session): void { $this->post('/end', ['session' => $session]); }
}

/** What the person must do before a change. */
enum Confirmation
{
    case None;
    case SignIn;
    case TwoFactors;
}

/**
 * Somebody's own account, for the application's own pages about it. Reading needs the scope account of the person's token, changing how they sign in
 * account.manage and a sign-in within the last hour, with their second factor if they have one; see confirm. Answers are as the OpenAPI document describes them.
 */
final readonly class Account
{
    /**
     * @internal
     * @param \Closure(non-empty-string, string, array<array-key, mixed>|object|null): array<array-key, mixed> $send
     */
    public function __construct(private Browser $browser, private \Closure $send) {}

    /** Whether the error of a change means that the person must first confirm that it is them: signIn($browser)->begin with their access token, and then the change again. */
    public static function confirm(\Throwable $e): Confirmation
    {
        if (!$e instanceof WardreeveException || $e->problem !== 'step_up_required') return Confirmation::None;
        return \in_array('require_aal', array_column($e->required, 'kind'), true) ? Confirmation::TwoFactors : Confirmation::SignIn;
    }

    /**
     * Any other request of the API as this person.
     *
     * @param non-empty-string $method
     * @param array<array-key, mixed>|object|null $body
     * @return array<array-key, mixed>
     */
    public function call(string $method, string $path, array|object|null $body = null): array { return ($this->send)($method, $path, $body); }

    /**
     * @param non-empty-string $method
     * @param array<string, mixed>|object|null $body
     * @return array<array-key, mixed>
     */
    private function me(string $method, string $path = '', array|object|null $body = null): array { return $this->call($method, "/api/v1/me$path", $method === 'POST' && $body === null ? new \stdClass() : $body); }

    /** @return array<array-key, mixed> user, factors, min_password and session */
    public function get(): array { return $this->me('GET'); }

    public function rename(string $name): void { $this->me('PATCH', '', ['name' => $name]); }

    /** Sets the language that the person reads, such as "fr"; '' for none. */
    public function setLanguage(string $language): void { $this->me('PATCH', '', ['language' => $language]); }

    /** Sends a link to a new address, which counts once the link was opened. Until then the old one stays. */
    public function setEmail(string $email): void { $this->me('PUT', '/email', ['email' => $email]); }

    /** Sends that link again. */
    public function verifyEmail(): void { $this->me('POST', '/email/verify'); }

    /** Ends all other sessions. */
    public function setPassword(#[\SensitiveParameter] string $password): void { $this->me('PUT', '/password', ['password' => $password]); }

    /** A passkey must remain. */
    public function removePassword(): void { $this->me('DELETE', '/password'); }

    /** @return array<array-key, mixed> options, for the browser, and ceremony, for addPasskey */
    public function beginPasskey(): array { return $this->me('POST', '/passkeys/options'); }

    /**
     * The first second factor brings recovery codes, to be shown once.
     *
     * @param array<array-key, mixed>|object $response what the browser returned; decode it with json_decode($text) and not as an array, which would lose what is empty in it
     * @return list<string>
     */
    public function addPasskey(string $ceremony, string $name, array|object $response): array { return Json::strings($this->me('POST', '/passkeys', ['ceremony' => $ceremony, 'name' => $name, 'response' => $response])['recovery_codes'] ?? null); }

    public function removePasskey(string $id): void { $this->me('DELETE', '/passkeys/' . rawurlencode($id)); }

    /** @return array<array-key, mixed> the key for an authenticator app: key, uri, and qr, an image */
    public function beginTotp(): array { return $this->me('POST', '/totp'); }

    /**
     * Takes the app's first code. The first second factor brings recovery codes, to be shown once.
     *
     * @return list<string>
     */
    public function addTotp(string $name, #[\SensitiveParameter] string $code): array { return Json::strings($this->me('POST', '/totp/confirm', ['name' => $name, 'code' => $code])['recovery_codes'] ?? null); }

    public function removeTotp(string $id): void { $this->me('DELETE', '/totp/' . rawurlencode($id)); }

    /** @return list<string> The old ones stop working. */
    public function newRecoveryCodes(): array { return Json::strings($this->me('POST', '/recovery-codes')['recovery_codes'] ?? null); }

    /** @return list<array<array-key, mixed>> */
    public function sessions(): array { return Json::list($this->me('GET', '/sessions')['items'] ?? null); }

    public function endSession(string $id): void { $this->me('DELETE', '/sessions/' . rawurlencode($id)); }

    /** Ends every session and token but this one. */
    public function endOtherSessions(): void { $this->me('DELETE', '/sessions'); }

    /** @return list<array<array-key, mixed>> accounts elsewhere that sign this person in */
    public function linked(): array { return Json::list($this->me('GET', '/identities')['items'] ?? null); }

    /** @return list<Provider> those that can be connected */
    public function providers(): array { return Provider::list($this->me('GET', '/connections')['items'] ?? null); }

    /**
     * Begins connecting an account elsewhere: returns what to keep for this browser, and where to send it. Give what comes back to SignIn::answer with provider.
     *
     * @return array{Attempt, string}
     */
    public function link(string $provider, string $returnTo): array
    {
        $r = $this->me('POST', '/identities', ['provider' => $provider, 'return_to' => $returnTo, 'browser' => $this->browser->json()]);
        return [new Attempt(Json::text($r, 'flow'), '', ''), Json::text($r, 'location')];
    }

    /** @param string $connection the connection_id of what linked returned */
    public function unlink(string $connection): void { $this->me('DELETE', '/identities/' . rawurlencode($connection)); }
}
