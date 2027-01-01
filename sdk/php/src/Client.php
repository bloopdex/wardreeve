<?php

declare(strict_types=1);

namespace Wardreeve;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Psr\SimpleCache\CacheInterface;

/**
 * Client for applications that use Wardreeve: it checks the access tokens that people bring, asks for decisions,
 * maintains relationships and signs people in.
 *
 *     $wardreeve = new Client('https://id.example.com/t/acme', $id, $secret, audience: 'https://docs.example.com', cache: $cache);
 *     $d = $wardreeve->check(new Question('read', new Resource('docs.document', '1'), token: $token));
 *     if (!$d->allowed) ... // an exception is never a permit
 *
 * PHP forgets everything between two requests. With a cache that they share, such as APCu or Redis, the signing keys and the
 * application's own token are fetched once and not for every page. Whoever can write into that cache can forge tokens, and whoever
 * can read it can act as the application: do not share it with others.
 */
final class Client
{
    private const SKEW = 30; // seconds that clocks may differ

    public readonly string $issuer;
    private readonly string $agent;
    private readonly string $slot;
    private ?\CurlHandle $curl = null;
    /** @var array{value: string, until: int}|null */
    private ?array $token = null;
    /** @var array{set: array<array-key, mixed>, at: int, tried: int}|null */
    private ?array $keys = null;

    /**
     * @param string $issuer the address of the tenant, as in its tokens
     * @param string $clientSecret none for a public client
     * @param string $apiToken agt_..., for scripts, instead of a client
     * @param string $audience what tokens for this application must name; needed by verify
     * @param string $scopes for the client's own tokens
     * @param string $agent address of an agent beside the application, such as http://127.0.0.1:8181: check and checkAll ask it
     * @param float $timeout seconds for one request
     * @param int $attempts for requests that are safe to repeat
     * @param (\Closure(): ?string)|null $requestId the ID of the request that the application is answering: it goes along, and into the server's log
     * @param (\Closure(Exchange): mixed)|null $observe hears of every request to the API, for logs, metrics and traces
     * @param string $authorities a file with the certificates to trust, if not those of the system
     */
    public function __construct(
        string $issuer,
        private readonly string $clientId = '',
        #[\SensitiveParameter] private readonly string $clientSecret = '',
        #[\SensitiveParameter] private readonly string $apiToken = '',
        public readonly string $audience = '',
        private readonly string $scopes = 'authz.check authz.write',
        string $agent = '',
        #[\SensitiveParameter] private readonly string $agentToken = '',
        private readonly ?CacheInterface $cache = null,
        private readonly float $timeout = 10,
        private readonly int $attempts = 3,
        private readonly ?\Closure $requestId = null,
        private readonly ?\Closure $observe = null,
        private readonly string $authorities = '',
    ) {
        if ($attempts < 1 || $timeout <= 0) throw new \InvalidArgumentException('wardreeve: at least one attempt and some time are needed');
        $this->issuer = self::address($issuer);
        $this->agent = $agent === '' ? '' : self::address($agent);
        $this->slot = 'wardreeve.' . hash('sha256', implode("\0", [$this->issuer, $clientId, $scopes])) . '.';
    }

    /** @return array<string, mixed> Secrets do not belong in a log. */
    public function __debugInfo(): array { return ['issuer' => $this->issuer, 'clientId' => $this->clientId]; }

    private static function address(string $s): string
    {
        $u = parse_url($s);
        $host = $u['host'] ?? '';
        $scheme = strtolower($u['scheme'] ?? '');
        if ($host === '' || $scheme !== 'https' && !($scheme === 'http' && \in_array($host, ['localhost', '127.0.0.1', '[::1]'], true))) throw new \InvalidArgumentException("wardreeve: \"$s\" is not an https address");
        return rtrim($s, '/');
    }

    // ---------------------------------------------------------------- decisions

    public function check(Question $q): Decision { return $this->checkAll([$q])[0]; }

    /**
     * Up to 200 questions, answered from the same state.
     *
     * @param list<Question> $questions
     * @param string $minRevision what a change returned, so that older data refuses
     * @return non-empty-list<Decision>
     */
    public function checkAll(array $questions, string $minRevision = ''): array
    {
        $a = $this->send(true, 'POST', '/api/v1/check', ['requests' => $questions] + ($minRevision === '' ? [] : ['min_revision' => $minRevision]), $this->agent ?: null, $this->agent === '' ? null : $this->agentToken);
        $ds = array_map(Decision::of(...), Json::list($a->body['decisions'] ?? null));
        if ($ds === [] || \count($ds) !== \count($questions)) throw new WardreeveException('the server did not answer every question');
        return $ds;
    }

    /** Which objects of a type may somebody act on? The ID in the resource is ignored. */
    public function listObjects(Question $q): Objects { return Objects::of($this->send(true, 'POST', '/api/v1/list-objects', $q)->body ?? []); }

    /**
     * Adds and removes relationships in one step and returns the revision, for checkAll. Writing the same again changes nothing.
     *
     * @param list<Relationship> $add
     * @param list<Relationship> $remove
     */
    public function write(string $app, array $add = [], array $remove = []): string { return $this->send(true, 'POST', '/api/v1/applications/' . rawurlencode($app) . '/relations', ['add' => $add, 'remove' => $remove])->revision; }

    /** Removes every relationship of a deleted object. The type is without the application's name. */
    public function forget(string $app, string $type, string $id): void { $this->call('DELETE', '/api/v1/applications/' . rawurlencode($app) . '/objects/' . rawurlencode($type) . '/' . rawurlencode($id)); }

    /**
     * Says what objects of a type are called, by their IDs, so that whoever manages access finds and recognizes them: at most 1000 at a time.
     * An empty name forgets it. The type is without the application's name.
     *
     * @param array<array-key, string> $names
     */
    public function name(string $app, string $type, array $names): void
    {
        $this->call('PUT', '/api/v1/applications/' . rawurlencode($app) . '/objects', ['objects' => array_map(static fn ($id, $name) => ['type' => $type, 'id' => (string) $id, 'name' => $name], array_keys($names), $names)]);
    }

    /**
     * Any request of the API, described in its OpenAPI document. POST and PATCH are not repeated. An empty JSON object is new \stdClass.
     *
     * @param non-empty-string $method
     * @param array<array-key, mixed>|object|null $body
     */
    public function call(string $method, string $path, array|object|null $body = null): Answer { return $this->send(!\in_array($method, ['POST', 'PATCH'], true), $method, $path, $body); }

    /** The sign-in on the application's own pages, for one browser. */
    public function signIn(Browser $browser): SignIn
    {
        return new SignIn($browser, fn (string $path, array $body) => $this->send(false, 'POST', '/api/v1/login' . $path, $body, headers: $browser->language())->body ?? [], fn (string $code, Attempt $at) => $this->person($this->grant(['grant_type' => 'authorization_code', 'code' => $code, 'code_verifier' => $at->verifier]), $at->nonce, $at->strong, 0));
    }

    /** The account of the person whose access token this is, for the application's own account pages. */
    public function account(#[\SensitiveParameter] string $token, Browser $browser = new Browser()): Account
    {
        $headers = $browser->language() + array_filter(['X-Browser-IP' => $browser->ip, 'X-Browser-Agent' => $browser->userAgent]);
        return new Account($browser, fn (string $method, string $path, array|object|null $body) => $this->send(!\in_array($method, ['POST', 'PATCH'], true), $method, $path, $body, null, $token, $headers)->body ?? []);
    }

    // ---------------------------------------------------------------- transport

    /**
     * @param non-empty-string $method
     * @param array<string, string> $headers
     * @return array{int, array<string, string>, string} status, headers in small letters, body
     */
    private function fetch(string $method, string $url, array $headers, ?string $body): array
    {
        if ($url === '') throw new \LogicException();
        $this->curl ??= curl_init();
        curl_reset($this->curl);
        $got = [];
        $text = '';
        $lines = [];
        foreach ($headers as $k => $v) {
            if (strpbrk($v, "\r\n\0") !== false) throw new \InvalidArgumentException("wardreeve: the header $k has a line break");
            $lines[] = "$k: $v";
        }
        curl_setopt_array($this->curl, [
            \CURLOPT_URL => $url, \CURLOPT_CUSTOMREQUEST => $method, \CURLOPT_HTTPHEADER => [...$lines, 'Expect:'], \CURLOPT_PROTOCOLS_STR => 'http,https', \CURLOPT_FOLLOWLOCATION => false, \CURLOPT_ENCODING => '', \CURLOPT_NOSIGNAL => true,
            \CURLOPT_TIMEOUT_MS => (int) ceil($this->timeout * 1000), \CURLOPT_CONNECTTIMEOUT_MS => (int) ceil($this->timeout * 1000),
            \CURLOPT_HEADERFUNCTION => static function ($_, string $line) use (&$got): int {
                if (str_starts_with($line, 'HTTP/')) $got = [];
                elseif (str_contains($line, ':')) {
                    [$k, $v] = explode(':', $line, 2);
                    $got[strtolower($k)] = trim($v);
                }
                return \strlen($line);
            },
            \CURLOPT_WRITEFUNCTION => static function ($_, string $part) use (&$text): int {
                $text .= $part;
                return \strlen($text) > 64 << 20 ? 0 : \strlen($part);
            },
        ] + (str_starts_with($url, 'http:') ? [\CURLOPT_PROXY => ''] : []) /* only this machine */ + ($body === null ? [] : [\CURLOPT_POSTFIELDS => $body]) + ($this->authorities === '' ? [] : [\CURLOPT_CAINFO => $this->authorities]));
        if (curl_exec($this->curl) === false) throw new ConnectionException('the server cannot be reached: ' . curl_error($this->curl));
        return [(int) curl_getinfo($this->curl, \CURLINFO_RESPONSE_CODE), $got, $text];
    }

    /**
     * @param non-empty-string $method
     * @param array<array-key, mixed>|object|null $body
     * @param string|null $base whom to ask instead of the server
     * @param string|null $by with what token instead of the client's own
     * @param array<string, string> $headers more of them
     */
    private function send(bool $again, string $method, string $path, array|object|null $body = null, ?string $base = null, #[\SensitiveParameter] ?string $by = null, array $headers = []): Answer
    {
        // Steps in a path that lead to another address: what belongs there is an ID, and no ID looks like them.
        if (preg_match('~(^|/)(\.|%2e){1,2}([/?#]|$)~iD', $path)) throw new \InvalidArgumentException('wardreeve: "' . substr((string) strrchr($path, '/'), 1) . '" is not an ID');
        $renewed = false;
        $raw = $body === null ? null : Json::write($body);
        for ($n = 1;; ++$n) {
            $token = $by ?? $this->access();
            $head = $headers + ['Authorization' => "Bearer $token", 'Accept' => 'application/json'] + ($raw === null ? [] : ['Content-Type' => 'application/json']);
            $caller = $this->requestId === null ? null : ($this->requestId)();
            if ($caller !== null && $caller !== '') $head['X-Request-Id'] = $caller;
            $wait = '';
            $start = hrtime(true);
            try {
                [$status, $got, $text] = $this->fetch($method, ($base ?? $this->issuer) . $path, $head, $raw);
                $answered = $got['x-request-id'] ?? '';
                $this->observe?->__invoke(new Exchange($method, $path, $n, $status, $answered, (hrtime(true) - $start) / 1e9));
                $json = Json::parse($text);
                if ($status < 300) {
                    if ($json === null && trim($text) !== '') throw new WardreeveException('the answer is not a JSON object');
                    return new Answer($json, $got['x-authz-revision'] ?? '');
                }
                $failure = WardreeveException::refused($status, $json, $answered);
                $wait = $got['retry-after'] ?? '';
                if ($status === 401 && !$renewed && $by === null && $this->apiToken === '') { // revoked or expired early: one more try
                    $renewed = true;
                    $this->forgetToken($token);
                    continue;
                }
                if (!self::passing($status)) throw $failure;
            } catch (ConnectionException $e) {
                $failure = $e;
                $this->observe?->__invoke(new Exchange($method, $path, $n, 0, '', (hrtime(true) - $start) / 1e9, $e));
            }
            if (!$again || $n >= $this->attempts) throw $failure;
            usleep((int) (1e6 * (ctype_digit($wait) && (int) $wait <= 30 ? (int) $wait : self::pause($n))));
        }
    }

    /** Whether another try may change the answer. */
    private static function passing(int $status): bool { return \in_array($status, [429, 502, 503, 504], true); }

    /** Seconds to wait after the nth try. */
    private static function pause(int $n): float { return 0.1 * 2 ** $n * random_int(500, 1000) / 1000; }

    private function access(): string
    {
        if ($this->apiToken !== '') return $this->apiToken;
        if ($this->token === null) {
            $kept = $this->cache?->get($this->slot . 'token');
            if (\is_array($kept) && \is_string($kept['value'] ?? null) && \is_int($kept['until'] ?? null)) $this->token = ['value' => $kept['value'], 'until' => $kept['until']];
        }
        if ($this->token !== null && time() < $this->token['until']) return $this->token['value'];
        for ($n = 1;; ++$n) {
            try {
                $t = $this->grant(['grant_type' => 'client_credentials', 'scope' => $this->scopes, 'resource' => $this->issuer . '/api']);
            } catch (WardreeveException $e) {
                $passing = $e instanceof OAuthException ? $e->error === 'temporarily_unavailable' : $e instanceof ConnectionException || self::passing($e->status);
                if (!$passing || $n >= $this->attempts) throw $e;
                usleep((int) (1e6 * self::pause($n)));
                continue;
            }
            $life = $t->expiresIn - min(intdiv($t->expiresIn + 4, 5), 30);
            $this->token = ['value' => $t->accessToken, 'until' => time() + $life];
            if ($life > 0) $this->cache?->set($this->slot . 'token', $this->token, $life);
            return $t->accessToken;
        }
    }

    private function forgetToken(string $token): void
    {
        $this->token = null;
        $kept = $this->cache?->get($this->slot . 'token');
        if (\is_array($kept) && ($kept['value'] ?? null) === $token) $this->cache->delete($this->slot . 'token'); // and not a new one of another request
    }

    /**
     * Asks the token endpoint, for example with grant_type refresh_token.
     *
     * @param array<string, string> $form
     * @throws OAuthException if it refuses
     */
    public function grant(#[\SensitiveParameter] array $form): Tokens
    {
        $headers = ['Content-Type' => 'application/x-www-form-urlencoded', 'Accept' => 'application/json'];
        if ($this->clientSecret === '') $form['client_id'] = $this->clientId;
        else $headers['Authorization'] = 'Basic ' . base64_encode(urlencode($this->clientId) . ':' . urlencode($this->clientSecret)); // RFC 6749 §2.3.1
        [$status, $got, $text] = $this->fetch('POST', $this->issuer . '/oauth/token', $headers, http_build_query($form, '', '&'));
        $body = Json::parse($text);
        if ($status === 200 && Json::text($body, 'access_token') !== '') return new Tokens(Json::text($body, 'access_token'), Json::text($body, 'id_token'), Json::text($body, 'refresh_token'), \is_int($body['expires_in'] ?? null) ? $body['expires_in'] : 0, Json::text($body, 'scope'));
        if (Json::text($body, 'error') !== '') throw new OAuthException(Json::text($body, 'error'), Json::text($body, 'error_description'));
        throw WardreeveException::refused($status, ['detail' => 'the token endpoint gave no token'], $got['x-request-id'] ?? '');
    }

    // ---------------------------------------------------------------- tokens

    /**
     * Finds a key. A withdrawn key stops working after ten minutes; an unknown ID fetches the keys again, at most every 30 seconds, so that
     * invented IDs cannot keep the application busy; while the server is away, the known keys do for an hour.
     */
    private function key(string $kid): ?Key
    {
        if ($this->keys === null) {
            $kept = $this->cache?->get($this->slot . 'keys');
            if (\is_array($kept) && \is_array($kept['set'] ?? null) && \is_int($kept['at'] ?? null) && \is_int($kept['tried'] ?? null)) $this->keys = ['set' => $kept['set'], 'at' => $kept['at'], 'tried' => $kept['tried']];
        }
        $now = time();
        $k = $this->keys;
        $failure = null;
        $fresh = $k !== null && $now - $k['at'] < 600 && self::pick($k['set'], $kid) !== null;
        if (!$fresh && ($k === null || $now - $k['tried'] >= 30)) {
            try {
                [$status, , $text] = $this->fetch('GET', $this->issuer . '/oauth/jwks', ['Accept' => 'application/json'], null);
                $set = Json::parse($text);
                if ($status !== 200 || !\is_array($set['keys'] ?? null)) throw new WardreeveException('the signing keys cannot be fetched');
                $k = ['set' => $set, 'at' => $now, 'tried' => $now];
            } catch (WardreeveException $e) {
                if ($k === null) throw $e;
                $failure = $e;
                $k['tried'] = $now;
            }
            $this->keys = $k;
            $this->cache?->set($this->slot . 'keys', $k, 3600);
        }
        $key = self::pick($k['set'], $kid);
        if ($now - $k['at'] >= 3600) throw new WardreeveException('the signing keys could not be fetched for an hour', cause: $failure);
        if ($key === null && $failure !== null) throw $failure;
        return $key;
    }

    /** @param array<array-key, mixed> $set */
    private static function pick(array $set, string $kid): ?Key
    {
        foreach (Json::list($set['keys'] ?? null) as $k) {
            if (($k['kid'] ?? null) !== $kid || !\in_array($k['alg'] ?? null, ['ES256', 'RS256'], true)) continue;
            try {
                return JWK::parseKey($k);
            } catch (\DomainException | \UnexpectedValueException | \InvalidArgumentException) {
                return null;
            }
        }
        return null;
    }

    /** @return array<array-key, mixed> */
    private function open(#[\SensitiveParameter] string $token, string $typ, string $audience): array
    {
        $parts = explode('.', $token);
        $head = Json::parse(JWT::urlsafeB64Decode($parts[0]));
        $kid = Json::text($head, 'kid');
        if (\count($parts) !== 3 || $head === null || $kid === '' || \array_key_exists('crit', $head) || !\in_array(strtolower(Json::text($head, 'typ')), [$typ, "application/$typ"], true)) throw new TokenException();
        $key = $this->key($kid);
        if ($key === null || $key->getAlgorithm() !== ($head['alg'] ?? null)) throw new TokenException();
        $leeway = JWT::$leeway; // others in this process may have their own
        JWT::$leeway = self::SKEW;
        try {
            JWT::decode($token, $key);
        } catch (\Exception $e) {
            throw new TokenException($e);
        } finally {
            JWT::$leeway = $leeway;
        }
        $c = Json::parse(JWT::urlsafeB64Decode($parts[1])) ?? [];
        $aud = (array) ($c['aud'] ?? []);
        $number = static fn (string $name) => \is_int($c[$name] ?? null) || \is_float($c[$name] ?? null);
        if (($c['iss'] ?? null) !== $this->issuer || $aud !== [$audience] || !$number('exp') || !$number('iat')) throw new TokenException();
        return $c;
    }

    /**
     * Checks an access token (RFC 9068) without asking the server. It stays good until it expires, five minutes by default, even if the session has ended
     * since; check knows at once. Tokens bound to a key or certificate are refused, because this method cannot see the proof.
     *
     * @throws TokenException if the token is not good; other exceptions if that cannot be found out
     */
    public function verify(#[\SensitiveParameter] string $token): AccessToken
    {
        if ($this->audience === '') throw new \LogicException('wardreeve: an audience is needed to verify tokens');
        $c = $this->open($token, 'at+jwt', $this->audience);
        if (Json::text($c, 'sub') === '' || isset($c['cnf'])) throw new TokenException();
        return new AccessToken(Json::text($c, 'sub'), array_values(array_filter(explode(' ', Json::text($c, 'scope')), static fn ($s) => $s !== '')), $c);
    }

    /**
     * Reads the message of a back-channel logout (the form field logout_token).
     *
     * @throws TokenException if it is not good
     */
    public function signedOut(#[\SensitiveParameter] string $token): SignedOut
    {
        $c = $this->open($token, 'logout+jwt', $this->clientId);
        $out = new SignedOut(Json::text($c, 'sid'), Json::text($c, 'sub'));
        if (!\is_array($c['events'] ?? null) || !isset($c['events']['http://schemas.openid.net/event/backchannel-logout']) || isset($c['nonce']) || $out->session . $out->subject === '') throw new TokenException();
        return $out;
    }

    // ---------------------------------------------------------------- sign-in

    /** @internal */
    public static function random(): string { return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '='); }

    /** @internal */
    public static function challenge(#[\SensitiveParameter] string $verifier): string { return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='); }

    /**
     * Returns the address to send the browser to, and what to keep until it comes back.
     *
     * @param string $redirect the application's address for the answer, as registered
     * @param bool $strong with two factors
     * @param bool $fresh with a new sign-in
     * @param int $maxAge with a sign-in within so many seconds
     * @param bool $silent fails with login_required instead of showing a page
     * @param string $hint a username or email address to fill in
     * @param bool $create shows the registration first, if the tenant allows it
     * @param string $language of the pages, such as "fr". What the person chose themselves comes first
     * @return array{string, Login}
     */
    public function begin(string $redirect, string $scope = 'openid profile email', bool $strong = false, bool $fresh = false, int $maxAge = 0, bool $silent = false, string $hint = '', bool $create = false, string $language = ''): array
    {
        $login = new Login(self::random(), self::random(), self::random(), $redirect, $strong, $fresh ? time() : ($maxAge > 0 ? time() - $maxAge : 0));
        $q = ['response_type' => 'code', 'client_id' => $this->clientId, 'redirect_uri' => $redirect, 'scope' => $scope, 'state' => $login->state, 'nonce' => $login->nonce, 'code_challenge' => self::challenge($login->verifier), 'code_challenge_method' => 'S256']
            + array_filter(['acr_values' => $strong ? 'aal2' : '', 'prompt' => $silent ? 'none' : ($create ? 'create' : ($fresh ? 'login' : '')), 'max_age' => $maxAge > 0 && !$fresh ? (string) $maxAge : '', 'login_hint' => $hint, 'ui_locales' => $language], static fn ($v) => $v !== '');
        return [$this->issuer . '/oauth/authorize?' . http_build_query($q, '', '&'), $login];
    }

    /**
     * Takes the query that the browser brought back ($_GET) and returns the person. An exception means that nobody is signed in.
     *
     * @param array<array-key, mixed> $query
     */
    public function finish(Login $login, array $query): Identity
    {
        if ($login->state === '' || !hash_equals($login->state, Json::text($query, 'state'))) throw new WardreeveException('the answer does not belong to this sign-in');
        if (Json::text($query, 'iss') !== $this->issuer) throw new WardreeveException('the answer comes from another server');
        if (isset($query['error'])) throw new OAuthException(Json::text($query, 'error'), Json::text($query, 'error_description'));
        return $this->person($this->grant(['grant_type' => 'authorization_code', 'code' => Json::text($query, 'code'), 'redirect_uri' => $login->redirect, 'code_verifier' => $login->verifier]), $login->nonce, $login->strong, $login->after);
    }

    /** Checks the ID token of a sign-in and reads who it is. */
    private function person(Tokens $t, string $nonce, bool $strong, int $after): Identity
    {
        $c = $this->open($t->idToken, 'jwt', $this->clientId);
        if ($nonce === '' || Json::text($c, 'nonce') !== $nonce) throw new WardreeveException('the ID token belongs to another sign-in');
        if ($strong && ($c['acr'] ?? null) !== 'aal2') throw new WardreeveException('the person did not use two factors');
        if ($after > 0 && !(\is_int($c['auth_time'] ?? null) && $c['auth_time'] >= $after - self::SKEW)) throw new WardreeveException('the person did not sign in again');
        [$status, , $text] = $this->fetch('GET', $this->issuer . '/oauth/userinfo', ['Authorization' => 'Bearer ' . $t->accessToken, 'Accept' => 'application/json'], null);
        $info = $status === 200 ? Json::parse($text) : null;
        $sub = Json::text($c, 'sub');
        if ($info === null || $sub === '' || Json::text($info, 'sub') !== $sub) throw new WardreeveException('the user information cannot be had'); // OpenID Connect Core §5.3.2
        $all = $info + $c;
        return new Identity($sub, Json::text($all, 'sid'), Json::text($all, 'preferred_username'), Json::text($all, 'name'), Json::text($all, 'email'), ($all['email_verified'] ?? null) === true, Json::strings($all['groups'] ?? null), Json::strings($all['roles'] ?? null), $all, $t);
    }

    /** The address that ends the person's session and then leads back. With the ID token of the sign-in, Wardreeve does not ask again whether they want that. */
    public function signOutUrl(string $back, #[\SensitiveParameter] string $idToken = ''): string { return $this->issuer . '/oauth/logout?' . http_build_query(['client_id' => $this->clientId, 'post_logout_redirect_uri' => $back] + ($idToken === '' ? [] : ['id_token_hint' => $idToken]), '', '&'); }

    /**
     * Wardreeve's own page where people manage passkeys, password, second factors and sessions, for applications without one; see account. It leads back to the
     * home page that is registered for the client (client_uri).
     */
    public function accountUrl(): string { return $this->issuer . '/account/?' . http_build_query(['from' => $this->clientId]); }

    /**
     * What an API says about itself, so that programs which know only its address, such as assistants that use an MCP server, find the way to sign in (RFC 9728).
     * The audience must be the https address of the API, exactly as its users write it.
     *
     * @param string ...$scopes what they may ask for
     */
    public function describe(string ...$scopes): Description
    {
        $u = parse_url($this->audience);
        if (!\is_array($u) || !\in_array($u['scheme'] ?? '', ['http', 'https'], true) || !isset($u['host']) || isset($u['fragment'])) throw new \LogicException("wardreeve: the audience \"$this->audience\" is not the address of an API");
        $origin = $u['scheme'] . '://' . $u['host'] . (isset($u['port']) ? ':' . $u['port'] : '');
        return new Description($origin . '/.well-known/oauth-protected-resource' . rtrim($u['path'] ?? '', '/') . (isset($u['query']) ? '?' . $u['query'] : ''), Json::write(['resource' => $this->audience, 'authorization_servers' => [$this->issuer], 'bearer_methods_supported' => ['header']] + ($scopes === [] ? [] : ['scopes_supported' => array_values($scopes)])));
    }
}
