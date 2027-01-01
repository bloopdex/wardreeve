<?php

declare(strict_types=1);

namespace Wardreeve\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\SimpleCache\CacheInterface;
use Wardreeve\Account;
use Wardreeve\Attempt;
use Wardreeve\Bearer;
use Wardreeve\Browser;
use Wardreeve\Client;
use Wardreeve\Confirmation;
use Wardreeve\ConnectionException;
use Wardreeve\Json;
use Wardreeve\Login;
use Wardreeve\OAuthException;
use Wardreeve\Question;
use Wardreeve\Ref;
use Wardreeve\Refusal;
use Wardreeve\Relationship;
use Wardreeve\Resource;
use Wardreeve\Subject;
use Wardreeve\TokenException;
use Wardreeve\Tokens;
use Wardreeve\WardreeveException;

/** A server in another process whose answers a test can change. */
final class Stub
{
    public readonly string $address;
    private readonly string $dir;
    private readonly \Closure $stop;
    /** @var array<string, array<string, mixed>> */
    private array $answers = [];

    public function __construct()
    {
        $s = stream_socket_server('tcp://127.0.0.1:0') ?: throw new \RuntimeException('no port');
        $this->address = 'http://' . stream_socket_get_name($s, false);
        fclose($s);
        $this->dir = sys_get_temp_dir() . '/wardreeve-' . bin2hex(random_bytes(6));
        mkdir($this->dir);
        $this->answer('/oauth/token', ['access_token' => 't1', 'expires_in' => 300]);
        $this->answer('/api/v1/check', ['decisions' => [['allowed' => true]]]);
        $log = ['file', $this->dir . '/log', 'w'];
        $process = proc_open([\PHP_BINARY, '-S', substr($this->address, 7), __DIR__ . '/stub.php'], [$log, $log, $log], $_, null, ['STUB' => $this->dir] + getenv()) ?: throw new \RuntimeException('no server');
        $this->stop = static function () use ($process): void {
            proc_terminate($process);
            proc_close($process);
        };
        for ($n = 0; $n < 200 && !@file_get_contents($this->address . '/ready', context: stream_context_create(['http' => ['ignore_errors' => true]])); ++$n) usleep(50_000);
    }

    public function __destruct()
    {
        ($this->stop)();
        foreach (['answers', 'heard', 'log'] as $f) @unlink("$this->dir/$f");
        @rmdir($this->dir);
    }

    /**
     * @param array<array-key, mixed>|object $body
     * @param array<string, string> $headers
     */
    public function answer(string $path, array|object $body, int $status = 200, array $headers = [], float $wait = 0): void
    {
        $this->answers[$path] = ['body' => $body, 'status' => $status, 'headers' => (object) $headers, 'wait' => $wait];
        file_put_contents($this->dir . '/answers', json_encode($this->answers), \LOCK_EX);
    }

    /** @return list<array{path: string, body: string, headers: array<string, string>}> */
    public function heard(string $path = ''): array
    {
        /** @var list<array{path: string, body: string, headers: array<string, string>}> $all */
        $all = array_map(static fn (string $l) => json_decode($l, true), is_file($this->dir . '/heard') ? file($this->dir . '/heard', \FILE_IGNORE_NEW_LINES) ?: [] : []);
        return array_values(array_filter($all, static fn (array $h) => $path === '' || $h['path'] === $path));
    }

    public function client(?CacheInterface $cache = null, int $attempts = 1, float $timeout = 10): Client { return new Client($this->address, 'c', 's', audience: 'https://api.test', cache: $cache, attempts: $attempts, timeout: $timeout); }
}

/** A cache that lives as long as a test, and can be told that time has passed. */
final class Memory implements CacheInterface
{
    /** @var array<string, mixed> */
    public array $all = [];

    public function get(string $key, mixed $default = null): mixed { return $this->all[$key] ?? $default; }

    public function set(string $key, mixed $value, int|\DateInterval|null $ttl = null): bool
    {
        $this->all[$key] = $value;
        return true;
    }

    public function delete(string $key): bool
    {
        unset($this->all[$key]);
        return true;
    }

    public function clear(): bool
    {
        $this->all = [];
        return true;
    }

    public function getMultiple(iterable $keys, mixed $default = null): iterable { throw new \LogicException(); }

    /** @param iterable<string, mixed> $values */
    public function setMultiple(iterable $values, int|\DateInterval|null $ttl = null): bool { throw new \LogicException(); }

    public function deleteMultiple(iterable $keys): bool { throw new \LogicException(); }

    public function has(string $key): bool { return isset($this->all[$key]); }

    /** Makes what is kept under a key that ends so older. */
    public function age(string $end, int $seconds): void
    {
        foreach ($this->all as $k => $v) {
            if (!str_ends_with($k, $end) || !\is_array($v)) continue;
            foreach (['at', 'tried', 'until'] as $t) if (\is_int($v[$t] ?? null)) $v[$t] -= $seconds;
            $this->all[$k] = $v;
        }
    }
}

final class BehaviourTest extends TestCase
{
    private static function question(): Question { return new Question('read', new Resource('docs.document', '1'), principal: 'p'); }

    /** @return list<array{string}> */
    public static function addresses(): array { return [[''], ['id.example.com'], ['http://id.example.com/t/a'], ['ftp://localhost'], ['localhost:80'], ['https:///t/a']]; }

    #[DataProvider('addresses')]
    public function testAddresses(string $bad): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new Client($bad);
    }

    #[DataProvider('addresses')]
    public function testAddressesOfAgents(string $bad): void
    {
        if ($bad === '') $bad = 'http://agent:8181';
        $this->expectException(\InvalidArgumentException::class);
        new Client('https://id.example.com/t/a', agent: $bad);
    }

    /** They would be the address above: your sessions, or you. */
    public function testIdsThatAreSteps(): void
    {
        $c = new Client('https://id.example.com/t/a', apiToken: 'agt_x');
        foreach ([fn () => $c->account('t')->endSession('.'), fn () => $c->account('t')->endSession('..'), fn () => $c->forget('docs', 'document', '..'), fn () => $c->call('DELETE', '/api/v1/me/sessions/%2E%2e?x')] as $f) {
            try {
                $f();
                self::fail('sent');
            } catch (\InvalidArgumentException $e) {
                self::assertStringContainsString('not an ID', $e->getMessage());
            }
        }
    }

    public function testThisMachineNeedsNoProxy(): void
    {
        putenv('http_proxy=http://127.0.0.1:1');
        try {
            $s = new Stub();
            $s->answer('/api/v1/check', ['decisions' => [['allowed' => true]]]);
            self::assertTrue((new Client('https://id.example.com/t/a', agent: $s->address))->check(self::question())->allowed);
        } finally {
            putenv('http_proxy');
        }
    }

    public function testBegin(): void
    {
        $c = new Client('https://id.example.com/t/a/', 'c 1');
        [$url, $login] = $c->begin('https://app.test/callback', strong: true, language: 'pt-BR');
        self::assertStringStartsWith('https://id.example.com/t/a/oauth/authorize?', $url);
        foreach (["state=$login->state", "nonce=$login->nonce", 'code_challenge_method=S256', 'acr_values=aal2', 'redirect_uri=https%3A%2F%2Fapp.test%2Fcallback', 'client_id=c+1', 'ui_locales=pt-BR'] as $part) self::assertStringContainsString($part, $url);
        self::assertStringNotContainsString($login->verifier, $url);
        self::assertSame(0, $login->after);
        self::assertStringContainsString('prompt=create', $c->begin('https://app.test/', create: true)[0]);
        self::assertStringContainsString('prompt=none', $c->begin('https://app.test/', silent: true, fresh: true)[0]);
        [$url, $login] = $c->begin('https://app.test/', maxAge: 60);
        self::assertStringContainsString('max_age=60', $url);
        self::assertEqualsWithDelta(time() - 60, $login->after, 5);
        self::assertStringEndsWith('&id_token_hint=x.y', $c->signOutUrl('https://app.test/', 'x.y'));
        self::assertSame('https://id.example.com/t/a/account/?from=c+1', $c->accountUrl());
    }

    public function testDescribe(): void
    {
        $d = (new Client('https://id.example.com/t/a', audience: 'https://tools.example.com/mcp'))->describe('tools.use');
        self::assertSame('https://tools.example.com/.well-known/oauth-protected-resource/mcp', $d->address);
        self::assertSame('{"resource":"https://tools.example.com/mcp","authorization_servers":["https://id.example.com/t/a"],"bearer_methods_supported":["header"],"scopes_supported":["tools.use"]}', $d->json);
        $this->expectException(\LogicException::class);
        (new Client('https://id.example.com/t/a', audience: 'app:docs'))->describe();
    }

    public function testSecretsStayOutOfLogs(): void
    {
        foreach ([new Question('a', new Resource('t', 'i'), token: 'hush', capability: 'hush'), new Login('hush', 'hush', 'hush', 'r'), new Tokens('hush', 'hush', 'hush', 1, ''), new Attempt('hush', 'hush', 'hush'), new Client('https://a.test', 'c', 'hush', 'hush', agentToken: 'hush')] as $o)
            self::assertStringNotContainsString('hush', print_r($o, true));
        try {
            new Client('https://a.test', 'c', 'hush', attempts: 0);
        } catch (\InvalidArgumentException $e) {
            self::assertStringNotContainsString('hush', print_r($e->getTrace(), true));
        }
    }

    public function testWhatTheApiReads(): void
    {
        $s = new Stub();
        $c = $s->client();
        $c->check(new Question('read', new Resource('docs.document', '1', ['isPublic' => true], [new Ref('docs.folder', 'f')]), token: 't', context: ['deviceKind' => 'phone'], supports: ['mask'], onBehalfOf: 'x'));
        self::assertSame('{"requests":[{"action":"read","resource":{"type":"docs.document","id":"1","attributes":{"isPublic":true},"parents":[{"type":"docs.folder","id":"f"}]},"token":"t","context":{"deviceKind":"phone"},"supports":["mask"],"on_behalf_of":"x"}]}', $s->heard('/api/v1/check')[0]['body']);
        $s->answer('/api/v1/applications/docs/relations', [], headers: ['X-Authz-Revision' => 'r1']);
        self::assertSame('r1', $c->write('docs', [new Relationship(new Ref('docs.document', '1'), 'reader', new Subject('group', 'g', 'member'), new \DateTimeImmutable('@0'))]));
        self::assertSame('{"add":[{"object":{"type":"docs.document","id":"1"},"relation":"reader","subject":{"type":"group","id":"g","relation":"member"},"expires_at":"1970-01-01T00:00:00.000+00:00"}],"remove":[]}', $s->heard('/api/v1/applications/docs/relations')[0]['body']);
        $s->answer('/api/v1/applications/docs/objects/document/a%2Fb%20%3F', []);
        $c->forget('docs', 'document', 'a/b ?');
        $s->answer('/api/v1/me', []);
        $c->account('person', new Browser('192.0.2.1', 'B', languages: 'ja'))->rename('x');
        $h = $s->heard('/api/v1/me')[0];
        self::assertSame(['Bearer person', '192.0.2.1', 'B', 'ja', '{"name":"x"}'], [$h['headers']['authorization'], $h['headers']['x-browser-ip'], $h['headers']['x-browser-agent'], $h['headers']['accept-language'], $h['body']]);
        $s->answer('/api/v1/login/answer', ['step' => 'second']);
        $c->signIn(new Browser())->answer(new Attempt('f', 'n', 'v'), 'passkey', response: json_decode('{"clientExtensionResults":{}}'));
        self::assertSame('{"flow":"f","method":"passkey","response":{"clientExtensionResults":{}}}', str_replace('"browser":{},', '', $s->heard('/api/v1/login/answer')[0]['body']));
    }

    public function testAnAnswerWithoutAVerdictIsNoPermit(): void
    {
        $s = new Stub();
        foreach ([['result' => 'allow'], ['allowed' => 'yes'], ['allowed' => 1], ['allowed' => null]] as $bad) {
            $s->answer('/api/v1/check', ['decisions' => [$bad]]);
            try {
                $s->client()->check(self::question());
                self::fail('a permit out of nothing');
            } catch (WardreeveException $e) {
                self::assertSame(0, $e->status);
            }
        }
    }

    public function testRequestsShareKeysAndTokenThroughTheCache(): void
    {
        $s = new Stub();
        $cache = new Memory();
        for ($n = 0; $n < 3; ++$n) $s->client($cache)->check(self::question());
        self::assertCount(1, $s->heard('/oauth/token'));
        (new Client($s->address, 'another', 's', cache: $cache))->check(self::question());
        self::assertCount(2, $s->heard('/oauth/token'), 'two applications share a token');

        // One that ended early is renewed, and the new one is kept.
        $s->answer('/api/v1/check', ['code' => 'invalid_token'], 401);
        $s->answer('/oauth/token', ['access_token' => 't2', 'expires_in' => 300]);
        try {
            $s->client($cache)->check(self::question());
            self::fail('401 is no permit');
        } catch (WardreeveException $e) {
            self::assertSame(401, $e->status);
        }
        self::assertSame(['Bearer t1', 'Bearer t2'], array_map(static fn ($h) => $h['headers']['authorization'], \array_slice($s->heard('/api/v1/check'), -2)));

        // One that ends soon is renewed in time.
        $s->answer('/api/v1/check', ['decisions' => [['allowed' => true]]]);
        $before = \count($s->heard('/oauth/token'));
        $cache->age('.token', 269);
        $s->client($cache)->check(self::question());
        self::assertCount($before, $s->heard('/oauth/token'));
        $cache->age('.token', 2);
        $s->client($cache)->check(self::question());
        self::assertCount($before + 1, $s->heard('/oauth/token'));
    }

    public function testKeysOutliveAnOutageButNotForLong(): void
    {
        /** @var array{issuer: string, token: string} $good */
        $good = Cases::of('verify')['good'][0];
        $cache = new Memory();
        $verify = static fn (string $token) => (new Client($good['issuer'], audience: 'https://api.test', cache: $cache))->verify($token);
        $verify($good['token']);
        $keys = array_values(array_filter(array_keys($cache->all), static fn ($k) => str_ends_with($k, '.keys')))[0];
        self::assertIsArray($cache->all[$keys]);
        $at = $cache->all[$keys]['at'];

        $verify($good['token']);
        self::assertSame($at, $cache->all[$keys]['at'], 'fetched again without need');
        $unknown = rtrim(strtr(base64_encode('{"alg":"ES256","typ":"at+jwt","kid":"who"}'), '+/', '-_'), '=') . strstr($good['token'], '.');
        foreach ([1, 2] as $_) {
            try {
                $verify($unknown);
                self::fail('an unknown key');
            } catch (TokenException) {
            }
        }
        self::assertSame($at, $cache->all[$keys]['at'], 'invented keys cause requests');

        // The same keys at a server that is away.
        $away = Json::text(Cases::of('verify')['the keys cannot be fetched'][0], 'issuer');
        $slot = 'wardreeve.' . hash('sha256', implode("\0", [$away, '', 'authz.check authz.write'])) . '.keys';
        $lost = Json::text(Cases::of('verify')['the keys cannot be fetched'][0], 'token');
        $there = static fn () => (new Client($away, audience: 'https://api.test', cache: $cache))->verify($lost);
        $cache->all[$slot] = $cache->all[$keys];
        $cache->age('.keys', 3000);
        self::assertNotSame('', $there()->subject);
        $cache->age('.keys', 700);
        try {
            $there();
            self::fail('keys of an hour ago');
        } catch (WardreeveException $e) {
            self::assertNotInstanceOf(TokenException::class, $e);
        }
    }

    public function testSlowServersAndRedirects(): void
    {
        $s = new Stub();
        $s->client()->check(self::question());
        $s->answer('/api/v1/check', [], wait: 1.5);
        $start = microtime(true);
        try {
            $s->client(timeout: 0.4)->check(self::question());
            self::fail('no answer is no permit');
        } catch (ConnectionException $e) {
            self::assertSame(0, $e->status);
        }
        self::assertLessThan(1.4, microtime(true) - $start);
        $evil = new Stub();
        $s->answer('/api/v1/check', [], 302, ['Location' => "$evil->address/api/v1/check"]);
        try {
            $s->client()->check(self::question());
            self::fail('a redirect is no permit');
        } catch (WardreeveException $e) {
            self::assertSame(302, $e->status);
        }
        self::assertSame([], $evil->heard());
    }

    public function testRefreshingSaysWhetherTheSessionIsOver(): void
    {
        $s = new Stub();
        $form = ['grant_type' => 'refresh_token', 'refresh_token' => 'r'];
        self::assertSame('t1', $s->client()->grant($form)->accessToken);
        self::assertSame('grant_type=refresh_token&refresh_token=r', $s->heard('/oauth/token')[0]['body']);
        $s->answer('/oauth/token', ['error' => 'invalid_grant'], 400);
        try {
            $s->client()->grant($form);
            self::fail('it is over');
        } catch (OAuthException $e) {
            self::assertSame('invalid_grant', $e->error);
        }
        $s->answer('/oauth/token', [], 503);
        try {
            $s->client()->grant($form);
            self::fail('it is away');
        } catch (WardreeveException $e) {
            self::assertSame([503, false], [$e->status, $e instanceof OAuthException]);
        }
    }

    public function testConfirm(): void
    {
        $s = new Stub();
        foreach (['require_aal' => Confirmation::TwoFactors, 'reauthenticate' => Confirmation::SignIn] as $kind => $want) {
            $s->answer('/api/v1/me', ['code' => 'step_up_required', 'required' => [['kind' => $kind, 'args' => ['2']]]], 403);
            try {
                $s->client()->account('x')->rename('y');
                self::fail('it needs a confirmation');
            } catch (WardreeveException $e) {
                self::assertSame($want, Account::confirm($e));
            }
        }
        self::assertSame(Confirmation::None, Account::confirm(new \RuntimeException()));
    }

    public function testBearer(): void
    {
        /** @var array{issuer: string, token: string} $good */
        $good = Cases::of('verify')['good'][0];
        $s = new Stub();
        $b = new Bearer(new Client($good['issuer'], audience: 'https://api.test', agent: $s->address, attempts: 1), true);
        $where = 'resource_metadata="https://api.test/.well-known/oauth-protected-resource"';
        $refused = static function (\Closure $f): Refusal {
            try {
                $f();
            } catch (Refusal $e) {
                return $e;
            }
            self::fail('this must be refused');
        };
        foreach (['' => '', 'Basic x' => '', 'Bearer ' => '', 'Bearer x' => 'error="invalid_token", '] as $header => $why) {
            $e = $refused(static fn () => $b->authenticate($header));
            self::assertSame([401, "Bearer $why$where"], [$e->status, $e->challenge]);
        }
        $a = $b->authenticate('bearer ' . $good['token']);
        $ask = static fn () => $b->authorize($a, 'read', new Resource('docs.document', '1'), ['mask']);
        self::assertTrue($ask()->decision?->allowed);
        self::assertStringContainsString('"supports":["mask"]', $s->heard('/api/v1/check')[0]['body']);
        foreach ([
            [['allowed' => false, 'reason' => 'no_permission', 'message' => 'Ask Olga.'], 403, '', 'no_permission'],
            [['allowed' => false, 'required' => [['kind' => 'require_aal', 'args' => ['2']]]], 401, 'Bearer error="insufficient_user_authentication", acr_values="aal2"', 'step_up_required'],
            [['allowed' => false, 'required' => [['kind' => 'reauthenticate', 'args' => ['300']]]], 401, 'Bearer error="insufficient_user_authentication", max_age="300"', 'step_up_required'],
            [['allowed' => false, 'required' => [['kind' => 'reauthenticate', 'args' => ['1", x="']]]], 403, '', 'forbidden'],
        ] as [$d, $status, $challenge, $problem]) {
            $s->answer('/api/v1/check', ['decisions' => [$d]]);
            $e = $refused($ask);
            self::assertSame([$status, $challenge, $problem], [$e->status, $e->challenge, $e->problem]);
        }
        $s->answer('/api/v1/check', [], 503);
        self::assertSame(503, $refused($ask)->status);
        $away = Cases::of('verify')['the keys cannot be fetched'][0];
        self::assertSame(503, $refused(static fn () => (new Bearer(new Client(Json::text($away, 'issuer'), audience: 'https://api.test')))->authenticate('Bearer ' . Json::text($away, 'token')))->status);
    }
}
