<?php

declare(strict_types=1);

namespace Wardreeve\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Wardreeve\Browser;
use Wardreeve\Client;
use Wardreeve\Decision;
use Wardreeve\Exchange;
use Wardreeve\Json;
use Wardreeve\Login;
use Wardreeve\OAuthException;
use Wardreeve\Objects;
use Wardreeve\Question;
use Wardreeve\Ref;
use Wardreeve\Resource;
use Wardreeve\TokenException;
use Wardreeve\WardreeveException;
use Wardreeve\Webhook;
use Wardreeve\WebhookException;

/** The cases of internal/contract. */
final class Cases
{
    /** @var array<string, mixed>|null */
    private static ?array $all = null;

    /** @return array<string, mixed> */
    public static function all(): array
    {
        $address = getenv('WARDREEVE_CONTRACT') ?: throw new \LogicException('WARDREEVE_CONTRACT is not set; see ContractTest');
        /** @var array<string, mixed> $all */
        $all = self::$all ?? json_decode((string) file_get_contents("$address/cases"), true);
        return self::$all = $all;
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function of(string $kind): array
    {
        $out = [];
        foreach (Json::list(self::all()[$kind] ?? null) as $x) $out[Json::text($x, 'name')] = [$x];
        return $out;
    }

    /**
     * @param array<string, mixed> $x
     * @param (\Closure(Exchange): mixed)|null $observe
     */
    public static function connect(array $x, ?\Closure $observe = null): Client
    {
        $all = self::all();
        return new Client(Json::text($x, 'issuer'), Json::text($all, 'client_id'), Json::text($all, 'client_secret'), audience: Json::text($all, 'audience'), agent: Json::text($x, 'agent'), agentToken: 'agent-token', requestId: static fn () => 'caller-1', observe: $observe);
    }
}

/** The cases that every client library must pass. Run: go run ./sdk/contract sdk/php php vendor/bin/phpunit */
final class ContractTest extends TestCase
{
    /** @return array<string, array{array<string, mixed>}> */
    public static function verify(): array { return Cases::of('verify'); }

    /** @return array<string, array{array<string, mixed>}> */
    public static function signedOut(): array { return Cases::of('signed_out'); }

    /** @return array<string, array{array<string, mixed>}> */
    public static function finish(): array { return Cases::of('finish'); }

    /** @return array<string, array{array<string, mixed>}> */
    public static function own(): array { return Cases::of('own'); }

    /** @return array<string, array{array<string, mixed>}> */
    public static function calls(): array { return Cases::of('calls'); }

    /** @return array<string, array{array<string, mixed>}> */
    public static function webhooks(): array { return Cases::of('webhooks'); }

    /** @param array<string, mixed> $x */
    #[DataProvider('webhooks')]
    public function testWebhooks(array $x): void
    {
        if (!$x['ok']) $this->expectException($x['secret'] === 'whsec_' ? \InvalidArgumentException::class : WebhookException::class);
        $e = Webhook::read(Json::text($x, 'secret'), static fn (string $name) => Json::text($x['headers'], $name), Json::text($x, 'body'));
        self::assertSame(['e1', 'user.created', 'Ulf Ü 日本'], [$e['id'], $e['type'], Json::text($e['data'], 'name')]);
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function visible(): array { return Cases::of('visible'); }

    /** @param array{ok: bool, decision: array<string, mixed>, record: array<string, mixed>, want: mixed} $x */
    #[DataProvider('visible')]
    public function testVisible(array $x): void
    {
        if (!$x['ok']) $this->expectException(\LogicException::class);
        self::assertEquals($x['want'], Decision::of($x['decision'])->visible($x['record']));
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function lists(): array { return Cases::of('lists'); }

    /** @param array{list: array<string, mixed>, object: array{type: string, id: string}, inside: ?list<array{type: string, id: string}>, want: string} $x */
    #[DataProvider('lists')]
    public function testLists(array $x): void
    {
        $inside = array_map(static fn (array $r) => new Ref($r['type'], $r['id']), $x['inside'] ?? []);
        self::assertSame(['yes' => true, 'no' => false, 'ask' => null][$x['want']], Objects::of($x['list'])->allows(new Ref($x['object']['type'], $x['object']['id']), ...$inside));
    }

    /** @param \Closure(): mixed $f */
    private static function failure(\Closure $f): WardreeveException
    {
        try {
            $f();
        } catch (WardreeveException $e) {
            return $e;
        }
        self::fail('this must be refused');
    }

    /** @param array<string, mixed> $x */
    #[DataProvider('verify')]
    public function testVerify(array $x): void
    {
        $verify = static fn () => Cases::connect($x)->verify(Json::text($x, 'token'));
        if ($x['ok']) self::assertSame([$x['subject'], ['openid', 'profile']], [($a = $verify())->subject, $a->scopes]);
        else self::assertSame(!$x['unavailable'], self::failure($verify) instanceof TokenException);
    }

    /** @param array<string, mixed> $x */
    #[DataProvider('signedOut')]
    public function testSignedOut(array $x): void
    {
        $read = static fn () => Cases::connect($x)->signedOut(Json::text($x, 'token'));
        if ($x['ok']) self::assertSame([$x['session'], $x['subject']], [($s = $read())->session, $s->subject]);
        else self::assertInstanceOf(TokenException::class, self::failure($read));
    }

    /** @param array<string, mixed> $x */
    #[DataProvider('finish')]
    public function testFinish(array $x): void
    {
        /** @var array{state: string, nonce: string, verifier: string, redirect: string, strong: bool, after: int} $l */
        $l = $x['login'];
        parse_str(Json::text($x, 'query'), $query);
        $finish = static fn () => Cases::connect($x)->finish(new Login(...$l), $query);
        if ($x['ok']) {
            $who = $finish();
            self::assertSame(['ulf', 'Ulf Ü', ['staff'], true], [$who->username, $who->name, $who->groups, $who->emailVerified]);
            return;
        }
        $e = self::failure($finish);
        self::assertSame($x['code'], $e instanceof OAuthException ? $e->error : '');
    }

    /** @param array<string, mixed> $x */
    #[DataProvider('own')]
    public function testOwn(array $x): void
    {
        $c = Cases::connect($x);
        $browser = new Browser('198.51.100.7', 'Test Browser', languages: 'ja');
        $at = $c->signIn($browser)->begin('openid', strong: $x['strong'] === true);
        self::assertSame(['identify', ['password', 'provider'], 'okta', null], [$at->step, $at->methods, $at->providers[0]->provider, $at->person]);
        self::assertNotNull($at->attempt);
        $answer = static fn () => $c->signIn($browser)->answer($at->attempt, 'password', login: 'ulf', password: Json::text($x, 'password'));
        if (!$x['ok']) {
            self::assertSame($x['code'], self::failure($answer)->problem);
            return;
        }
        $done = $answer();
        self::assertSame(['done', 'Ulf Ü', null], [$done->step, $done->person?->name, $done->attempt]);
        self::assertNotNull($done->person);
        self::assertSame('ulf', Json::text($c->account($done->person->tokens->accessToken, $browser)->get()['user'] ?? null, 'username'));
    }

    /** @param array<string, mixed> $x */
    #[DataProvider('calls')]
    public function testCalls(array $x): void
    {
        /** @var \ArrayObject<int, Exchange> $heard */
        $heard = new \ArrayObject();
        $c = Cases::connect($x, static fn (Exchange $e) => $heard->append($e));
        $q = new Question('read', new Resource('docs.document', '1'), principal: 'p');
        $run = static fn () => match ($x['do']) {
            'check' => array_map(static fn ($d) => self::assertTrue($d->allowed), $c->checkAll([$q, $q])),
            'post' => $c->call('POST', '/api/v1/things', new \stdClass()),
            'name' => $c->name('docs', 'document', ['1' => 'Budget']),
            default => $c->call('DELETE', '/api/v1/things/1'),
        };
        if ($x['ok']) $run();
        else {
            $e = self::failure($run);
            self::assertSame($x['status'], $e->status);
            if ($x['code'] !== '') self::assertSame($x['code'], $e->problem);
            if ($e->status !== 0) self::assertSame($heard[\count($heard) - 1]?->requestId, $e->requestId);
        }
        self::assertSame($x['requests'], (int) file_get_contents(Json::text($x, 'issuer') . '/count'));
        self::assertCount(\is_int($x['events']) ? $x['events'] : -1, $heard);
    }
}
