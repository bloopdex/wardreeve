<?php

declare(strict_types=1);

namespace Wardreeve\Tests;

use Illuminate\Contracts\Routing\UrlRoutable;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Routing\Middleware\SubstituteBindings;
use Illuminate\Routing\Router;
use Orchestra\Testbench\TestCase;
use Wardreeve\Client;
use Wardreeve\Json;
use Wardreeve\Laravel\Authorize;
use Wardreeve\Laravel\WardreeveServiceProvider;

/** With a whole application of Laravel: tokens from the contract's server, decisions from a stub in the place of an agent. */
final class LaravelTest extends TestCase
{
    private static ?Stub $stub = null;

    public static function tearDownAfterClass(): void
    {
        self::$stub = null;
        parent::tearDownAfterClass();
    }

    private static function stub(): Stub { return self::$stub ??= new Stub(); }

    /** @return array<string, mixed> */
    private static function good(): array { return Cases::of('verify')['good'][0]; }

    protected function getPackageProviders($app): array { return [WardreeveServiceProvider::class]; }

    /** @param Application $app */
    protected function defineEnvironment($app): void
    {
        $app->make('config')->set('wardreeve.issuer', self::good()['issuer']); // @phpstan-ignore method.nonObject
        $app->make('config')->set('wardreeve.audience', 'https://api.test'); // @phpstan-ignore method.nonObject
        $app->make('config')->set('wardreeve.agent', self::stub()->address); // @phpstan-ignore method.nonObject
        $app->make('config')->set('cache.default', 'array'); // @phpstan-ignore method.nonObject
    }

    /** @param Router $router */
    protected function defineRoutes($router): void
    {
        $router->get('/me', static fn (Request $r) => Authorize::access($r)->who->subject)->middleware('wardreeve');
        $router->get('/open', static fn (Request $r) => Authorize::access($r)->who->subject);
        $router->get('/documents/{id}', static fn (Request $r, string $id) => $id . Authorize::access($r)->decision?->obligations[0]->kind)->middleware('wardreeve:read,docs.document,id,mask');
        $router->get('/both/{id}', static fn (Request $r) => implode(' ', array_map(static fn ($o) => $o->kind, Authorize::access($r)->decision->obligations ?? [])))->middleware(['wardreeve:read,docs.document,id,mask', 'wardreeve:list,docs.document,id,mask', 'wardreeve']);
        $router->bind('thing', static fn () => new Thing());
        $router->get('/models/{thing}', static fn () => 'ok')->middleware([SubstituteBindings::class, 'wardreeve:read,docs.document,thing']);
        $router->get('/forgotten', static fn () => 'never')->middleware('wardreeve:read,docs.document');
    }

    public function testRoutes(): void
    {
        self::assertSame($this->app?->make(Client::class), $this->app?->make(Client::class));
        $token = ['Authorization' => 'Bearer ' . Json::text(self::good(), 'token')];
        $this->get('/me')->assertStatus(401)->assertHeader('WWW-Authenticate', 'Bearer')->assertHeader('Content-Type', 'application/problem+json')->assertJson(['code' => 'invalid_token']);
        $this->get('/me', ['Authorization' => 'Bearer x'])->assertStatus(401)->assertHeader('WWW-Authenticate', 'Bearer error="invalid_token"');
        $this->get('/me', $token)->assertOk()->assertSee(Json::text(self::good(), 'subject'));
        $this->get('/open', $token)->assertStatus(500);

        self::stub()->answer('/api/v1/check', ['decisions' => [['allowed' => true, 'obligations' => [['kind' => 'mask']]]]]);
        $this->get('/documents/7', $token)->assertOk()->assertSee('7mask');
        $asked = self::stub()->heard('/api/v1/check');
        self::assertStringContainsString('"resource":{"type":"docs.document","id":"7"}', $asked[0]['body']);
        self::assertStringContainsString('"supports":["mask"]', $asked[0]['body']);
        $this->get('/models/x', $token)->assertOk();
        self::assertStringContainsString('"id":"key-of-the-model"', self::stub()->heard('/api/v1/check')[1]['body']);
        $this->get('/forgotten', $token)->assertStatus(500);
        $this->get('/both/7', $token)->assertOk()->assertSee('mask mask');

        self::stub()->answer('/api/v1/check', ['decisions' => [['allowed' => false, 'message' => 'Ask Olga.']]]);
        $this->get('/documents/7', $token)->assertStatus(403)->assertJson(['detail' => 'Ask Olga.']);
        self::stub()->answer('/api/v1/check', [], 500);
        $this->get('/documents/7', $token)->assertStatus(503);
    }
}

final class Thing implements UrlRoutable
{
    public function getRouteKey(): string { return 'key-of-the-model'; }

    public function getRouteKeyName(): string { return 'id'; }

    public function resolveRouteBinding($value, $field = null) { return null; }

    public function resolveChildRouteBinding($childType, $value, $field) { return null; }
}
