<?php

declare(strict_types=1);

namespace Wardreeve\Laravel;

use Illuminate\Contracts\Cache\Factory as Caches;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Contracts\Routing\UrlRoutable;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Illuminate\Support\ServiceProvider;
use Symfony\Component\HttpFoundation\Response;
use Wardreeve\Access;
use Wardreeve\Bearer;
use Wardreeve\Client;
use Wardreeve\Refusal;
use Wardreeve\Resource;

/** Makes a Wardreeve\Client from config/wardreeve.php, and the middleware "wardreeve". Laravel finds it by itself. */
final class WardreeveServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/wardreeve.php', 'wardreeve');
        $this->app->singleton(Client::class, static function (Application $app): Client {
            /** @var array{issuer: ?string, client_id: ?string, client_secret: ?string, audience: ?string, scopes: string, cache: ?string, agent: ?string, agent_token: ?string, authorities: ?string} $c */
            $c = $app->make(Config::class)->get('wardreeve');
            return new Client((string) $c['issuer'], (string) $c['client_id'], (string) $c['client_secret'], audience: (string) $c['audience'], scopes: $c['scopes'], agent: (string) $c['agent'], agentToken: (string) $c['agent_token'], cache: $app->make(Caches::class)->store($c['cache']), authorities: (string) $c['authorities']);
        });
        $this->app->singleton(Bearer::class, static fn (Application $app) => new Bearer($app->make(Client::class), $app->make(Config::class)->get('wardreeve.described') === true));
    }

    public function boot(Router $router): void
    {
        $router->aliasMiddleware('wardreeve', Authorize::class);
        $this->publishes([__DIR__ . '/../config/wardreeve.php' => $this->app->configPath('wardreeve.php')], 'wardreeve');
    }
}

/**
 * Lets requests through that bring a good access token, and with an action and a type only if whoever brings it may do that:
 *
 *     Route::get('/me', ...)->middleware('wardreeve');
 *     Route::get('/documents/{id}', ...)->middleware('wardreeve:read,docs.document');
 *     Route::get('/people/{person}', ...)->middleware('wardreeve:read,hr.person,person,mask');   // carries out the obligation "mask"
 *
 * Authorize::access($request) then says who it is, and has the decision.
 */
final readonly class Authorize
{
    public function __construct(private Bearer $bearer) {}

    /**
     * @param \Closure(Request): Response $next
     * @param string $key the name of the route parameter with the ID, or with a model whose route key is the ID
     */
    public function handle(Request $request, \Closure $next, string $action = '', string $type = '', string $key = 'id', string ...$supports): Response
    {
        try {
            $a = $this->bearer->authenticate((string) $request->headers->get('Authorization'));
            $before = $request->attributes->get(Access::class); // from the same middleware further out
            if ($before instanceof Access) $a = new Access($a->token, $a->who, $before->decision);
            if ($action !== '') {
                $id = $request->route($key);
                if ($id instanceof UrlRoutable) $id = $id->getRouteKey();
                if ($type === '' || !\is_scalar($id) || (string) $id === '') throw new \LogicException("wardreeve: this route has no parameter \"$key\", or its middleware no type, to ask about");
                $a = $this->bearer->authorize($a, $action, new Resource($type, (string) $id), array_values($supports));
            }
        } catch (Refusal $e) {
            if ($e->status === 503) report($e);
            return new Response($e->body(), $e->status, $e->headers());
        }
        $request->attributes->set(Access::class, $a);
        return $next($request);
    }

    /** Who makes this request, and the decision. */
    public static function access(Request $request): Access
    {
        $a = $request->attributes->get(Access::class);
        return $a instanceof Access ? $a : throw new \LogicException('wardreeve: this route does not have the middleware "wardreeve"');
    }
}
