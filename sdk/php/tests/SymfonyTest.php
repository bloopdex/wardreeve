<?php

declare(strict_types=1);

namespace Wardreeve\Tests;

use PHPUnit\Framework\TestCase;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;
use Wardreeve\Client;
use Wardreeve\Json;
use Wardreeve\Resource;
use Wardreeve\Symfony\AccessVoter;
use Wardreeve\Symfony\TokenHandler;

/** A whole application of Symfony, configured as sdk/php/README.md says. */
final class App extends Kernel
{
    use MicroKernelTrait;

    public function __construct(private readonly string $issuer, private readonly string $agent) { parent::__construct('test' . substr(hash('sha256', $issuer . $agent), 0, 8), false); }

    /** @return iterable<FrameworkBundle|SecurityBundle> */
    public function registerBundles(): iterable { return [new FrameworkBundle(), new SecurityBundle()]; }

    public function getCacheDir(): string { return sys_get_temp_dir() . '/wardreeve-symfony/' . $this->environment; }

    public function getLogDir(): string { return $this->getCacheDir(); }

    protected function configureContainer(ContainerConfigurator $c): void
    {
        $c->extension('framework', ['secret' => 'test', 'test' => true, 'http_method_override' => false, 'handle_all_throwables' => true, 'php_errors' => ['log' => false]]);
        $c->extension('security', ['firewalls' => ['api' => ['stateless' => true, 'provider' => 'nobody', 'access_token' => ['token_handler' => TokenHandler::class]]], 'providers' => ['nobody' => ['memory' => null]], 'access_control' => [['path' => '^/', 'roles' => 'ROLE_USER']]]);
        $s = $c->services()->defaults()->autowire()->autoconfigure();
        $s->set(Client::class)->args(['$issuer' => $this->issuer, '$audience' => 'https://api.test', '$agent' => $this->agent, '$attempts' => 1, '$requestId' => null, '$observe' => null, '$cache' => null]);
        $s->set(TokenHandler::class);
        $s->set(AccessVoter::class);
        $s->set(self::class . 'Controller', Controller::class)->public()->tag('controller.service_arguments');
    }

    protected function configureRoutes(RoutingConfigurator $r): void { $r->add('d', '/documents/{id}')->controller(self::class . 'Controller'); }
}

final readonly class Controller
{
    public function __construct(private Security $security) {}

    public function __invoke(string $id): Response
    {
        if (!$this->security->isGranted('read', new Resource('docs.document', $id))) throw new AccessDeniedHttpException();
        return new Response($id . ' ' . $this->security->getUser()?->getUserIdentifier());
    }
}

final class SymfonyTest extends TestCase
{
    public function testRequests(): void
    {
        $stub = new Stub();
        $good = Cases::of('verify')['good'][0];
        $get = static function (array $x, string $token) use ($stub): Response {
            $app = new App(Json::text($x, 'issuer'), $stub->address);
            $r = Request::create('/documents/7');
            if ($token !== '') $r->headers->set('Authorization', "Bearer $token");
            $a = $app->handle($r);
            $app->shutdown();
            restore_exception_handler();
            return $a;
        };
        $a = $get($good, Json::text($good, 'token'));
        self::assertSame([200, '7 ' . Json::text($good, 'subject')], [$a->getStatusCode(), $a->getContent()]);
        self::assertStringContainsString('"token":', $stub->heard('/api/v1/check')[0]['body']);
        self::assertSame(401, $get($good, '')->getStatusCode());
        $a = $get($good, 'x');
        self::assertSame(401, $a->getStatusCode());
        self::assertStringContainsString('invalid_token', (string) $a->headers->get('WWW-Authenticate'));
        $stub->answer('/api/v1/check', ['decisions' => [['allowed' => false]]]);
        self::assertSame(403, $get($good, Json::text($good, 'token'))->getStatusCode());
        $stub->answer('/api/v1/check', [], 500);
        self::assertSame(503, $get($good, Json::text($good, 'token'))->getStatusCode());
        $away = Cases::of('verify')['the keys cannot be fetched'][0];
        self::assertSame(503, $get($away, Json::text($away, 'token'))->getStatusCode());
    }
}
