# wardreeve-client for PHP

Sign people in and ask who may do what, with [Wardreeve](https://github.com/bloopdex/wardreeve). Beta, for evaluation: nobody outside the project has examined it. PHP 8.3 or newer, with curl and OpenSSL.

New after 1.0.0-beta.4, and not in Packagist. Each release from then on has it as a file: put `wardreeve-client-php-VERSION.zip` into a directory of your project, such as `packages`, and

```sh
composer config repositories.wardreeve artifact packages
composer require bloopdex/wardreeve-client:VERSION
```

```php sdk/php/example/quickstart.php
use Wardreeve\Client;
use Wardreeve\Question;
use Wardreeve\Resource;
$wardreeve = new Client((string) getenv('WARDREEVE_ISSUER'), (string) getenv('WARDREEVE_CLIENT_ID'), (string) getenv('WARDREEVE_CLIENT_SECRET'));
$decision = $wardreeve->check(new Question('read', new Resource('docs.document', '1'), principal: $person)); // or token
```

**Give it a cache** (`cache:`, any PSR-16) that the requests of your application share, such as APCu or Redis. PHP forgets everything after each request, and without a cache each one fetches the keys and a token again. Whoever can write into that cache can forge tokens, so do not share it with
programs that you trust less.

## Laravel

The provider is found by itself. It reads `WARDREEVE_ISSUER`, `WARDREEVE_CLIENT_ID`, `WARDREEVE_CLIENT_SECRET` and `WARDREEVE_AUDIENCE`, and uses the default cache store. `php artisan vendor:publish --tag=wardreeve` copies the configuration, to change more. Then, in `routes/api.php`:

```php
Route::get('/me', fn (Request $r) => Authorize::access($r)->who->subject)->middleware('wardreeve');
Route::get('/documents/{id}', [DocumentController::class, 'show'])->middleware('wardreeve:read,docs.document');
```

`wardreeve:ACTION,TYPE,PARAMETER,OBLIGATION…`: the parameter of the route with the ID or the model is `id` if you name none.

## Symfony

```yaml
# config/packages/security.yaml
security:
  providers: { nobody: { memory: null } }
  firewalls:
    api: { pattern: ^/api, stateless: true, provider: nobody, access_token: { token_handler: Wardreeve\Symfony\TokenHandler } }
  access_control: [{ path: ^/api, roles: ROLE_USER }]

# config/services.yaml
services:
  _defaults: { autowire: true, autoconfigure: true }
  Wardreeve\Client:
    arguments:
      $issuer: '%env(WARDREEVE_ISSUER)%'
      $clientId: '%env(WARDREEVE_CLIENT_ID)%'
      $clientSecret: '%env(WARDREEVE_CLIENT_SECRET)%'
      $audience: '%env(WARDREEVE_AUDIENCE)%'
      $requestId: null
      $observe: null
      $cache: '@wardreeve.cache'
  wardreeve.cache: { class: Symfony\Component\Cache\Psr16Cache, arguments: ['@cache.app'] }
  Wardreeve\Symfony\TokenHandler: ~
  Wardreeve\Symfony\AccessVoter: ~
```

Then `$this->denyAccessUnlessGranted('read', new Resource('docs.document', $id));`. The voter names no obligations, so a permit that has some is a refusal there; ask with `Client::check` for those.

See [all libraries](https://github.com/bloopdex/wardreeve/tree/main/sdk), [frameworks](https://github.com/bloopdex/wardreeve/blob/main/docs/integrations/frameworks.md) and `example/app.php`, a whole application without a framework.
