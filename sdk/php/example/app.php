<?php

/**
 * A small application: people sign in with Wardreeve, and Wardreeve decides who may see which document. Its settings come from the environment; see
 * ../../README.md. Run after composer install: php -S localhost:8081 example/app.php
 */

declare(strict_types=1);

use Wardreeve\Bearer;
use Wardreeve\Client;
use Wardreeve\Identity;
use Wardreeve\Login;
use Wardreeve\Question;
use Wardreeve\Ref;
use Wardreeve\Refusal;
use Wardreeve\Relationship;
use Wardreeve\Resource;
use Wardreeve\Subject;
use Wardreeve\TokenException;
use Wardreeve\WardreeveException;

require __DIR__ . '/../vendor/autoload.php';
require __DIR__ . '/Files.php';

/** Ends a request with a status and a text. */
final class Stop extends Exception {}

$env = static fn (string $name): string => (string) getenv($name);
$address = $env('APP_ADDRESS'); // http://localhost:8081
$files = new Files($env('APP_DATA') ?: sys_get_temp_dir() . '/wardreeve-example-' . hash('sha256', $address)); // use your database, and APCu or Redis as the cache
$wardreeve = new Client($env('WARDREEVE_ISSUER'), $env('WARDREEVE_CLIENT_ID'), $env('WARDREEVE_CLIENT_SECRET'), audience: $env('WARDREEVE_AUDIENCE'), cache: $files);

session_save_path($files->directory);
session_start(['name' => 'session', 'cookie_httponly' => true, 'cookie_samesite' => 'Lax', 'cookie_secure' => str_starts_with($address, 'https:'), 'use_strict_mode' => true]);

$who = static function () use ($files): ?Identity {
    $who = $_SESSION['who'] ?? null;
    return $who instanceof Identity && !$files->has("ended.$who->session") && !$files->has("ended.$who->subject") ? $who : null;
};
$person = static fn (): string => $who()->subject ?? throw new Stop('Please sign in.', 401);
$field = static fn (string $name): string => is_string($_POST[$name] ?? null) ? $_POST[$name] : '';
$json = static function (mixed $value, int $status = 200): void {
    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
};
['REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri] = array_filter($_SERVER, is_string(...)) + ['REQUEST_METHOD' => '', 'REQUEST_URI' => ''];
$path = (string) parse_url($uri, PHP_URL_PATH);

try {
    switch ("$method $path") {
        case 'GET /':
            header('Content-Type: text/plain; charset=utf-8');
            echo 'Hello ', $who()->username ?? 'stranger';
            break;
        case 'GET /login':
            [$url, $_SESSION['login']] = $wardreeve->begin("$address/callback");
            header("Location: $url", true, 303);
            break;
        case 'GET /callback':
            $login = $_SESSION['login'] ?? null;
            unset($_SESSION['login']);
            if (!$login instanceof Login) throw new Stop('Please start again.', 400);
            try {
                $_SESSION['who'] = $wardreeve->finish($login, $_GET);
            } catch (WardreeveException $e) {
                error_log((string) $e);
                throw new Stop('You are not signed in.', 403);
            }
            session_regenerate_id(true); // a new ID, so that nobody can prepare one
            header('Location: /', true, 303);
            break;
        case 'GET /logout':
            session_destroy();
            header('Location: ' . $wardreeve->signOutUrl("$address/"), true, 303);
            break;
        case 'POST /signed-out': // Wardreeve says when a session ended elsewhere
            try {
                $out = $wardreeve->signedOut($field('logout_token'));
            } catch (TokenException) {
                throw new Stop('', 400);
            }
            $files->set('ended.' . ($out->session ?: $out->subject), true); // better: delete those sessions from your database
            header('Cache-Control: no-store');
            break;
        case 'GET /documents':
            $may = $wardreeve->listObjects(new Question('read', new Resource('docs.document', '*'), principal: $person()));
            $json(array_values(array_filter($files->documents(), static fn (string $id) => $may->allows(new Ref('docs.document', $id)) === true, ARRAY_FILTER_USE_KEY))); // where policies need attributes, ask check() if it is null
            break;
        case 'POST /documents':
            $id = bin2hex(random_bytes(16));
            $wardreeve->write('docs', add: [new Relationship(new Ref('docs.document', $id), 'owner', new Subject('user', $person()))]);
            $files->set("document.$id", ['title' => $field('title')]);
            $json(['id' => $id], 201);
            break;
        default:
            if (preg_match('~^/documents/([^/]+)$~', $path, $m)) {
                $d = $wardreeve->check(new Question('read', new Resource('docs.document', $m[1]), principal: $person()));
                if (!$d->allowed) throw new Stop($d->message ?: 'You may not see this.', 403);
            } elseif (preg_match('~^/api/documents/([^/]+)$~', $path, $m)) { // the same for programs that bring an access token
                $bearer = new Bearer($wardreeve);
                $header = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
                $bearer->authorize($bearer->authenticate(is_string($header) ? $header : ''), 'read', new Resource('docs.document', $m[1]));
            } else {
                throw new Stop('There is no such page.', 404);
            }
            $json($files->get("document.$m[1]"));
    }
} catch (Stop $e) {
    http_response_code($e->getCode());
    echo $e->getMessage();
} catch (Refusal $e) {
    http_response_code($e->status);
    foreach ($e->headers() as $k => $v) header("$k: $v");
    echo $e->body();
} catch (WardreeveException $e) {
    error_log((string) $e);
    http_response_code(503);
    echo 'This does not work right now.';
}
