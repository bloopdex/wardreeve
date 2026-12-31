<?php

// A server whose answers a test can change, for php -S: it writes down what it hears and answers as the file "answers" says. See Stub.
$dir = getenv('STUB') ?: exit(1);
$path = (string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$answers = json_decode((string) file_get_contents("$dir/answers"), true);
if ($path !== '/ready') file_put_contents("$dir/heard", json_encode(['path' => $path, 'body' => file_get_contents('php://input'), 'headers' => array_change_key_case(getallheaders())]) . "\n", FILE_APPEND | LOCK_EX);
$a = $answers[$path] ?? ['status' => 404, 'body' => new stdClass()];
usleep((int) (1e6 * ($a['wait'] ?? 0)));
http_response_code($a['status'] ?? 200);
foreach ($a['headers'] ?? [] as $k => $v) header("$k: $v");
header('Content-Type: application/json');
echo json_encode($a['body'] ?? new stdClass());
