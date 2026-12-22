<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/ObzivClient.php';

use Obziv\ObzivClient;

$sent = [];
$client = ObzivClient::init(apiKey: 'obz_test_php', serviceName: 'laravel-api', environment: 'staging');
$client->setTransport(static function (string $path, array $payload) use (&$sent): void {
    $sent[] = ['path' => $path, 'payload' => $payload];
});

// 1. /health is ignored
$client->traceHttpRequest('GET', '/health', [], static fn() => ['status' => 200]);
$client->flush();
assert(count($sent) === 0, 'Expected /health to be ignored');

// 2. Real request propagates trace context to child DB span, redacts payloads & query, prefers public IP
$client->traceHttpRequest(
    'POST',
    '/api/v1/checkout?page=1&token=leak_me',
    [
        'Content-Type' => 'application/json',
        'X-Real-IP' => '10.0.0.5',
        'X-Forwarded-For' => '10.0.0.2, 159.195.42.80',
        'User-Agent' => 'php-test-agent',
    ],
    static function () use ($client): array {
        $client->traceDb('mysql', 'SELECT * FROM orders WHERE id = ?', static fn() => true);
        return ['status' => 201, 'body' => json_encode(['ok' => true, 'token' => 'resp_secret'])];
    },
    '127.0.0.1',
    null,
    json_encode(['sku' => 'OBZ-1', 'password' => 'secret123', 'api_key' => 'sk_live_999'])
);
$client->flush();

assert(count($sent) === 1, 'Expected 1 batched trace');
assert($sent[0]['path'] === '/api/v1/telemetry/ingest', 'Expected ingest path');
$spans = $sent[0]['payload']['spans'];
assert(count($spans) === 2, 'Expected HTTP + DB span');
assert($spans[0]['kind'] === 'db' && $spans[1]['kind'] === 'http');
assert($spans[0]['parent_span_id'] === $spans[1]['span_id'], 'DB span must nest under HTTP span');
assert($spans[1]['attributes']['http.client_ip'] === '159.195.42.80', 'Expected public IP');
assert(!str_contains($spans[1]['attributes']['http.query_string'], 'leak_me'), 'Query token must be redacted');
assert($spans[1]['input_payload']['password'] === '***REDACTED***', 'Input password must be redacted');
assert($spans[1]['output_payload']['token'] === '***REDACTED***', 'Output token must be redacted');

// 3. Worker job + external span + metrics/logs endpoints
$client->observeJob('CRON sync_invoices', static function () use ($client): void {
    $client->traceExternal('GET', 'https://api.example.com/v1/orders?api_key=secret_q', static fn() => 200);
});
$client->flush();
$client->recordMetric('php.test.gauge', 42.0);
$client->recordLog('INFO', 'hello php');

assert($sent[2]['path'] === '/api/v1/telemetry/metrics', 'Expected metrics path');
assert($sent[3]['path'] === '/api/v1/telemetry/logs', 'Expected logs path');

echo "PHP SDK tests passed (3 test groups, 0 failures)\n";
