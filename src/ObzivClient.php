<?php

declare(strict_types=1);

namespace Obziv;

final class ObzivClient
{
    public const VERSION = '0.1.0';
    public const DEFAULT_INGEST_URL = 'https://ingest.obziv.com';
    public const DEFAULT_IGNORE_PATHS = [
        '/health', '/health/', '/healthz', '/healthz/',
        '/ready', '/ready/', '/livez', '/livez/',
        '/metrics', '/metrics/',
    ];
    private const SENSITIVE_KEYS = [
        'authorization', 'api_key', 'apikey', 'token', 'secret', 'password', 'passwd', 'pwd',
        'x-api-key', 'cookie', 'set-cookie', 'credit_card', 'card_number', 'cvv', 'ssn',
        'private_key', 'jwt', 'session', 'bearer', 'pin',
    ];
    private const MAX_PAYLOAD_CAPTURE_BYTES = 8192;
    private const MAX_BUFFERED_SPANS = 5000;
    private const BATCH_FLUSH_THRESHOLD = 50;
    /** @var array<string, ?list<string>> */
    private static array $codeContextCache = [];

    /** @return ?array<string, mixed> */
    private static function extractCodeContext(?string $filePath, ?int $lineNumber, int $radius = 5): ?array
    {
        if ($filePath === null || $filePath === '' || $lineNumber === null || $lineNumber < 1) {
            return null;
        }
        $norm = str_replace('\\', '/', $filePath);
        if (str_contains($norm, '/vendor/')) {
            return null;
        }
        $resolved = str_starts_with($norm, '/') || (strlen($norm) > 1 && $norm[1] === ':')
            ? $filePath
            : ((getcwd() ?: '.') . DIRECTORY_SEPARATOR . $filePath);
        if (!array_key_exists($resolved, self::$codeContextCache)) {
            if (count(self::$codeContextCache) >= 120) {
                array_shift(self::$codeContextCache);
            }
            $raw = is_file($resolved) ? @file($resolved, FILE_IGNORE_NEW_LINES) : false;
            self::$codeContextCache[$resolved] = is_array($raw) ? $raw : null;
        }
        $allLines = self::$codeContextCache[$resolved];
        if ($allLines === null || $lineNumber > count($allLines)) {
            return null;
        }
        $startLine = max(1, $lineNumber - $radius);
        $endLine = min(count($allLines), $lineNumber + $radius);
        $lines = [];
        for ($ln = $startLine; $ln <= $endLine; $ln++) {
            $text = (string)($allLines[$ln - 1] ?? '');
            if (strlen($text) > 240) {
                $text = substr($text, 0, 240) . '…';
            }
            $text = (string)preg_replace(
                '/(obz_live_[A-Za-z0-9_\-]{12,}|sk-[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|Bearer\s+[A-Za-z0-9._~+\/=-]{12,})/i',
                '***REDACTED***',
                $text
            );
            $lines[] = [
                'line_number' => $ln,
                'content' => $text,
                'is_target' => $ln === $lineNumber,
            ];
        }
        return [
            'start_line' => $startLine,
            'end_line' => $endLine,
            'target_line' => $lineNumber,
            'lines' => $lines,
        ];
    }

    public static function isCapturableContentType(?string $contentType): bool
    {
        if ($contentType === null || trim($contentType) === '') {
            return false;
        }
        $ct = strtolower(trim(explode(';', $contentType, 2)[0]));
        if (in_array($ct, [
            'application/json',
            'application/problem+json',
            'application/vnd.api+json',
            'application/x-www-form-urlencoded',
            'application/graphql',
            'text/plain',
        ], true)) {
            return true;
        }
        return str_ends_with($ct, '+json');
    }

    private static function isSensitiveKey(string $key): bool
    {
        $kl = strtolower($key);
        foreach (self::SENSITIVE_KEYS as $sk) {
            if (str_contains($kl, $sk)) {
                return true;
            }
        }
        return false;
    }

    public static function redactText(string $text): string
    {
        $text = (string)preg_replace(
            '/("[^"]*(?:password|passwd|pwd|secret|token|api_?key|authorization|cookie|credit_?card|card_?number|cvv|ssn|private_?key|jwt|session|bearer)[^"]*"\s*:\s*)("[^"\\\\]*(?:\\\\.[^"\\\\]*)*"|[^,}\]\s]+)/i',
            '$1"***REDACTED***"',
            $text
        );
        $text = (string)preg_replace(
            '/\b([a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api_?key|authorization|cookie|credit_?card|card_?number|cvv|ssn|private_?key|jwt|session|bearer)[a-z0-9_.-]*\s*[:=]\s*)([^\s&;,"\']+)/i',
            '$1***REDACTED***',
            $text
        );
        return (string)preg_replace('/\bBearer\s+[A-Za-z0-9._~+\/=-]{8,}/i', 'Bearer ***REDACTED***', $text);
    }

    public static function sanitizeQueryString(?string $rawQuery): string
    {
        if ($rawQuery === null || trim($rawQuery) === '') {
            return '';
        }
        parse_str($rawQuery, $parsed);
        if (!is_array($parsed) || empty($parsed)) {
            return self::redactText($rawQuery);
        }
        foreach ($parsed as $k => $v) {
            if (self::isSensitiveKey((string)$k)) {
                $parsed[$k] = '***REDACTED***';
            }
        }
        return http_build_query($parsed);
    }

    public static function sanitizeUrl(?string $rawUrl): string
    {
        if ($rawUrl === null || trim($rawUrl) === '') {
            return '';
        }
        $parts = parse_url(trim($rawUrl));
        if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
            return self::redactText($rawUrl);
        }
        $out = $parts['scheme'] . '://' . $parts['host'];
        if (!empty($parts['port'])) {
            $out .= ':' . $parts['port'];
        }
        $out .= $parts['path'] ?? '/';
        if (!empty($parts['query'])) {
            $out .= '?' . self::sanitizeQueryString($parts['query']);
        }
        return $out;
    }

    private static function extractJsonError(mixed $raw): ?string
    {
        if (!is_string($raw)) {
            return null;
        }
        $trimmed = trim($raw);
        if ($trimmed === '') {
            return null;
        }
        $decoded = json_decode($trimmed, true);
        if (!is_array($decoded)) {
            return null;
        }
        foreach (['error', 'message', 'detail'] as $k) {
            if (!empty($decoded[$k]) && is_string($decoded[$k])) {
                return substr(trim($decoded[$k]), 0, 400);
            }
        }
        return null;
    }

    public static function sanitizePayload(mixed $value, int $maxChars = 2000, int $depth = 0): mixed
    {
        if ($value === null) {
            return null;
        }
        if ($depth > 8) {
            return '[MaxDepth]';
        }
        if (is_string($value)) {
            $trimmed = trim(substr($value, 0, self::MAX_PAYLOAD_CAPTURE_BYTES));
            if ($trimmed === '') {
                return null;
            }
            $decoded = json_decode($trimmed, true);
            if (json_last_error() === JSON_ERROR_NONE) {
                return self::sanitizePayload($decoded, $maxChars, $depth + 1);
            }
            if (!str_starts_with($trimmed, '{') && !str_starts_with($trimmed, '[') && str_contains($trimmed, '=')) {
                parse_str($trimmed, $formVars);
                if (is_array($formVars) && !empty($formVars)) {
                    return self::sanitizePayload($formVars, $maxChars, $depth + 1);
                }
            }
            $safe = self::redactText($trimmed);
            return strlen($safe) > $maxChars ? substr($safe, 0, $maxChars) . '...(truncated)' : $safe;
        }
        if (is_array($value)) {
            if (array_is_list($value)) {
                $out = [];
                foreach (array_slice($value, 0, 20) as $item) {
                    $out[] = self::sanitizePayload($item, $maxChars, $depth + 1);
                }
                return $out;
            }
            $cleaned = [];
            foreach ($value as $k => $v) {
                $cleaned[$k] = self::isSensitiveKey((string)$k)
                    ? '***REDACTED***'
                    : self::sanitizePayload($v, $maxChars, $depth + 1);
            }
            $encoded = json_encode($cleaned);
            if ($encoded !== false && strlen($encoded) > $maxChars) {
                return ['_truncated' => true, 'preview' => self::redactText(substr($encoded, 0, $maxChars))];
            }
            return $cleaned;
        }
        return $value;
    }

    private static ?self $instance = null;
    private static ?string $activeTraceId = null;
    private static ?string $activeSpanId = null;

    private string $apiKey;
    private string $ingestUrl;
    private string $serviceName;
    private string $environment;
    /** @var array<string, list<array<string, mixed>>> */
    private array $buffer = [];
    private int $bufferedCount = 0;
    /** @var callable|null */
    private $transport = null;
    private float $lastIngestErrorAt = 0.0;

    public function __construct(
        ?string $apiKey = null,
        ?string $ingestUrl = null,
        ?string $serviceName = null,
        ?string $environment = null
    ) {
        $this->apiKey = trim((string)($apiKey ?? getenv('OBZIV_API_KEY') ?: ''));
        $rawUrl = $ingestUrl ?: (getenv('OBZIV_INGEST_URL') ?: self::DEFAULT_INGEST_URL);
        $this->ingestUrl = rtrim($rawUrl, '/');
        $this->serviceName = $serviceName ?: (getenv('OBZIV_SERVICE_NAME') ?: 'php-service');
        $this->environment = $environment ?: (getenv('OBZIV_ENVIRONMENT') ?: 'production');
    }

    public static function init(
        ?string $apiKey = null,
        ?string $ingestUrl = null,
        ?string $serviceName = null,
        ?string $environment = null
    ): self {
        self::$instance = new self($apiKey, $ingestUrl, $serviceName, $environment);
        register_shutdown_function(static function (): void {
            self::$instance?->flush();
        });
        return self::$instance;
    }

    public static function getInstance(): ?self
    {
        return self::$instance;
    }

    public function setTransport(callable $transport): void
    {
        $this->transport = $transport;
    }

    public static function activeTraceId(): ?string
    {
        return self::$activeTraceId;
    }

    public static function activeSpanId(): ?string
    {
        return self::$activeSpanId;
    }

    public static function withTrace(string $traceId, string $spanId, callable $fn): mixed
    {
        $prevTrace = self::$activeTraceId;
        $prevSpan = self::$activeSpanId;
        self::$activeTraceId = $traceId;
        self::$activeSpanId = $spanId;
        try {
            return $fn();
        } finally {
            self::$activeTraceId = $prevTrace;
            self::$activeSpanId = $prevSpan;
        }
    }

    /** @param array<string, mixed> $span */
    public function recordSpan(array $span): void
    {
        if ($this->apiKey === '' || $this->bufferedCount >= self::MAX_BUFFERED_SPANS) {
            return;
        }
        $fp = isset($span['file_path']) ? (string)$span['file_path'] : null;
        $ln = isset($span['line_number']) ? (int)$span['line_number'] : null;
        if ($fp !== null && $fp !== '' && $ln !== null && $ln > 0) {
            $attrs = is_array($span['attributes'] ?? null) ? $span['attributes'] : [];
            if (!array_key_exists('code.context', $attrs)) {
                $ctx = self::extractCodeContext($fp, $ln);
                if ($ctx !== null) {
                    $attrs['code.context'] = $ctx;
                    $span['attributes'] = $attrs;
                }
            }
        }
        $tid = (string)($span['trace_id'] ?? self::$activeTraceId ?? ('trc_php_' . bin2hex(random_bytes(8))));
        $span['trace_id'] = $tid;
        $this->buffer[$tid][] = $span;
        $this->bufferedCount++;
        if ($this->bufferedCount >= self::BATCH_FLUSH_THRESHOLD) {
            $this->flush();
        }
    }

    /** @param array<string, mixed> $attributes */
    public function recordMetric(
        string $name,
        float $value,
        string $unit = '',
        string $type = 'gauge',
        array $attributes = []
    ): void {
        if ($this->apiKey === '') {
            return;
        }
        $this->postJson('/api/v1/telemetry/metrics', [
            'service_name' => $this->serviceName,
            'environment' => $this->environment,
            'metrics' => [[
                'name' => $name,
                'value' => $value,
                'unit' => $unit,
                'type' => $type,
                'timestamp' => self::utcIso(),
                'attributes' => $attributes,
            ]],
        ]);
    }

    /** @param array<string, mixed> $attributes */
    public function recordLog(string $level, string $message, array $attributes = [], ?string $traceId = null): void
    {
        if ($this->apiKey === '') {
            return;
        }
        $this->postJson('/api/v1/telemetry/logs', [
            'service_name' => $this->serviceName,
            'environment' => $this->environment,
            'logs' => [[
                'level' => strtoupper($level),
                'message' => $message,
                'timestamp' => self::utcIso(),
                'trace_id' => $traceId ?? self::$activeTraceId,
                'span_id' => self::$activeSpanId,
                'attributes' => $attributes,
            ]],
        ]);
    }

    /** @param array<string, mixed> $attributes */
    public function traceSpan(string $name, string $kind, callable $fn, array $attributes = []): mixed
    {
        $traceId = self::$activeTraceId ?? ('trc_php_' . bin2hex(random_bytes(8)));
        $parentId = self::$activeSpanId;
        $spanId = 'spn_' . bin2hex(random_bytes(6));
        $start = microtime(true);
        $callerLoc = self::captureCallerLocation();
        $err = null;
        return self::withTrace($traceId, $spanId, function () use ($name, $kind, $fn, $attributes, $traceId, $parentId, $spanId, $start, $callerLoc, &$err) {
            try {
                return $fn();
            } catch (\Throwable $e) {
                $err = $e;
                throw $e;
            } finally {
                $durMs = round((microtime(true) - $start) * 1000.0, 2);
                $this->recordSpan([
                    'trace_id' => $traceId,
                    'span_id' => $spanId,
                    'parent_span_id' => $parentId,
                    'name' => $name,
                    'kind' => $kind,
                    'start_time' => self::utcIso($start),
                    'end_time' => self::utcIso($start + $durMs / 1000.0),
                    'duration_ms' => $durMs,
                    'status_code' => $err ? 'ERROR' : 'OK',
                    'error_message' => $err ? ($err::class . ': ' . $err->getMessage()) : null,
                    'file_path' => $err ? $err->getFile() : $callerLoc['file_path'],
                    'line_number' => $err ? $err->getLine() : $callerLoc['line_number'],
                    'function_name' => $callerLoc['function_name'],
                    'attributes' => $attributes,
                ]);
            }
        });
    }

    /** @return array{file_path: ?string, line_number: ?int, function_name: ?string} */
    private static function captureCallerLocation(): array
    {
        $cwd = rtrim(str_replace('\\', '/', getcwd() ?: ''), '/');
        foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 16) as $frame) {
            $file = isset($frame['file']) ? str_replace('\\', '/', (string)$frame['file']) : '';
            if ($file === '' || str_contains($file, 'ObzivClient.php') || str_contains($file, '/vendor/') || str_contains($file, "eval()'d code")) {
                continue;
            }
            if ($cwd !== '' && str_starts_with($file, $cwd . '/')) {
                $file = substr($file, strlen($cwd) + 1);
            }
            return [
                'file_path' => $file,
                'line_number' => isset($frame['line']) ? (int)$frame['line'] : null,
                'function_name' => isset($frame['function']) ? (string)$frame['function'] : null,
            ];
        }
        return ['file_path' => null, 'line_number' => null, 'function_name' => null];
    }

    /** @param array<string, mixed> $attributes */
    public function observeJob(string $name, callable $fn, array $attributes = []): mixed
    {
        $spanName = (str_starts_with($name, 'JOB ') || str_starts_with($name, 'CRON ')) ? $name : ('JOB ' . $name);
        $traceId = 'trc_job_' . bin2hex(random_bytes(8));
        $spanId = 'spn_job_' . bin2hex(random_bytes(6));
        $start = microtime(true);
        $callerLoc = self::captureCallerLocation();
        $err = null;
        return self::withTrace($traceId, $spanId, function () use ($spanName, $fn, $attributes, $traceId, $spanId, $start, $callerLoc, &$err) {
            try {
                return $fn();
            } catch (\Throwable $e) {
                $err = $e;
                throw $e;
            } finally {
                $durMs = round((microtime(true) - $start) * 1000.0, 2);
                $this->recordSpan([
                    'trace_id' => $traceId,
                    'span_id' => $spanId,
                    'name' => $spanName,
                    'kind' => 'worker',
                    'start_time' => self::utcIso($start),
                    'end_time' => self::utcIso($start + $durMs / 1000.0),
                    'duration_ms' => $durMs,
                    'status_code' => $err ? 'ERROR' : 'OK',
                    'error_message' => $err ? ($err::class . ': ' . $err->getMessage()) : null,
                    'file_path' => $err ? $err->getFile() : $callerLoc['file_path'],
                    'line_number' => $err ? $err->getLine() : $callerLoc['line_number'],
                    'function_name' => $callerLoc['function_name'],
                    'attributes' => array_merge(['process.component' => 'worker'], $attributes),
                ]);
            }
        });
    }

    public function traceExternal(string $method, string $url, callable $fn): mixed
    {
        $clean = self::sanitizeUrl($url);
        $parts = parse_url($clean);
        $host = is_array($parts) ? ($parts['host'] ?? '') : '';
        $path = is_array($parts) ? ($parts['path'] ?? '/') : '/';
        $upper = strtoupper($method);
        $name = $host !== '' ? "{$upper} {$host}{$path}" : "{$upper} {$path}";
        return $this->traceSpan($name, 'external', $fn, [
            'http.method' => $upper,
            'http.url' => $clean,
            'http.host' => $host,
            'http.path' => $path,
            'process.component' => 'external',
        ]);
    }

    /** @param array<string, mixed> $attributes */
    public function captureException(\Throwable $e, array $attributes = []): void
    {
        $now = self::utcIso();
        $this->recordSpan([
            'trace_id' => self::$activeTraceId ?? ('trc_err_' . bin2hex(random_bytes(8))),
            'span_id' => 'spn_err_' . bin2hex(random_bytes(6)),
            'parent_span_id' => self::$activeSpanId,
            'name' => 'exception: ' . $e::class,
            'kind' => 'internal',
            'start_time' => $now,
            'end_time' => $now,
            'duration_ms' => 0.0,
            'status_code' => 'ERROR',
            'error_message' => $e::class . ': ' . $e->getMessage(),
            'file_path' => $e->getFile(),
            'line_number' => $e->getLine(),
            'attributes' => array_merge(['error.type' => $e::class], $attributes),
        ]);
    }

    public function traceDb(string $dbSystem, string $sql, callable $fn): mixed
    {
        $start = microtime(true);
        $callerLoc = self::captureCallerLocation();
        $err = null;
        try {
            return $fn();
        } catch (\Throwable $e) {
            $err = $e;
            throw $e;
        } finally {
            $durMs = round((microtime(true) - $start) * 1000.0, 2);
            $parts = preg_split('/\s+/', trim($sql));
            $op = strtoupper($parts[0] ?? 'QUERY');
            $this->recordSpan([
                'trace_id' => self::$activeTraceId ?? ('trc_php_' . bin2hex(random_bytes(8))),
                'span_id' => 'spn_db_' . bin2hex(random_bytes(6)),
                'parent_span_id' => self::$activeSpanId,
                'name' => $op,
                'kind' => 'db',
                'start_time' => self::utcIso($start),
                'end_time' => self::utcIso($start + $durMs / 1000.0),
                'duration_ms' => $durMs,
                'status_code' => $err ? 'ERROR' : 'OK',
                'error_message' => $err ? ($err::class . ': ' . $err->getMessage()) : null,
                'file_path' => $err ? $err->getFile() : $callerLoc['file_path'],
                'line_number' => $err ? $err->getLine() : $callerLoc['line_number'],
                'function_name' => $callerLoc['function_name'],
                'attributes' => [
                    'db.system' => $dbSystem,
                    'db.operation' => $op,
                    'db.statement' => substr($sql, 0, 500),
                    'process.component' => 'db',
                ],
            ]);
        }
    }

    /**
     * Handle any Laravel / Symfony / PSR-style HTTP request closure with automatic trace propagation.
     *
     * @param array<string, string> $headers
     * @param list<string>|null $ignorePaths
     */
    public function traceHttpRequest(
        string $method,
        string $path,
        array $headers,
        callable $next,
        ?string $remoteAddr = null,
        ?array $ignorePaths = null,
        mixed $requestBody = null,
        bool $capturePayloads = true
    ): mixed {
        $ignore = $ignorePaths ?? self::DEFAULT_IGNORE_PATHS;
        $split = explode('?', $path, 2);
        $pathOnly = $split[0];
        $queryStr = $split[1] ?? '';
        if (str_starts_with($pathOnly, '/static/') || in_array($pathOnly, $ignore, true)) {
            return $next();
        }

        $lowerHeaders = [];
        foreach ($headers as $k => $v) {
            $lowerHeaders[strtolower($k)] = $v;
        }

        $traceId = $lowerHeaders['x-trace-id'] ?? $lowerHeaders['x-request-id'] ?? ('trc_php_' . bin2hex(random_bytes(8)));
        $spanId = 'spn_root_' . bin2hex(random_bytes(6));
        $start = microtime(true);
        $status = 200;
        $err = null;
        $respBody = null;

        return self::withTrace($traceId, $spanId, function () use (
            $method, $pathOnly, $queryStr, $lowerHeaders, $remoteAddr, $next, $traceId, $spanId, $start,
            $requestBody, $capturePayloads, &$status, &$err, &$respBody
        ) {
            try {
                $response = $next();
                if (is_object($response) && method_exists($response, 'getStatusCode')) {
                    $status = (int)$response->getStatusCode();
                    if ($capturePayloads && method_exists($response, 'getContent')) {
                        $respCt = method_exists($response, 'headers') || isset($response->headers)
                            ? (string)($response->headers->get('Content-Type') ?? '')
                            : '';
                        if ($respCt === '' || self::isCapturableContentType($respCt)) {
                            $respBody = $response->getContent();
                        }
                    }
                } elseif (is_array($response)) {
                    if (isset($response['status'])) {
                        $status = (int)$response['status'];
                    }
                    if ($capturePayloads && array_key_exists('body', $response)) {
                        $respBody = $response['body'];
                    }
                }
                return $response;
            } catch (\Throwable $e) {
                $err = $e;
                $status = 500;
                throw $e;
            } finally {
                $durMs = round((microtime(true) - $start) * 1000.0, 2);
                $isErr = ($err !== null || $status >= 500);
                $errMsg = null;
                if ($err !== null) {
                    $errMsg = $err::class . ': ' . $err->getMessage();
                } elseif ($status >= 500) {
                    $errMsg = self::extractJsonError($respBody) ?? sprintf('HTTP %d on %s %s', $status, strtoupper($method), $pathOnly);
                }
                $attrs = [
                    'http.method' => strtoupper($method),
                    'http.path' => $pathOnly,
                    'http.route' => $pathOnly,
                    'http.status_code' => $status,
                    'http.client_ip' => self::extractClientIp($lowerHeaders, $remoteAddr),
                    'http.user_agent' => $lowerHeaders['user-agent'] ?? null,
                    'http.referer' => self::sanitizeUrl($lowerHeaders['referer'] ?? null),
                    'process.component' => 'api',
                ];
                $safeQs = self::sanitizeQueryString($queryStr);
                if ($safeQs !== '') {
                    $attrs['http.query_string'] = $safeQs;
                }
                $spanData = [
                    'trace_id' => $traceId,
                    'span_id' => $spanId,
                    'name' => strtoupper($method) . ' ' . $pathOnly,
                    'kind' => 'http',
                    'start_time' => self::utcIso($start),
                    'end_time' => self::utcIso($start + $durMs / 1000.0),
                    'duration_ms' => $durMs,
                    'status_code' => $isErr ? 'ERROR' : 'OK',
                    'error_message' => $errMsg,
                    'file_path' => $err?->getFile(),
                    'line_number' => $err?->getLine(),
                    'attributes' => $attrs,
                ];
                if ($capturePayloads) {
                    $upperMethod = strtoupper($method);
                    $reqCt = $lowerHeaders['content-type'] ?? null;
                    if (!in_array($upperMethod, ['GET', 'HEAD', 'OPTIONS', 'TRACE'], true) && $requestBody !== null && ($reqCt === null || self::isCapturableContentType($reqCt))) {
                        $safeIn = self::sanitizePayload($requestBody);
                        if ($safeIn !== null) {
                            $spanData['input_payload'] = $safeIn;
                        }
                    }
                    if ($respBody !== null) {
                        $safeOut = self::sanitizePayload($respBody);
                        if ($safeOut !== null) {
                            $spanData['output_payload'] = $safeOut;
                        }
                    }
                }
                $this->recordSpan($spanData);
            }
        });
    }

    public function flush(): void
    {
        if (empty($this->buffer)) {
            return;
        }
        $batches = $this->buffer;
        $this->buffer = [];
        $this->bufferedCount = 0;
        foreach ($batches as $tid => $spans) {
            $root = $spans[0];
            foreach ($spans as $s) {
                if (empty($s['parent_span_id'])) {
                    $root = $s;
                    break;
                }
            }
            $this->postJson('/api/v1/telemetry/ingest', [
                'trace_id' => $tid,
                'name' => $root['name'] ?? 'php.trace',
                'service_name' => $this->serviceName,
                'environment' => $this->environment,
                'spans' => $spans,
            ]);
        }
    }

    /** @param array<string, mixed> $payload */
    private function postJson(string $path, array $payload): void
    {
        if ($this->transport !== null) {
            ($this->transport)($path, $payload);
            return;
        }
        $json = json_encode($payload);
        if ($json === false) {
            return;
        }
        $ctx = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => "Content-Type: application/json\r\nX-API-Key: {$this->apiKey}\r\nUser-Agent: obziv-sdk-php/" . self::VERSION . "\r\n",
                'content' => $json,
                'timeout' => 3.0,
                'ignore_errors' => true,
            ],
        ]);
        $body = @file_get_contents($this->ingestUrl . $path, false, $ctx);
        $status = 0;
        if (isset($http_response_header[0]) && preg_match('/\s(\d{3})\s/', $http_response_header[0], $m)) {
            $status = (int) $m[1];
        }
        if ($status >= 400) {
            $now = microtime(true);
            if (($now - $this->lastIngestErrorAt) >= 60.0) {
                $this->lastIngestErrorAt = $now;
                $detail = is_string($body) ? trim($body) : '';
                $decoded = json_decode($detail, true);
                if (is_array($decoded) && !empty($decoded['message'])) {
                    $detail = (string) $decoded['message'];
                }
                error_log(sprintf('[Obziv] Telemetry rejected (HTTP %d): %s', $status, substr($detail ?: "HTTP {$status}", 0, 320)));
            }
        }
    }

    /** @param array<string, string> $lowerHeaders */
    private static function extractClientIp(array $lowerHeaders, ?string $remoteAddr): string
    {
        $candidates = [];
        foreach (['cf-connecting-ip', 'true-client-ip'] as $h) {
            if (!empty($lowerHeaders[$h])) {
                $candidates[] = trim($lowerHeaders[$h]);
            }
        }
        if (!empty($lowerHeaders['x-forwarded-for'])) {
            foreach (explode(',', $lowerHeaders['x-forwarded-for']) as $p) {
                if (trim($p) !== '') {
                    $candidates[] = trim($p);
                }
            }
        }
        if (!empty($lowerHeaders['x-real-ip'])) {
            $candidates[] = trim($lowerHeaders['x-real-ip']);
        }
        if ($remoteAddr) {
            $candidates[] = trim($remoteAddr);
        }
        foreach ($candidates as $ip) {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false) {
                return $ip;
            }
        }
        return $candidates[0] ?? '';
    }

    private static function utcIso(?float $epoch = null): string
    {
        $t = $epoch ?? microtime(true);
        $sec = (int)floor($t);
        $usec = (int)round(($t - $sec) * 1_000_000);
        if ($usec >= 1_000_000) {
            $sec += 1;
            $usec = 0;
        }
        return gmdate('Y-m-d\TH:i:s', $sec) . sprintf('.%06dZ', $usec);
    }
}
