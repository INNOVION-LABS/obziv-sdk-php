<p align="center">
  <a href="https://obziv.com">
    <img src="https://raw.githubusercontent.com/INNOVION-LABS/obziv-sdk-php/main/.github/assets/banner.svg" alt="Obziv PHP SDK" width="100%" />
  </a>
</p>

<p align="center">
  <a href="https://github.com/INNOVION-LABS/obziv-sdk-php/releases"><img src="https://img.shields.io/github/v/release/INNOVION-LABS/obziv-sdk-php?style=flat-square&color=D8CBB3&labelColor=1E1E1C" alt="Release" /></a>
  <a href="https://github.com/INNOVION-LABS/obziv-sdk-php/actions/workflows/publish.yml"><img src="https://img.shields.io/github/actions/workflow/status/INNOVION-LABS/obziv-sdk-php/publish.yml?style=flat-square&label=CI&labelColor=1E1E1C" alt="CI" /></a>
  <a href="https://docs.obziv.com/sdks/php"><img src="https://img.shields.io/badge/docs-docs.obziv.com-D8CBB3?style=flat-square&labelColor=1E1E1C" alt="Docs" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-48C78E?style=flat-square&labelColor=1E1E1C" alt="MIT License" /></a>
</p>

Official zero-dependency PHP 8.1+ SDK for [Obziv](https://obziv.com): Laravel, Symfony, and PSR-15 HTTP request tracing, SQL query spans, external HTTP calls, queue workers, structured logs, metrics, and local source code context (`+/-5` lines).

## Features

- **Distributed Tracing & W3C `traceparent`**: Automatic end-to-end trace propagation across HTTP servers, outbound requests, and background workers.
- **Exact Source Attribution**: Captures caller `file_path:line_number` and local source context (`+/-5` lines) on database, HTTP, and error spans so issues jump straight to the offending line.
- **Automatic PII & Secret Redaction**: Strips passwords, API keys, bearer tokens, cookies, and sensitive query parameters before leaving your service.
- **Non-Blocking Async Batching**: Bounded in-memory queue with background flushing and graceful shutdown so telemetry never slows down user requests.
- **Zero-Config Production Defaults**: Defaults to `https://ingest.obziv.com` and reads `OBZIV_API_KEY`, `OBZIV_SERVICE_NAME`, and `OBZIV_ENVIRONMENT` from environment variables.

## Prerequisites: Get Your API Key

Before installing, you need an Obziv project API key (`OBZIV_API_KEY`):

1. Create a free account at [obziv.com/register](https://obziv.com/register) (or sign in at [obziv.com/login](https://obziv.com/login)).
2. Create a project inside your workspace.
3. Open **Project -> API Keys & Ingestion** and generate an API key (`obz_live_...`).
4. Set `OBZIV_API_KEY` in your environment before starting your app.

## Installation

```bash
# Composer (Packagist)
composer require obziv/obziv-php
```

Or add the GitHub `v0.1.1` repository directly in `composer.json`:

```json
{
  "repositories": [
    { "type": "vcs", "url": "https://github.com/INNOVION-LABS/obziv-sdk-php" }
  ],
  "require": {
    "obziv/obziv-php": "0.1.1"
  }
}
```

## Quickstart (Laravel / PHP)

```php
<?php

use Obziv\ObzivClient;

$obziv = ObzivClient::init(
    apiKey: getenv('OBZIV_API_KEY'),
    serviceName: 'billing-laravel',
    environment: getenv('OBZIV_ENVIRONMENT') ?: 'production',
);

// Trace an HTTP request with automatic payload redaction & W3C traceparent
$response = $obziv->traceHttpRequest(
    method: $_SERVER['REQUEST_METHOD'],
    path: $_SERVER['REQUEST_URI'],
    headers: getallheaders(),
    handler: function () use ($obziv) {
        return $obziv->traceDb('postgresql', 'SELECT * FROM invoices WHERE status = $1', function () {
            return ['status' => 200, 'body' => ['ok' => true]];
        });
    }
);

// External HTTP & background workers
$obziv->traceExternal('POST', 'https://api.stripe.com/v1/payouts', fn () => sendPayout());
$obziv->observeJob('SendReceiptJob', fn () => sendReceipt(), ['queue' => 'mail']);
```

## Configuration

| Environment Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `OBZIV_API_KEY` | Yes | - | Project API key (`obz_live_...`) from your Obziv dashboard |
| `OBZIV_SERVICE_NAME` | No | App default | Logical service name displayed in Obziv |
| `OBZIV_ENVIRONMENT` | No | `production` | Environment name (`production`, `staging`, `development`) |
| `OBZIV_INGEST_URL` | No | `https://ingest.obziv.com` | Collector endpoint URL |

## Documentation & Support

- Full SDK reference: [docs.obziv.com/sdks/php](https://docs.obziv.com/sdks/php)
- Issues & feature requests: [GitHub Issues](https://github.com/INNOVION-LABS/obziv-sdk-php/issues)
- Security disclosures: `security@obziv.com`

## License

MIT License. See [LICENSE](LICENSE) for details.
