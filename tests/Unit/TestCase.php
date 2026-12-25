<?php

declare(strict_types=1);

namespace TowerHound\Tests;

use TowerHound\Core\Config;
use TowerHound\Core\Request;
use TowerHound\Core\Services;
use TowerHound\Core\TowerHound;

abstract class TestCase extends \PHPUnit\Framework\TestCase
{
    protected const VISITOR = '93.184.216.34';

    /** @var string */
    protected $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/towerhound-test-'.bin2hex(random_bytes(6));
        // What the package writes to the error log when it stands aside is checked, not shown.
        ini_set('error_log', $this->dir.'.log');
    }

    protected function tearDown(): void
    {
        ini_restore('error_log');

        if (is_dir($this->dir)) {
            chmod($this->dir, 0700);
            array_map('unlink', glob($this->dir.'/*'));
            rmdir($this->dir);
        }

        @unlink($this->dir.'.log');
    }

    /** @param array<string, mixed> $values */
    protected function config(array $values = []): Config
    {
        return new Config($values + ['storage' => $this->dir, 'url' => 'https://app.example', 'kind' => 'laravel', 'framework_version' => '13.0.0']);
    }

    /** @param array<string, mixed> $values */
    protected function towerhound(array $values = []): TowerHound
    {
        return new TowerHound(function () use ($values): Config {
            return $this->config($values);
        });
    }

    /** @param array<string, mixed> $values */
    protected function services(array $values = []): Services
    {
        return new Services($this->config($values));
    }

    /** @param array<array-key, mixed> $form */
    protected static function request(string $method = 'GET', string $uri = '/', array $form = [], string $ip = self::VISITOR): Request
    {
        $request = new Request($method, $uri, $ip);
        parse_str((string) parse_url($uri, PHP_URL_QUERY), $request->query);
        $request->form = $form;
        $request->agent = 'Mozilla/5.0';
        $request->server = ['REMOTE_ADDR' => $ip, 'SERVER_ADDR' => '93.184.216.1'];

        return $request;
    }

    protected static function stay(): callable
    {
        return static function (): bool {
            return false;
        };
    }
}
