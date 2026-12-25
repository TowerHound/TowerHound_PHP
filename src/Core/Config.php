<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** Settings of the application. A value of the wrong kind counts as not set. */
final class Config
{
    public const BLOCK = 'block';

    public const LOG = 'log';

    public const OFF = 'off';

    /** @var bool */
    public $enabled;

    /** @var string directory of our files, without a slash at the end */
    public $storage;

    /** @var string address of the application */
    public $url;

    /** @var string laravel or codeigniter */
    public $kind;

    /** @var string version of the framework */
    public $frameworkVersion;

    /** @var bool commands from the panel must not change anything */
    public $monitorOnly;

    /** @var bool the panel may ask for live traffic */
    public $liveTraffic;

    /** @var string[] addresses and networks that are never blocked */
    public $allow;

    /** @var bool|null whether visitors come through Cloudflare, null to find out */
    public $cloudflare;

    /** @var string block, log or off */
    public $firewall;

    /** @var string[] paths whose content is not inspected */
    public $except;

    /** @var bool refuse HTML with scripts in form fields and JSON too, not only log it */
    public $blockHtml;

    /** @var bool */
    public $loginGuard;

    /** @var int */
    public $maxAttempts;

    /** @var int seconds */
    public $window;

    /** @var int seconds */
    public $lockout;

    /** @var int */
    public $logDays;

    /** @param array<string, mixed> $values */
    public function __construct(array $values)
    {
        $firewall = self::map($values, 'firewall');
        $login = self::map($values, 'login');

        $this->enabled = self::flag($values, 'enabled', true);
        $this->storage = rtrim(self::text($values, 'storage'), '/\\');
        $this->url = self::text($values, 'url');
        $this->kind = self::text($values, 'kind');
        $this->frameworkVersion = self::text($values, 'framework_version');
        $this->monitorOnly = self::flag($values, 'monitor_only', false);
        $this->liveTraffic = self::flag($values, 'live_traffic', true);
        $this->allow = array_values(array_filter(array_map([Ip::class, 'normalize'], self::texts($values, 'allow'))));
        $this->cloudflare = self::flag($values, 'cloudflare', null);
        $this->logDays = self::number($values, 'log_days', 30, 1, 365);

        $mode = strtolower(self::text($firewall, 'mode'));
        $this->firewall = in_array($mode, [self::LOG, self::OFF], true) ? $mode : self::BLOCK;
        $this->except = self::texts($firewall, 'except');
        $this->blockHtml = self::flag($firewall, 'block_html_in_forms', false);

        $this->loginGuard = self::flag($login, 'enabled', true);
        $this->maxAttempts = self::number($login, 'max_attempts', 5, 2, 100);
        $this->window = 60 * self::number($login, 'window_minutes', 15, 1, 1440);
        $this->lockout = 60 * self::number($login, 'lockout_minutes', 30, 1, 10080);
    }

    /**
     * @param  array<string, mixed>  $values
     * @return array<string, mixed>
     */
    private static function map(array $values, string $key): array
    {
        return isset($values[$key]) && is_array($values[$key]) ? $values[$key] : [];
    }

    /** @param array<string, mixed> $values */
    private static function text(array $values, string $key): string
    {
        return isset($values[$key]) && is_scalar($values[$key]) ? trim((string) $values[$key]) : '';
    }

    /**
     * A list, or a text with commas as it comes from the environment.
     *
     * @param  array<string, mixed>  $values
     * @return string[]
     */
    private static function texts(array $values, string $key): array
    {
        $list = $values[$key] ?? [];
        $list = is_string($list) ? explode(',', $list) : (is_array($list) ? array_filter($list, 'is_string') : []);

        return array_values(array_filter(array_map('trim', $list), 'strlen'));
    }

    /** @param array<string, mixed> $values */
    private static function flag(array $values, string $key, ?bool $default): ?bool
    {
        $value = $values[$key] ?? null;

        return is_scalar($value) ? filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) ?? $default : $default;
    }

    /** @param array<string, mixed> $values */
    private static function number(array $values, string $key, int $default, int $min, int $max): int
    {
        return isset($values[$key]) && is_numeric($values[$key]) ? max($min, min($max, (int) $values[$key])) : $default;
    }
}
