<?php

declare(strict_types=1);

namespace TowerHound\CodeIgniter4;

use CodeIgniter\CodeIgniter;
use TowerHound\CodeIgniter4\Config\TowerHound as Settings;
use TowerHound\Core\Boundary;
use TowerHound\Core\Config;
use TowerHound\Core\Ip;
use TowerHound\Core\PlainPhp;
use TowerHound\Core\Request;
use TowerHound\Core\TowerHound;

final class Guard
{
    /** @var TowerHound|null */
    private static $towerhound;

    /** @var Request|null the current request */
    private static $request;

    /** Before the application does anything with a request. */
    public static function protect(): void
    {
        self::$request = Boundary::run(static function (): ?Request {
            return is_cli() && PHP_SAPI !== 'cli-server' ? null : Request::fromGlobals($_SERVER, self::visitor());
        });

        if (self::$request !== null) {
            PlainPhp::protect(self::towerhound(), self::$request);
        }
    }

    /**
     * Call this before a password is checked, wherever that is. While the visitor is locked out, it ends the request with an
     * answer that says so. Only this covers every way to the login: without it, a locked visitor has one more try at each
     * other address of the same login until everything they send is refused.
     */
    public static function checkLogin(): void
    {
        if (self::$request !== null) {
            PlainPhp::answer(self::towerhound()->checkLogin(self::$request));
        }
    }

    /**
     * Call this after a login failed. CodeIgniter Shield does it by itself.
     *
     * After too many failures of a visitor, requests that would send another login to the same address are refused for a while.
     */
    public static function loginFailed(): void
    {
        if (self::$request !== null) {
            self::towerhound()->loginFailed(self::$request, self::$request->path());
        }
    }

    public static function towerhound(): TowerHound
    {
        if (self::$towerhound === null) {
            self::$towerhound = new TowerHound(static function (): Config {
                /** @var Settings $settings */
                $settings = config(Settings::class);

                return new Config([
                    'enabled' => $settings->enabled,
                    'firewall' => $settings->firewall,
                    'login' => $settings->login,
                    'allow' => $settings->allow,
                    'cloudflare' => $settings->cloudflare,
                    'monitor_only' => $settings->monitorOnly,
                    'live_traffic' => $settings->liveTraffic,
                    'log_days' => $settings->logDays,
                    'url' => $settings->url ?: config('App')->baseURL,
                    'storage' => $settings->storage ?: WRITEPATH.'towerhound',
                    'kind' => 'codeigniter',
                    'framework_version' => CodeIgniter::CI_VERSION,
                ]);
            });
        }

        return self::$towerhound;
    }

    /**
     * Not Request::getIPAddress(): before 4.7.4 it takes the first address of the header, which the visitor can choose.
     *
     * $proxyIPs of Config\App is an address or a list of them, and since 4.3 a map of addresses to headers.
     */
    private static function visitor(): string
    {
        $proxies = config('App')->proxyIPs ?? [];
        $proxies = is_array($proxies) ? $proxies : explode(',', (string) $proxies);
        $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
        $trusted = [];
        $header = 'X-Forwarded-For';

        foreach ($proxies as $key => $value) {
            $proxy = Ip::normalize(trim((string) (is_string($key) ? $key : $value)));

            if ($proxy === '') {
                continue;
            }

            if (is_string($key) && ! Ip::in($remote, $trusted) && Ip::in($remote, [$proxy])) {
                $header = (string) $value;
            }

            $trusted[] = $proxy;
        }

        return Ip::client($_SERVER, $trusted, 'HTTP_'.strtoupper(strtr($header, '-', '_')));
    }
}
