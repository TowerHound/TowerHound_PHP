<?php

declare(strict_types=1);

namespace TowerHound\CodeIgniter4;

use CodeIgniter\CodeIgniter;
use CodeIgniter\Config\Services;
use TowerHound\CodeIgniter4\Config\TowerHound as Settings;
use TowerHound\Core\Boundary;
use TowerHound\Core\Config;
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
            return is_cli() && PHP_SAPI !== 'cli-server' ? null : Request::fromGlobals($_SERVER, Services::request()->getIPAddress());
        });

        if (self::$request !== null) {
            PlainPhp::protect(self::towerhound(), self::$request);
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
}
