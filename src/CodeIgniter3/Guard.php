<?php

declare(strict_types=1);

namespace TowerHound\CodeIgniter3;

use TowerHound\Core\Boundary;
use TowerHound\Core\Config;
use TowerHound\Core\Console;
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

    /**
     * For application/config/hooks.php:
     *
     *     $hook['pre_system'][] = \TowerHound\CodeIgniter3\Guard::hook();
     */
    public static function hook(): \Closure
    {
        return static function (): void {
            if (PHP_SAPI === 'cli') {
                self::console($_SERVER['argv'] ?? []);

                return;
            }

            self::$request = Boundary::run(static function (): Request {
                return Request::fromGlobals($_SERVER, Ip::client($_SERVER, self::proxies()));
            });

            if (self::$request !== null) {
                PlainPhp::protect(self::towerhound(), self::$request);
            }
        };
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
     * Call this after a login failed.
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
                return new Config(self::settings() + [
                    'url' => (string) config_item('base_url'),
                    'storage' => APPPATH.'cache/towerhound',
                    'kind' => 'codeigniter',
                    'framework_version' => CI_VERSION,
                ]);
            });
        }

        return self::$towerhound;
    }

    /** php index.php towerhound <command>: there is no other way to bring a command along. */
    private static function console(array $argv): void
    {
        if (($argv[1] ?? '') !== 'towerhound') {
            return;
        }

        $console = new Console(self::towerhound(), static function (string $line): void {
            echo $line, PHP_EOL;
        }, static function (string $question): string {
            echo $question, ': ';

            return trim((string) fgets(STDIN));
        }, 'php index.php towerhound %s');

        exit($console->run((string) ($argv[2] ?? ''), array_slice($argv, 3)));
    }

    /**
     * application/config/towerhound.php, which is optional.
     *
     * @return array<string, mixed>
     */
    private static function settings(): array
    {
        $config = [];

        foreach ([APPPATH.'config/towerhound.php', APPPATH.'config/'.ENVIRONMENT.'/towerhound.php'] as $file) {
            if (is_file($file)) {
                include $file;
            }
        }

        return $config;
    }

    /** @return string[] $config['proxy_ips'] */
    private static function proxies(): array
    {
        $proxies = config_item('proxy_ips');
        $proxies = is_array($proxies) ? $proxies : explode(',', (string) $proxies);

        return array_values(array_filter(array_map(static function ($proxy): string {
            return Ip::normalize(trim((string) $proxy));
        }, $proxies)));
    }
}
