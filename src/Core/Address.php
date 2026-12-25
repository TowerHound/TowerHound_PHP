<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** Address of the application. Copying one copies its key pair, so the address tells the original from the copy. */
final class Address
{
    private const MAX_LENGTH = 500;

    /** Writes an address the way TowerHound accepts it: plain ASCII, without user, query and fragment. Empty when it is none. */
    public static function clean(string $url): string
    {
        $parts = parse_url(trim($url));

        if (! is_array($parts) || ! isset($parts['host'], $parts['scheme'])) {
            return '';
        }

        $scheme = strtolower($parts['scheme']);
        $host = self::host($parts['host']);

        if (! in_array($scheme, ['http', 'https'], true) || preg_match('/^[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?$/D', $host) !== 1) {
            return '';
        }

        $port = isset($parts['port']) && $parts['port'] !== ($scheme === 'https' ? 443 : 80) ? ':'.$parts['port'] : '';
        $path = preg_replace_callback('/[^A-Za-z0-9._~%\/-]/', static function (array $found): string {
            return rawurlencode($found[0]);
        }, rtrim($parts['path'] ?? '', '/'));
        $url = $scheme.'://'.$host.$port.$path;

        return strlen($url) <= self::MAX_LENGTH ? $url : '';
    }

    /** Whether two addresses mean the same application. http or https and a leading "www." make no difference. */
    public static function same(string $a, string $b): bool
    {
        $a = self::clean($a);
        $b = self::clean($b);

        return $a !== '' && $b !== '' && self::identity($a) === self::identity($b);
    }

    /** Whether it only means something on the machine itself, like the default of a new project. */
    public static function isLocal(string $url): bool
    {
        $host = (string) parse_url($url, PHP_URL_HOST);

        return strpos($host, '.') === false || Ip::valid($host) !== '' || preg_match('/\.(?:test|local|localhost)$/D', $host) === 1;
    }

    private static function identity(string $url): string
    {
        return (string) preg_replace('~^https?://(?:www\.)?~', '', $url);
    }

    private static function host(string $host): string
    {
        if (preg_match('/[^\x00-\x7F]/', $host) === 1 && function_exists('idn_to_ascii')) {
            $host = (string) idn_to_ascii($host, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
        }

        return strtolower($host);
    }
}
