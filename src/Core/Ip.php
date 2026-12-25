<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** Addresses and networks. */
final class Ip
{
    /**
     * Published Cloudflare ranges (https://www.cloudflare.com/ips/). A request from one of them came through Cloudflare, so
     * its CF-Connecting-IP header was set by Cloudflare and can be trusted.
     */
    public const CLOUDFLARE = [
        '173.245.48.0/20',
        '103.21.244.0/22',
        '103.22.200.0/22',
        '103.31.4.0/22',
        '141.101.64.0/18',
        '108.162.192.0/18',
        '190.93.240.0/20',
        '188.114.96.0/20',
        '197.234.240.0/22',
        '198.41.128.0/17',
        '162.158.0.0/15',
        '104.16.0.0/13',
        '104.24.0.0/14',
        '172.64.0.0/13',
        '131.0.72.0/22',
        '2400:cb00::/32',
        '2606:4700::/32',
        '2803:f800::/32',
        '2405:b500::/32',
        '2405:8100::/32',
        '2a06:98c0::/29',
        '2c0f:f248::/32',
    ];

    /**
     * Addresses that do not belong to a single place on the internet: private networks, the own machine, documentation,
     * multicast and translation. Behind a proxy they stand for every visitor.
     */
    private const NOT_PUBLIC = [
        '0.0.0.0/8',
        '10.0.0.0/8',
        '100.64.0.0/10',
        '127.0.0.0/8',
        '169.254.0.0/16',
        '172.16.0.0/12',
        '192.0.0.0/24',
        '192.0.2.0/24',
        '192.88.99.0/24',
        '192.168.0.0/16',
        '198.18.0.0/15',
        '198.51.100.0/24',
        '203.0.113.0/24',
        '224.0.0.0/4',
        '240.0.0.0/4',
        '2001::/23',
        '2001:db8::/32',
        '2002::/16',
        '3fff::/20',
    ];

    /** The only IPv6 addresses in public use. */
    private const PUBLIC_IPV6 = '2000::/3';

    /**
     * Address of the visitor, for frameworks that do not work it out themselves. The headers of a proxy count only when the
     * request came from one of the given proxies: anybody can send them.
     *
     * @param  array<string, mixed>  $server  $_SERVER
     * @param  string[]  $proxies
     */
    public static function client(array $server, array $proxies = []): string
    {
        $remote = self::valid($server['REMOTE_ADDR'] ?? '');

        if ($remote === '' || ! self::in($remote, $proxies)) {
            return $remote;
        }

        // "client, proxy1, proxy2": each proxy adds the address it was asked from, so what a visitor made up is on the left.
        // The first address from the right that is not one of our proxies is the real one.
        foreach (array_reverse(explode(',', self::text($server['HTTP_X_FORWARDED_FOR'] ?? ''))) as $part) {
            $ip = self::valid(trim($part));

            if ($ip === '') {
                break;
            }

            if (! self::in($ip, $proxies)) {
                return $ip;
            }
        }

        return self::valid($server['HTTP_X_REAL_IP'] ?? '') ?: $remote;
    }

    /**
     * The visitor behind Cloudflare, when the request came from there and the application did not notice.
     *
     * @param  array<string, mixed>  $server  $_SERVER
     * @param  string  $ip  address the framework worked out
     */
    public static function behindCloudflare(array $server, string $ip): string
    {
        $visitor = self::valid(trim(self::text($server['HTTP_CF_CONNECTING_IP'] ?? '')));

        return $visitor !== '' && self::in(self::text($server['REMOTE_ADDR'] ?? ''), self::CLOUDFLARE) ? $visitor : $ip;
    }

    /** The address in its shortest form, empty when it is none. IPv4 inside IPv6 becomes IPv4. */
    public static function valid($ip): string
    {
        if (! is_string($ip) || filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return '';
        }

        $packed = (string) inet_pton($ip);

        if (strlen($packed) === 16 && strncmp($packed, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) === 0) {
            $packed = substr($packed, 12);
        }

        return (string) inet_ntop($packed);
    }

    /**
     * Writes an address or network in its shortest form, so that the same one is always the same text: "192.0.2.77/24"
     * becomes "192.0.2.0/24" and "192.0.2.7/32" becomes "192.0.2.7".
     *
     * @return string empty when it is neither
     */
    public static function normalize(string $range): string
    {
        $parts = explode('/', $range, 2);

        if (filter_var($parts[0], FILTER_VALIDATE_IP) === false || (isset($parts[1]) && ! ctype_digit($parts[1]))) {
            return '';
        }

        $net = (string) inet_pton($parts[0]);
        $size = strlen($net) * 8;
        $bits = isset($parts[1]) ? (int) $parts[1] : $size;

        if ($bits > $size) {
            return '';
        }

        return inet_ntop($net & self::mask($bits, strlen($net))).($bits < $size ? '/'.$bits : '');
    }

    /** What stands for one visitor: an IPv4 address, or the /64 that an IPv6 visitor can pick any address from. */
    public static function visitor(string $ip): string
    {
        return strpos($ip, ':') === false ? $ip : self::normalize($ip.'/64');
    }

    /** Whether an address is one that a visitor from the internet can have. */
    public static function isPublic(string $ip): bool
    {
        return self::valid($ip) !== '' && ! self::in($ip, self::NOT_PUBLIC)
            && (strpos($ip, ':') === false || self::in($ip, [self::PUBLIC_IPV6]));
    }

    /**
     * Whether the address is inside any of the given addresses and networks.
     *
     * @param  string[]  $ranges
     */
    public static function in(string $ip, array $ranges): bool
    {
        if ($ranges === [] || filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        $packed = (string) inet_pton($ip);

        foreach ($ranges as $range) {
            $parts = explode('/', $range, 2);
            $net = filter_var($parts[0], FILTER_VALIDATE_IP) === false ? '' : (string) inet_pton($parts[0]);

            if (strlen($net) !== strlen($packed)) {
                continue;
            }

            $mask = self::mask(isset($parts[1]) ? (int) $parts[1] : strlen($net) * 8, strlen($net));

            if (($packed & $mask) === ($net & $mask)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether an address or network has addresses in common with one of the given ones.
     *
     * @param  string[]  $ranges
     */
    public static function overlaps(string $range, array $ranges): bool
    {
        if (self::in(explode('/', $range)[0], $ranges)) {
            return true;
        }

        foreach ($ranges as $other) {
            if (self::in(explode('/', $other)[0], [$range])) {
                return true;
            }
        }

        return false;
    }

    private static function mask(int $bits, int $bytes): string
    {
        $mask = '';

        for ($i = 0; $i < $bytes; $i++) {
            $keep = max(0, min(8, $bits - 8 * $i));
            $mask .= chr((0xFF << (8 - $keep)) & 0xFF);
        }

        return $mask;
    }

    private static function text($value): string
    {
        return is_string($value) ? $value : '';
    }
}
