<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** Addresses and networks that somebody blocked, and those that are never blocked. */
final class Blocks
{
    public const MAX = 1000;

    /** 0 is until the block is lifted. */
    public const DURATIONS = ['hour' => 3600, 'day' => 86400, 'week' => 604800, 'forever' => 0];

    /** Larger networks are far more likely a typing mistake than an attacker. */
    private const MIN_BITS_IPV4 = 16;

    private const MIN_BITS_IPV6 = 32;

    /** Error codes of the methods below, with what they mean. */
    public const REASONS = [
        'block_invalid' => 'This is not a public IP address, or a network of at least /16 (IPv6: /32).',
        'block_server' => 'This is an address of the server itself.',
        'block_allowed' => 'This address is on the list of addresses that are never blocked.',
        'block_full' => 'The list of blocked addresses is full.',
        'allow_full' => 'The list of allowed addresses is full.',
    ];

    /** @var State */
    private $state;

    /** @var string[] from the configuration */
    private $allow;

    /** @param string[] $allow */
    public function __construct(State $state, array $allow)
    {
        $this->state = $state;
        $this->allow = $allow;
    }

    /**
     * The block that covers an address.
     *
     * @param  array<string, mixed>  $state
     * @return string empty when there is none
     */
    public static function find(array $state, string $ip): string
    {
        if ($state['blocks'] === [] || $ip === '') {
            return '';
        }

        $active = self::active($state);

        if (isset($active[$ip])) {
            return $ip;
        }

        foreach ($active as $range => $block) {
            if (strpos((string) $range, '/') !== false && Ip::in($ip, [$range])) {
                return $range;
            }
        }

        return '';
    }

    /** @param array<string, mixed> $state */
    public function isAllowed(array $state, string $ip): bool
    {
        return Ip::in($ip, $this->allow) || Ip::in($ip, $state['allow']);
    }

    /** Whether it can be blocked at all: public, not too large, and not Cloudflare, which stands for every visitor. */
    public static function isBlockable(string $range): bool
    {
        $parts = explode('/', $range);
        $least = strpos($range, ':') === false ? self::MIN_BITS_IPV4 : self::MIN_BITS_IPV6;

        return Ip::normalize($range) === $range && $range !== '' && (! isset($parts[1]) || (int) $parts[1] >= $least)
            && Ip::isPublic($parts[0]) && ! Ip::overlaps($range, Ip::CLOUDFLARE);
    }

    /**
     * @param  string  $range  as Ip::normalize() writes it
     * @param  int  $seconds  one of DURATIONS
     * @return string error code, empty when it worked
     */
    public function add(string $range, int $seconds): string
    {
        if (! self::isBlockable($range)) {
            return 'block_invalid';
        }

        $code = '';
        $this->state->update(function (array $state) use ($range, $seconds, &$code): ?array {
            $blocks = self::active($state);
            unset($blocks[$range]);

            if (Ip::overlaps($range, $state['own'])) {
                $code = 'block_server';
            } elseif (Ip::overlaps($range, $this->allow) || Ip::overlaps($range, $state['allow'])) {
                $code = 'block_allowed';
            } elseif (count($blocks) >= self::MAX) {
                $code = 'block_full';
            } else {
                $blocks[$range] = [time(), $seconds > 0 ? time() + $seconds : 0];
            }

            return $code === '' ? ['blocks' => $blocks] + $state : null;
        });

        return $code;
    }

    public function remove(string $range): void
    {
        $this->state->update(static function (array $state) use ($range): ?array {
            if (! isset($state['blocks'][$range])) {
                return null;
            }

            unset($state['blocks'][$range]);

            return $state;
        });
    }

    /**
     * Never blocks an address from now on, and lifts its block and its lockout.
     *
     * @return string error code, empty when it worked
     */
    public function allow(string $ip): string
    {
        $code = '';
        $this->state->update(static function (array $state) use ($ip, &$code): ?array {
            if (! in_array($ip, $state['allow'], true)) {
                $state['allow'][] = $ip;
            }

            if (count($state['allow']) > self::MAX) {
                $code = 'allow_full';

                return null;
            }

            unset($state['blocks'][$ip], $state['locks'][Ip::visitor($ip)]);

            return $state;
        });

        return $code;
    }

    /** @return bool whether it was on the list */
    public function disallow(string $ip): bool
    {
        return $this->state->update(static function (array $state) use ($ip): ?array {
            $left = array_values(array_diff($state['allow'], [$ip]));

            return $left === $state['allow'] ? null : ['allow' => $left] + $state;
        });
    }

    /**
     * Blocks that are in force.
     *
     * @param  array<string, mixed>  $state
     * @return array<string, array{int, int}>
     */
    public static function active(array $state): array
    {
        $now = time();

        return array_filter($state['blocks'], static function ($block) use ($now): bool {
            return is_array($block) && isset($block[1]) && ($block[1] === 0 || $block[1] > $now);
        });
    }
}
