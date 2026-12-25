<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** Counts failed logins per visitor and refuses further ones for a while after too many. */
final class LoginGuard
{
    private const NAME = 'logins';

    private const DAY = 86400;

    /** Visitors that are counted. With more, those that failed longest ago are forgotten. */
    private const MAX_VISITORS = 2000;

    /** Failures that are counted per visitor. */
    private const MAX_FAILURES = 200;

    private const MAX_PATHS = 20;

    /** @var Config */
    private $config;

    /** @var Store */
    private $store;

    /** @var State */
    private $state;

    /** @var Blocks */
    private $blocks;

    public function __construct(Config $config, Store $store, State $state, Blocks $blocks)
    {
        $this->config = $config;
        $this->store = $store;
        $this->state = $state;
        $this->blocks = $blocks;
    }

    /**
     * Notes a failed login.
     *
     * @param  string  $path  where it was sent to, empty when other things are sent there as well
     * @return int number of failed logins when they lead to a lockout now, otherwise 0
     */
    public function failed(string $ip, string $path): int
    {
        // An address that is not public stands for every visitor: a proxy that the application was not told about.
        if (! $this->config->loginGuard || ! Ip::isPublic($ip) || Ip::in($ip, Ip::CLOUDFLARE)) {
            return 0;
        }

        $state = $this->state->get();

        if ($this->blocks->isAllowed($state, $ip)) {
            return 0;
        }

        $visitor = Ip::visitor($ip);
        $path = self::path($path);
        $now = time();

        if (self::lockedFor($state, $ip) > 0) {
            $this->lock($visitor, 0, [$path]);

            return 0;
        }

        $count = 0;
        $paths = [];
        $this->store->update(self::NAME, function (array $all) use ($visitor, $path, $now, &$count, &$paths): array {
            $all[$visitor][] = [$now, $path];
            $all[$visitor] = array_slice($all[$visitor], -self::MAX_FAILURES);
            $recent = array_filter($all[$visitor], function (array $failure) use ($now): bool {
                // Those before a lockout do not count towards the next one.
                return $failure[0] > $now - $this->config->window && ! isset($failure[2]);
            });

            if (count($recent) >= $this->config->maxAttempts) {
                $count = count($recent);
                $paths = array_column($recent, 1);

                foreach (array_keys($recent) as $key) {
                    $all[$visitor][$key][2] = 1;
                }
            }

            if (count($all) > self::MAX_VISITORS) {
                uasort($all, static function (array $a, array $b): int {
                    return end($b)[0] <=> end($a)[0];
                });
                $all = array_slice($all, 0, self::MAX_VISITORS, true);
            }

            return $all;
        });

        if ($count > 0) {
            $this->lock($visitor, $count, $paths);
        }

        return $count;
    }

    /**
     * Seconds for which a visitor cannot log in.
     *
     * @param  array<string, mixed>  $state
     */
    public static function lockedFor(array $state, string $ip): int
    {
        return $ip === '' ? 0 : max(0, ($state['locks'][Ip::visitor($ip)][0] ?? 0) - time());
    }

    /**
     * Whether a request goes where a locked visitor failed to log in.
     *
     * @param  array<string, mixed>  $state
     */
    public static function covers(array $state, string $ip, string $path): bool
    {
        return in_array(self::path($path), array_diff($state['locks'][Ip::visitor($ip)][2] ?? [], ['']), true);
    }

    public function unlock(string $ip): void
    {
        $this->state->update(static function (array $state) use ($ip): ?array {
            if (! isset($state['locks'][Ip::visitor($ip)])) {
                return null;
            }

            unset($state['locks'][Ip::visitor($ip)]);

            return $state;
        });
    }

    /** @return array{int, int} failed logins and visitors behind them in the last 24 hours */
    public function lastDay(): array
    {
        $counts = array_filter(array_map([self::class, 'fresh'], $this->store->read(self::NAME)));

        return [array_sum(array_map('count', $counts)), count($counts)];
    }

    public function prune(): void
    {
        $this->store->update(self::NAME, static function (array $all): ?array {
            $left = array_filter(array_map([self::class, 'fresh'], $all));

            return $left === $all ? null : $left;
        });
    }

    /** @param string[] $paths */
    private function lock(string $visitor, int $count, array $paths): void
    {
        $this->state->update(function (array $state) use ($visitor, $count, $paths): array {
            $now = time();
            $old = $state['locks'][$visitor] ?? [0, 0, []];
            $paths = array_slice(array_values(array_unique(array_merge($old[2], $paths))), 0, self::MAX_PATHS);
            $state['locks'][$visitor] = $count > 0 ? [$now + $this->config->lockout, $count, $paths] : [$old[0], $old[1], $paths];
            $state['locks'] = array_filter($state['locks'], static function (array $lock) use ($now): bool {
                return $lock[0] > $now;
            });

            return $state;
        });
    }

    /**
     * @param  array<int, array<int, mixed>>  $failures
     * @return array<int, array<int, mixed>>
     */
    private static function fresh(array $failures): array
    {
        return array_values(array_filter($failures, static function (array $failure): bool {
            return $failure[0] > time() - self::DAY;
        }));
    }

    private static function path(string $path): string
    {
        return $path === '' ? '' : '/'.trim(strtolower(rawurldecode($path)), '/');
    }
}
