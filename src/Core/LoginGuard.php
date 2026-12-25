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

    /** Visitors that can be locked out at a time. Every request reads this list. With more, the locks that end first go. */
    private const MAX_LOCKS = 1000;

    /** Kinds of requests with failed logins before a lockout covers more than those. */
    private const MAX_KINDS = 5;

    /** What a lockout covers on top of the requests that failed: nothing, everything that is sent, everything. */
    private const SENT = 1;

    private const EVERYTHING = 2;

    private const READ = 'r';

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
     * @param  bool  $isWrite  see Request::isWrite()
     * @return int number of failed logins when they lead to a lockout now, otherwise 0
     */
    public function failed(string $ip, string $path, bool $isWrite = true): int
    {
        // An address that is not public stands for every visitor: a proxy that the application was not told about.
        if (! $this->config->loginGuard || ! Ip::isPublic($ip)) {
            return 0;
        }

        $state = $this->state->get();

        if ($this->blocks->isAllowed($state, $ip)) {
            return 0;
        }

        $visitor = Ip::visitor($ip);
        $kind = self::kind($path, $isWrite);
        $now = time();

        if (self::lockedFor($state, $ip) > 0) {
            // The login has another address than the one we know, and probably more: /login, /index.php/login, /login/1, …
            if (! self::covers($state, $ip, $path, $isWrite) && $kind !== '') {
                $this->extend($visitor, $isWrite ? self::SENT : self::EVERYTHING);
            }

            return 0;
        }

        $count = 0;
        $kinds = [];
        $this->store->update(self::NAME, function (array $all) use ($visitor, $kind, $now, &$count, &$kinds): array {
            $all[$visitor][] = [$now, $kind];
            $all[$visitor] = array_slice($all[$visitor], -self::MAX_FAILURES);
            $recent = array_filter($all[$visitor], function (array $failure) use ($now): bool {
                // Those before a lockout do not count towards the next one.
                return $failure[0] > $now - $this->config->window && ! isset($failure[2]);
            });

            if (count($recent) >= $this->config->maxAttempts) {
                $count = count($recent);
                $kinds = array_column($recent, 1);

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
            $this->lock($visitor, $count, $kinds);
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
     * Whether the lockout of a visitor, if there is one, covers a request: it goes where the logins failed, or the visitor
     * found another way to the login since then.
     *
     * @param  array<string, mixed>  $state
     */
    public static function covers(array $state, string $ip, string $path, bool $isWrite): bool
    {
        [, , $kinds, $more] = ($state['locks'][Ip::visitor($ip)] ?? []) + [0, 0, [], 0];

        return $more === self::EVERYTHING || ($isWrite && $more === self::SENT) || in_array(self::kind($path, $isWrite), $kinds, true);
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

    /** @param string[] $kinds */
    private function lock(string $visitor, int $count, array $kinds): void
    {
        $kinds = array_values(array_unique(array_filter($kinds, 'strlen')));
        $more = 0;

        if (count($kinds) > self::MAX_KINDS) {
            $more = strpos(implode($kinds), self::READ) === false ? self::SENT : self::EVERYTHING;
            $kinds = [];
        }

        $this->state->update(function (array $state) use ($visitor, $count, $kinds, $more): array {
            $now = time();
            $locks = array_filter($state['locks'], static function (array $lock) use ($now): bool {
                return $lock[0] > $now;
            });
            $locks[$visitor] = [$now + $this->config->lockout, $count, $kinds, $more];

            if (count($locks) > self::MAX_LOCKS) {
                uasort($locks, static function (array $a, array $b): int {
                    return $b[0] <=> $a[0];
                });
                $locks = array_slice($locks, 0, self::MAX_LOCKS, true);
            }

            return ['locks' => $locks] + $state;
        });
    }

    private function extend(string $visitor, int $more): void
    {
        $this->state->update(static function (array $state) use ($visitor, $more): ?array {
            if (! isset($state['locks'][$visitor]) || ($state['locks'][$visitor][3] ?? 0) >= $more) {
                return null;
            }

            $state['locks'][$visitor][3] = $more;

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

    /** Path and kind of a request in a few characters, however long the path is. */
    private static function kind(string $path, bool $isWrite): string
    {
        return $path === '' ? '' : ($isWrite ? 'w' : self::READ).substr(md5(trim(strtolower(rawurldecode($path)), '/')), 0, 12);
    }
}
