<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** What the package refused or noticed. It stays on the server; TowerHound does not get it. */
final class EventLog
{
    private const NAME = 'events';

    private const OLDER = 'events-older';

    /** Bytes of one file; there are at most two. */
    private const MAX = 1048576;

    /** Bytes at the end of the file in which a repeated event is looked for. */
    private const RECENT = 32768;

    /** Seconds in which the same event of the same address is written once. */
    private const ONCE = 60;

    /** @var Store */
    private $store;

    public function __construct(Store $store)
    {
        $this->store = $store;
    }

    /**
     * @param  string  $detail  part of the request that matched, or what was blocked
     * @param  bool  $refused  whether the request was refused
     */
    public function add(string $rule, string $ip, Request $request, string $location, string $detail, bool $refused): void
    {
        $now = time();

        // An address that keeps trying must not push everything else out.
        foreach ($this->store->lines(self::NAME, self::RECENT) as $line) {
            if (($line['at'] ?? 0) > $now - self::ONCE && ($line['ip'] ?? '') === $ip && ($line['rule'] ?? '') === $rule) {
                return;
            }
        }

        $event = [
            'at' => $now,
            'ip' => $ip,
            'rule' => $rule,
            'refused' => $refused,
            'method' => substr($request->method, 0, 10),
            'path' => Traffic::path($request->uri),
            'location' => substr($location, 0, 100),
            'detail' => substr($detail, 0, 120),
            'agent' => substr($request->agent, 0, 200),
        ];

        if (! $this->store->append(self::NAME, $event, self::MAX)) {
            $this->store->delete(self::OLDER);
            @rename($this->store->dir().'/'.self::NAME.'.php', $this->store->dir().'/'.self::OLDER.'.php');
            $this->store->append(self::NAME, $event, self::MAX);
        }
    }

    /** @return array<int, array<string, mixed>> newest first */
    public function latest(int $limit): array
    {
        $lines = array_merge($this->store->lines(self::OLDER, self::MAX * 2), $this->store->lines(self::NAME, self::MAX * 2));

        return array_reverse(array_slice($lines, -$limit));
    }

    public function prune(int $before): void
    {
        foreach ([self::OLDER, self::NAME] as $name) {
            if ($this->store->lines($name, PHP_INT_MAX) !== []) {
                $this->store->rewriteLines($name, static function (array $lines) use ($before): array {
                    return array_values(array_filter($lines, static function (array $line) use ($before): bool {
                        return ($line['at'] ?? 0) >= $before;
                    }));
                });
            }
        }
    }
}
