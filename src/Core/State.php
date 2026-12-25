<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** What a request of a visitor needs to know, in one small file. */
final class State
{
    private const NAME = 'state';

    private const DEFAULTS = [
        'blocks' => [], // address or network => {time of the block, time it ends or 0 for never}
        'allow' => [],  // addresses that are never blocked, on top of the configuration
        'locks' => [],  // visitor => {until, failed logins, requests that are refused, how many more}, see LoginGuard
        'live' => 0,    // time until which requests are recorded for the panel
        'next' => 0,    // time of the next report, 0 while the application is not connected
        'own' => [],    // addresses of this server
        'last' => 0,    // time of the last report
        'seen' => 0,    // last request of a visitor that got as far as this file, noted once an hour
        'proxy' => '',  // what is wrong with the addresses of visitors, see TowerHound::addressProblem()
        'cloudflare' => false, // whether the domain of the application points to Cloudflare, see Visitors
        'cloudflare_at' => 0,  // when that was looked up
    ];

    /** @var Store */
    private $store;

    public function __construct(Store $store)
    {
        $this->store = $store;
    }

    /** @return array<string, mixed> */
    public function get(): array
    {
        try {
            return self::complete($this->store->read(self::NAME));
        } catch (Damaged $e) {
            Boundary::note($e);
        }

        // Every request needs this file, so it starts over at once. A connected application finds its way back with a report.
        $this->set(['next' => time()]);

        return self::complete($this->store->read(self::NAME));
    }

    /** @param callable(array<string, mixed>): (array<string, mixed>|null) $change */
    public function update(callable $change): bool
    {
        return $this->store->update(self::NAME, static function (array $data) use ($change): ?array {
            return $change(self::complete($data));
        });
    }

    /** @param array<string, mixed> $values */
    public function set(array $values): void
    {
        $this->update(static function (array $state) use ($values): ?array {
            $new = array_merge($state, $values);

            return $new === $state ? null : $new;
        });
    }

    /**
     * @param  array<string, mixed>  $data
     * @return array<string, mixed>
     */
    private static function complete(array $data): array
    {
        $state = self::DEFAULTS;

        foreach ($state as $key => $default) {
            if (isset($data[$key]) && gettype($data[$key]) === gettype($default)) {
                $state[$key] = $data[$key];
            }
        }

        return $state;
    }
}
