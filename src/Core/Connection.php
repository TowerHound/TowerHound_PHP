<?php

declare(strict_types=1);

namespace TowerHound\Core;

/**
 * Who the application is for TowerHound. The license key is not kept: it is only needed to register. What identifies the
 * application afterwards is its key pair.
 */
final class Connection
{
    private const NAME = 'connection';

    public const NONE = '';

    /** Registered by email, the owner of the address has not confirmed it yet. */
    public const PENDING = 'pending';

    public const ACTIVE = 'active';

    /**
     * Seconds for which TowerHound has to say that it does not know us before we believe it. A mistake on the other side
     * must not disconnect everybody at once.
     */
    private const DOUBT = 86400;

    /** Seconds without a report after a request that did not work. */
    private const MIN_WAIT = 60;

    private const DEFAULTS = [
        'state' => self::NONE,
        'seed' => '',       // seed of the key pair, base64
        'site_id' => '',
        'url' => '',        // address that TowerHound knows us by
        'email' => '',      // only while the confirmation is pending
        'expires_at' => 0,  // end of the pending registration
        'hint' => '',       // first characters of the license key
        'plan' => '',
        'remote_actions' => false, // whether the plan includes actions from the panel
        'contact_at' => 0,  // last answer from TowerHound
        'problem' => '',    // error code of the last request, empty when it worked
        'problem_at' => 0,  // since when
        'wait_until' => 0,  // nothing is sent before that
        'lost' => '',       // why an earlier connection ended: removed, copied or expired
    ];

    /** @var Store */
    private $store;

    /** @var State */
    private $state;

    /** @var Config */
    private $config;

    public function __construct(Config $config, Store $store, State $state)
    {
        $this->config = $config;
        $this->store = $store;
        $this->state = $state;
    }

    /** @return array<string, mixed> */
    public function get(): array
    {
        return self::complete($this->store->read(self::NAME));
    }

    /**
     * Changes parts of it.
     *
     * @param  array<string, mixed>  $changes
     * @param  array<string, mixed>  $only  Only if these are still the values. A request that takes long must not bring back a
     *                                      connection that was ended in the meantime.
     * @return bool whether it is stored
     */
    public function save(array $changes, array $only = []): bool
    {
        return $this->store->update(self::NAME, static function (array $data) use ($changes, $only): ?array {
            $old = self::complete($data);

            return array_intersect_key($old, $only) == $only ? array_merge($old, array_intersect_key($changes, self::DEFAULTS)) : null;
        });
    }

    /** Address the application has now, empty when it is not usable. */
    public function address(): string
    {
        return Address::clean($this->config->url);
    }

    /** Whether it is connected and still has the address it is registered with. If not, it is a copy, or it was moved. */
    public function isHome(string $siteId): bool
    {
        $connection = $this->get();

        return $connection['state'] === self::ACTIVE && $connection['site_id'] === $siteId && Address::same($this->address(), $connection['url']);
    }

    /** Client that signs as this application, null when there is no usable key pair. */
    public function client(int $timeout = 15): ?Client
    {
        $connection = $this->get();
        $keys = $connection['site_id'] === '' ? null : KeyPair::fromSeed($connection['seed']);

        return $keys === null ? null : new Client($keys, $connection['site_id'], $timeout);
    }

    /**
     * Notes that TowerHound answered.
     *
     * @param  array<string, mixed>  $changes
     */
    public function reached(string $siteId, array $changes = []): void
    {
        $this->save($changes + ['contact_at' => time(), 'problem' => '', 'problem_at' => 0, 'wait_until' => 0], ['site_id' => $siteId]);
    }

    /** Seconds until something may be sent again. */
    public function wait(): int
    {
        $wait = $this->get()['wait_until'] - time();

        return $wait > 86400 ? 0 : max(0, $wait); // Longer than any pause: the clock was wrong when it was stored.
    }

    /** Sends nothing for a while. Wake-up requests come from anyone, so they must not get around this. */
    public function hold(string $siteId, int $seconds): void
    {
        $seconds = max(self::MIN_WAIT, $seconds);
        $this->save(['wait_until' => time() + $seconds], ['site_id' => $siteId]);
        $this->plan($seconds);
    }

    /** Notes that a request did not work, and ends the connection when TowerHound says that there is none. */
    public function failed(string $siteId, string $code): void
    {
        $connection = $this->get();

        if ($connection['site_id'] !== $siteId) {
            return;
        }

        $known = $code === $connection['problem'] && $connection['problem_at'] > 0;
        $doubted = $known && time() - $connection['problem_at'] >= self::DOUBT;

        if ($code === 'site_revoked' || $code === 'site_copied') {
            $this->end($code === 'site_copied' ? 'copied' : 'removed');
        } elseif ($code === 'unknown_site' && ($connection['state'] === self::PENDING || $doubted)) {
            $this->end($doubted ? 'removed' : 'expired');
        } else {
            $this->save(['problem' => $code, 'problem_at' => $known ? $connection['problem_at'] : time()], ['site_id' => $siteId]);
        }
    }

    /** Forgets who the application is. Blocks and lockouts stay. */
    public function end(string $reason = ''): void
    {
        $this->store->update(self::NAME, static function () use ($reason): array {
            return ['lost' => $reason] + self::DEFAULTS;
        });
        $this->store->delete(Commands::NAME);
        $this->store->delete(Traffic::NAME);
        $this->state->set(['next' => 0, 'live' => 0]);
    }

    /** When the next report is due, in seconds from now. */
    public function plan(int $delay): void
    {
        $this->state->set(['next' => time() + $delay]);
    }

    /**
     * @param  array<string, mixed>  $data
     * @return array<string, mixed>
     */
    private static function complete(array $data): array
    {
        $connection = self::DEFAULTS;

        foreach ($connection as $key => $default) {
            if (isset($data[$key]) && gettype($data[$key]) === gettype($default)) {
                $connection[$key] = $data[$key];
            }
        }

        return $connection;
    }
}
