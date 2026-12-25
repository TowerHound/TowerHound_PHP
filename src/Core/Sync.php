<?php

declare(strict_types=1);

namespace TowerHound\Core;

/**
 * Reports to TowerHound and carries out the commands that come back.
 *
 * The answer is not signed. Therefore nothing in it can change the protection: it only decides what is sent, and everything
 * that changes something is a signed command.
 */
final class Sync
{
    public const INTERVAL = 900;

    /** Seconds between two reports that wake-up requests can cause. Anyone can send those. */
    private const WAKE_EVERY = 10;

    /** Requests of one report, so that it ends even if there is always something new. */
    private const MAX_ROUNDS = 8;

    /** @var Config */
    private $config;

    /** @var Store */
    private $store;

    /** @var State */
    private $state;

    /** @var Connection */
    private $connection;

    /** @var Registration */
    private $registration;

    /** @var Commands */
    private $commands;

    /** @var Traffic */
    private $traffic;

    /** @var LoginGuard */
    private $logins;

    /** @var EventLog */
    private $events;

    public function __construct(Config $config, Store $store, State $state, Connection $connection, Registration $registration, Commands $commands, Traffic $traffic, LoginGuard $logins, EventLog $events)
    {
        $this->config = $config;
        $this->store = $store;
        $this->state = $state;
        $this->connection = $connection;
        $this->registration = $registration;
        $this->commands = $commands;
        $this->traffic = $traffic;
        $this->logins = $logins;
        $this->events = $events;
    }

    /** TowerHound asked us to report. */
    public function wake(): void
    {
        $state = $this->state->get();

        if ($state['next'] > 0 && abs(time() - $state['last']) >= self::WAKE_EVERY) {
            $this->run();
        } elseif ($state['next'] > time() + self::WAKE_EVERY) {
            $this->connection->plan(self::WAKE_EVERY);
        }
    }

    /**
     * Reports now. One process at a time does this.
     *
     * @return string code of Messages
     */
    public function run(): string
    {
        $connection = $this->connection->get();

        if ($connection['state'] === Connection::NONE) {
            $this->tidy();
            $this->state->set(['next' => 0]);

            return 'not_connected';
        }

        $lock = $this->store->lock('sync');

        if ($lock === null) {
            return 'busy';
        }

        try {
            // First, in case this process does not get to its end.
            $this->state->set(['last' => time(), 'next' => time() + ($connection['state'] === Connection::PENDING ? 300 : self::INTERVAL)]);
            $this->tidy();
            $this->registration->check();

            if ($this->connection->get()['state'] !== Connection::ACTIVE) {
                return 'pending';
            }

            if ($this->connection->wait() > 0) {
                return 'waiting';
            }

            for ($round = 0, $reached = false; $round < self::MAX_ROUNDS; $round++) {
                $commands = $this->exchange();

                if ($commands === null) {
                    return $reached ? 'reported' : 'not_reported';
                }

                $reached = true;
                array_map([$this->commands, 'handle'], $commands);

                if ($commands === [] || $this->connection->wait() > 0) {
                    break;
                }
            }

            if ($this->state->get()['live'] > time()) {
                $this->traffic->send(); // Where PHP cannot let the visitor go first, this is the only way out.
            }

            return 'reported';
        } finally {
            $lock->release();
        }
    }

    /** @return array<int, mixed>|null commands, null when the request did not work or this is not the registered address */
    private function exchange(): ?array
    {
        $siteId = $this->connection->get()['site_id'];
        $url = $this->connection->address();

        if ($url === '') {
            return null;
        }

        $this->commands->sendResults($siteId);
        $client = $this->connection->wait() > 0 ? null : $this->connection->client(20);

        if ($client === null) {
            return null;
        }

        $answer = $client->send('POST', '/sync', [
            'v' => 1,
            'site' => ['url' => $url] + Registration::versions($this->config),
            'remote_actions' => $this->config->monitorOnly ? 'monitor_only' : 'allowed',
            'live_traffic' => $this->config->liveTraffic ? 'available' : 'off',
        ]);

        if (! $answer->worked()) {
            $this->connection->failed($siteId, $answer->code);

            if ($this->connection->get()['state'] === Connection::ACTIVE) {
                $this->connection->hold($siteId, $answer->code === 'organization_suspended' ? 3600 : $answer->wait);
            }

            return null;
        }

        $changes = Registration::plan($answer->data);

        if (($answer->data['address']['state'] ?? '') !== 'confirmed') {
            $this->connection->reached($siteId, $changes); // The question whether the application moved is still open.
            $this->traffic->watch(0);

            return null;
        }

        $known = $answer->data['address']['registered_url'] ?? null;

        if (is_string($known) && Address::same($known, $url)) {
            $changes['url'] = Address::clean($known);
        }

        $this->connection->reached($siteId, $changes);
        $this->traffic->watch($answer->data['settings']['live_traffic'] ?? 0);

        return is_array($answer->data['commands'] ?? null) ? array_values($answer->data['commands']) : [];
    }

    private function tidy(): void
    {
        $this->events->prune(time() - 86400 * $this->config->logDays);
        $this->logins->prune();
        $state = $this->state->get();

        if ($state['live'] < time()) {
            $this->store->delete(Traffic::NAME);
        }

        $active = Blocks::active($state);

        if (count($active) !== count($state['blocks'])) {
            $this->state->update(static function (array $state): array {
                return ['blocks' => Blocks::active($state)] + $state;
            });
        }
    }
}
