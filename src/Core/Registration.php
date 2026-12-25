<?php

declare(strict_types=1);

namespace TowerHound\Core;

/**
 * Connects the application and ends the connection. Somebody starts this on the command line; nothing is sent to TowerHound
 * before that. The methods return a code of Messages.
 */
final class Registration
{
    public const KEY = '/^th_lic_[0-9A-Za-z]{32}$/D';

    private const EMAIL = '/^[a-z0-9.!#$%&\'*+\/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/iD';

    public const ID = '/^[0-9A-HJKMNP-TV-Z]{26}$/D';

    /** @var Config */
    private $config;

    /** @var Store */
    private $store;

    /** @var Connection */
    private $connection;

    public function __construct(Config $config, Store $store, Connection $connection)
    {
        $this->config = $config;
        $this->store = $store;
        $this->connection = $connection;
    }

    /** Asks for a key by email. Whoever calls this has asked for the terms. Repeating it replaces the address and the email. */
    public function withEmail(string $email): string
    {
        if (strlen($email) > 255 || filter_var($email, FILTER_VALIDATE_EMAIL) === false || preg_match(self::EMAIL, $email) !== 1) {
            return 'email_invalid';
        }

        return $this->register(['email' => $email, 'terms' => ['accepted' => true, 'version' => Package::TERMS_VERSION]]);
    }

    public function withKey(string $key): string
    {
        return preg_match(self::KEY, $key) === 1 ? $this->register(['license_key' => $key]) : 'key_format';
    }

    /** Asks whether a pending registration was confirmed. */
    public function check(): void
    {
        $lock = $this->store->lock('connect');

        if ($lock === null) {
            return;
        }

        try {
            $connection = $this->connection->get();
            $client = $connection['state'] === Connection::PENDING && $this->connection->wait() === 0 ? $this->connection->client() : null;

            if ($client === null) {
                return;
            }

            $answer = $client->send('GET', '/status');

            if ($answer->worked()) {
                $this->accept($answer->data, $connection['url'], $connection['email'], $connection['seed']);
            } else {
                $this->connection->failed($connection['site_id'], $answer->code);

                if ($this->connection->get()['state'] === Connection::PENDING) {
                    $this->connection->hold($connection['site_id'], $answer->wait);
                }
            }
        } finally {
            $lock->release();
        }
    }

    /** Forgets the key pair in any case, also when TowerHound cannot be reached. */
    public function disconnect(): string
    {
        if ($this->connection->get()['state'] === Connection::NONE) {
            return 'not_connected';
        }

        $client = $this->connection->client();
        $answer = $client === null ? null : $client->send('POST', '/deregister', $this->farewell());
        $this->connection->end();

        return $answer === null || $answer->worked() || in_array($answer->code, ['site_revoked', 'unknown_site'], true) ? 'disconnected' : 'disconnected_here';
    }

    /**
     * The versions we report.
     *
     * @return array<string, string>
     */
    public static function versions(Config $config): array
    {
        return array_map(static function (string $version): string {
            return substr((string) preg_replace('/[^0-9A-Za-z.+_~-]/', '', $version), 0, 32);
        }, array_filter(['platform_version' => $config->frameworkVersion, 'php_version' => PHP_VERSION, 'plugin_version' => Package::VERSION], 'strlen'));
    }

    /**
     * Plan and key as TowerHound describes them.
     *
     * @param  array<string, mixed>  $data
     * @return array<string, mixed>
     */
    public static function plan(array $data): array
    {
        $changes = [];

        if (is_string($data['license']['hint'] ?? null) && preg_match('/^[0-9A-Za-z_]{1,20}$/D', $data['license']['hint']) === 1) {
            $changes['hint'] = $data['license']['hint'];
        }

        if (is_array($data['entitlements'] ?? null)) {
            $changes['remote_actions'] = (bool) ($data['entitlements']['remote_actions'] ?? false);
            $changes['plan'] = ($data['entitlements']['plan'] ?? '') === 'paid' ? 'paid' : 'free';
        }

        return $changes;
    }

    /** @param array<string, mixed> $who {email, terms} or {license_key} */
    private function register(array $who): string
    {
        $url = $this->connection->address();

        if ($url === '' || Address::isLocal($url)) {
            return 'address_invalid';
        }

        $lock = $this->store->lock('connect');

        if ($lock === null) {
            return 'busy';
        }

        try {
            $connection = $this->connection->get();

            if ($connection['state'] === Connection::ACTIVE) {
                return 'already_connected';
            }

            $body = ['v' => 1] + $who + ['locale' => 'en', 'site' => ['kind' => $this->config->kind, 'url' => $url] + self::versions($this->config)];
            $seed = $connection['seed'];
            $answer = $this->sendRegistration($body, $seed);

            if (in_array($answer->code, ['key_pair_in_use', 'site_revoked'], true)) {
                $seed = ''; // A key pair belongs to one site, ever.
                $answer = $this->sendRegistration($body, $seed);
            }

            return $answer->worked() ? $this->accept($answer->data, $url, (string) ($who['email'] ?? ''), $seed) : self::problem($answer);
        } finally {
            $lock->release();
        }
    }

    /**
     * The key pair is stored before it is used: when the answer gets lost, the next attempt is recognized as the same site.
     *
     * @param  array<string, mixed>  $body
     */
    private function sendRegistration(array $body, string &$seed): Answer
    {
        $keys = $seed === '' ? null : KeyPair::fromSeed($seed);

        if ($keys === null) {
            $seed = KeyPair::newSeed();
            $keys = KeyPair::fromSeed($seed);
            $this->connection->end();
            $this->connection->save(['seed' => $seed]);
        }

        return (new Client($keys, '', 20))->send('POST', '/register', ['public_key' => $keys->publicKey()] + $body);
    }

    /** @param array<string, mixed> $data */
    private function accept(array $data, string $url, string $email, string $seed): string
    {
        $id = is_string($data['site_id'] ?? null) ? $data['site_id'] : '';
        $state = $data['state'] ?? '';

        if (preg_match(self::ID, $id) !== 1 || ! in_array($state, ['pending_confirmation', 'active'], true)) {
            return 'failed';
        }

        $changes = ['site_id' => $id, 'url' => $url, 'contact_at' => time(), 'problem' => '', 'problem_at' => 0, 'wait_until' => 0, 'lost' => ''];
        $pending = $state === 'pending_confirmation';
        $changes += $pending
            ? ['state' => Connection::PENDING, 'email' => $email, 'expires_at' => is_int($data['expires_at'] ?? null) ? $data['expires_at'] : time() + 604800]
            : ['state' => Connection::ACTIVE, 'email' => '', 'expires_at' => 0] + self::plan($data);

        if (! $this->connection->save($changes, ['seed' => $seed])) {
            // Disconnected while TowerHound was answering, so it still has to hear that.
            (new Client(KeyPair::fromSeed($seed), $id, 5))->send('POST', '/deregister', $this->farewell());

            return 'cancelled';
        }

        $this->connection->plan($pending ? 300 : 0);

        return $pending ? 'email_sent' : 'connected';
    }

    /** @return array<string, mixed> */
    private function farewell(): array
    {
        return ['v' => 1, 'reason' => 'reset', 'site' => ['url' => $this->connection->address()]];
    }

    private static function problem(Answer $answer): string
    {
        $fields = $answer->code === 'validation_failed' ? (array) ($answer->data['error']['fields'] ?? []) : [];

        if (isset($fields['email'])) {
            return 'email_invalid';
        }

        if (isset($fields['site.url'])) {
            return 'address_invalid';
        }

        $codes = [
            'internal_error' => 'unreachable',
            'maintenance' => 'unreachable',
            'unreachable' => 'unreachable',
            'rate_limited' => 'rate_limited',
            'clock_skew' => 'clock',
            'license_invalid' => 'key_unknown',
            'license_not_confirmed' => 'key_unconfirmed',
            'organization_suspended' => 'account_closed',
        ];

        return $codes[$answer->code] ?? 'failed';
    }
}
