<?php

declare(strict_types=1);

namespace TowerHound\Core;

/**
 * Checks and carries out signed commands from the panel.
 *
 * A command counts only when it is signed by a key that is built into this package, names this application, is not too old and
 * was not carried out before, and only while the application is at its registered address. The list of actions is closed: they
 * change the lists of blocked and allowed addresses and end lockouts, nothing else.
 */
final class Commands
{
    public const NAME = 'commands';

    /** Start of the signed text. It keeps apart what else the same key may sign. */
    private const PREFIX = "towerhound-site-command-v1\n";

    /** Longest time in seconds between the signature and the end of a command. */
    private const MAX_WINDOW = 21600;

    /** Seconds that our clock may be behind. */
    private const MAX_SKEW = 300;

    /** Action => its arguments. */
    private const ACTIONS = [
        'ip.block' => ['ip', 'seconds'],
        'ip.unblock' => ['ip'],
        'ip.allow' => ['ip'],
        'login.unlock' => ['ip'],
    ];

    private const REASONS = [
        'unknown_key' => 'The command is signed with a key this version of the package does not know.',
        'bad_signature' => 'The signature of the command is not valid.',
        'invalid_envelope' => 'The command cannot be read.',
        'wrong_site' => 'The command is for another site.',
        'not_yet_valid' => 'The command is not valid yet. The clock of the server may be wrong.',
        'expired' => 'The command has expired.',
        'unknown_action' => 'This version of the package does not know the action.',
        'invalid_args' => 'The arguments of the command are not valid.',
        'monitor_only' => 'monitor_only is set in the configuration, so nothing can be changed from the panel.',
        'interrupted' => 'The command was started, but the server stopped before it was finished.',
        'command_failed' => 'The command stopped with an error.',
    ] + Blocks::REASONS;

    /** @var Config */
    private $config;

    /** @var Store */
    private $store;

    /** @var Connection */
    private $connection;

    /** @var Blocks */
    private $blocks;

    /** @var LoginGuard */
    private $logins;

    /** @var array<string, string> */
    private $keys;

    /** @param array<string, string> $keys */
    public function __construct(Config $config, Store $store, Connection $connection, Blocks $blocks, LoginGuard $logins, array $keys = Package::COMMAND_KEYS)
    {
        $this->config = $config;
        $this->store = $store;
        $this->connection = $connection;
        $this->blocks = $blocks;
        $this->logins = $logins;
        $this->keys = $keys;
    }

    /**
     * Checks a command, carries it out and reports the result. Only the process that has the lock of Sync calls this.
     *
     * @param  mixed  $envelope  {id, key_id, payload, sig} as it came from TowerHound
     */
    public function handle($envelope): void
    {
        $siteId = $this->connection->get()['site_id'];

        if (! is_array($envelope) || ! is_string($envelope['id'] ?? null) || preg_match(Registration::ID, $envelope['id']) !== 1 || ! $this->connection->isHome($siteId)) {
            return;
        }

        $id = $envelope['id'];
        [$command, $code] = $this->verify($envelope, $siteId, time());

        if ($code !== '') {
            $this->deliver($siteId, $id, self::refused('rejected', $code));

            return;
        }

        // Noted before it starts: whatever happens, it is carried out once.
        $known = $this->store->read(self::NAME)[$id] ?? null;

        if ($known === null) {
            $this->note($id, ['expires' => $command['expires_at'], 'result' => null, 'sent' => false]);

            try {
                $result = $this->carryOut($command['action'], $command['args']);
            } catch (\Throwable $e) {
                $result = self::refused('failed', 'command_failed');
            }

            $this->note($id, ['result' => $result]);
        } else {
            $result = $known['result'] ?? self::refused('failed', 'interrupted');
            $this->note($id, ['result' => $result]);
        }

        $this->deliver($siteId, $id, $result);
    }

    /**
     * Checks who signed a command, for whom it is and whether it is still valid. The first thing that is wrong counts.
     *
     * @param  array<string, mixed>  $envelope
     * @return array{array<string, mixed>, string} {payload, error code}
     */
    public function verify(array $envelope, string $siteId, int $now): array
    {
        $key = is_string($envelope['key_id'] ?? null) ? ($this->keys[$envelope['key_id']] ?? null) : null;

        if ($key === null) {
            return [[], 'unknown_key'];
        }

        $payload = is_string($envelope['payload'] ?? null) ? base64_decode($envelope['payload'], true) : false;

        if (! is_string($payload) || ! is_string($envelope['sig'] ?? null) || ! KeyPair::verify($envelope['sig'], self::PREFIX.$payload, $key)) {
            return [[], 'bad_signature'];
        }

        $command = json_decode($payload, true);

        if (! is_array($command) || ($command['v'] ?? null) !== 1 || ($command['id'] ?? null) !== $envelope['id']
            || ! is_string($command['site_id'] ?? null) || ! is_string($command['action'] ?? null) || ! is_array($command['args'] ?? null)
            || ! is_int($command['issued_at'] ?? null) || ! is_int($command['expires_at'] ?? null)) {
            return [[], 'invalid_envelope'];
        }

        if ($siteId === '' || $command['site_id'] !== $siteId) {
            return [[], 'wrong_site'];
        }

        if ($command['issued_at'] - self::MAX_SKEW > $now) {
            return [[], 'not_yet_valid'];
        }

        if ($command['expires_at'] < $now || $command['expires_at'] - $command['issued_at'] > self::MAX_WINDOW) {
            return [[], 'expired'];
        }

        return [$command, ''];
    }

    /** Sends results that did not get through before, and forgets commands that cannot come back. */
    public function sendResults(string $siteId): void
    {
        foreach ($this->store->read(self::NAME) as $id => $command) {
            if (! $command['sent'] && $command['result'] !== null && ! $this->deliver($siteId, (string) $id, $command['result'])) {
                return;
            }
        }

        $this->store->update(self::NAME, static function (array $all): ?array {
            // A day after their end, in case the clock of the server is changed.
            $left = array_filter($all, static function (array $command): bool {
                return $command['expires'] > time() - 86400;
            });

            return count($left) === count($all) ? null : $left;
        });
    }

    /**
     * @param  array<string, mixed>  $args
     * @return array<string, mixed>
     */
    private function carryOut(string $action, array $args): array
    {
        if (! isset(self::ACTIONS[$action])) {
            return self::refused('rejected', 'unknown_action');
        }

        if (! self::hasValidArgs($action, $args)) {
            return self::refused('rejected', 'invalid_args');
        }

        if ($this->config->monitorOnly) {
            return self::refused('rejected', 'monitor_only');
        }

        $code = '';

        switch ($action) {
            case 'ip.block':
                $code = $this->blocks->add($args['ip'], $args['seconds']);
                break;
            case 'ip.unblock':
                $this->blocks->remove($args['ip']);
                break;
            case 'ip.allow':
                $code = $this->blocks->allow($args['ip']);
                break;
            case 'login.unlock':
                $this->logins->unlock($args['ip']);
                break;
        }

        return $code === '' ? ['v' => 1, 'status' => 'succeeded'] : self::refused('failed', $code);
    }

    /** @param array<string, mixed> $args */
    private static function hasValidArgs(string $action, array $args): bool
    {
        $given = array_keys($args);
        sort($given);

        if ($given !== self::ACTIONS[$action] || ! is_string($args['ip']) || $args['ip'] === '' || Ip::normalize($args['ip']) !== $args['ip']) {
            return false;
        }

        $network = strpos($args['ip'], '/') !== false;

        switch ($action) {
            case 'ip.block':
                return in_array($args['seconds'], Blocks::DURATIONS, true) && Blocks::isBlockable($args['ip']);
            case 'ip.allow':
                return ! $network && Blocks::isBlockable($args['ip']);
            case 'login.unlock':
                return ! $network;
            default:
                return true;
        }
    }

    /** @return array<string, mixed> */
    private static function refused(string $status, string $code): array
    {
        return ['v' => 1, 'status' => $status, 'error' => ['code' => $code, 'message' => self::REASONS[$code]]];
    }

    /** @param array<string, mixed> $values */
    private function note(string $id, array $values): void
    {
        $this->store->update(self::NAME, static function (array $all) use ($id, $values): array {
            $all[$id] = array_merge($all[$id] ?? [], $values);

            return $all;
        });
    }

    /**
     * Sends a result, if this is still the registered application. A copy must not report in its name.
     *
     * @param  array<string, mixed>  $result
     * @return bool whether TowerHound has it
     */
    private function deliver(string $siteId, string $id, array $result): bool
    {
        $client = $this->connection->isHome($siteId) ? $this->connection->client() : null;

        if ($client === null) {
            return false;
        }

        $answer = $client->send('POST', '/commands/'.$id.'/result', $result);
        $final = $answer->worked() || ($answer->status >= 400 && $answer->status < 500 && ! in_array($answer->status, [401, 403, 429], true));

        if (! $final) {
            $this->connection->hold($siteId, $answer->wait);

            return false;
        }

        if (isset($this->store->read(self::NAME)[$id])) {
            $this->note($id, ['sent' => true]);
        }

        return true;
    }
}
