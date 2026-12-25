<?php

declare(strict_types=1);

namespace TowerHound\Tests;

use TowerHound\Core\Answer;
use TowerHound\Core\Commands;
use TowerHound\Core\Connection;
use TowerHound\Core\Console;
use TowerHound\Core\KeyPair;
use TowerHound\Core\Services;
use TowerHound\Core\Sync;

/** What happens with the answers of TowerHound. That it is asked over the network is tried in tests/apps. */
final class ConnectionTest extends TestCase
{
    private const SITE = '01KD7Q3T5V7X9Z1B3D5F7H9K2M';

    /** @param array<string, mixed> $values */
    private function connected(array $values = []): Services
    {
        $services = $this->services($values);
        $services->connection->save(['state' => Connection::ACTIVE, 'site_id' => self::SITE, 'seed' => KeyPair::newSeed(), 'url' => 'https://app.example', 'remote_actions' => true]);
        // Nothing leaves this computer: no request is sent before the pause is over.
        $services->connection->hold(self::SITE, 3600);

        return $services;
    }

    public function test_nothing_is_sent_without_a_connection(): void
    {
        $services = $this->services();
        $this->assertSame('not_connected', $services->sync->run());
        $this->assertSame('not_connected', $services->registration->disconnect());
        $this->assertSame('key_format', $services->registration->withKey('th_lic_short'));
        $this->assertSame('email_invalid', $services->registration->withEmail('jane'));

        foreach (['http://localhost', 'https://10.0.0.1', '', 'app'] as $url) {
            $this->assertSame('address_invalid', $this->services(['url' => $url])->registration->withEmail('jane@example.com'), $url);
        }
    }

    public function test_a_pause_is_kept_also_when_somebody_wakes_us(): void
    {
        $services = $this->connected();
        $this->assertSame('waiting', $services->sync->run());
        $this->assertGreaterThan(3590, $services->connection->wait());
        $services->sync->wake();
        $this->assertSame('', $services->connection->get()['problem']);
    }

    public function test_one_wrong_answer_does_not_end_the_connection(): void
    {
        $services = $this->connected();
        $services->connection->failed(self::SITE, 'unknown_site');
        $this->assertSame(Connection::ACTIVE, $services->connection->get()['state']);

        $services->connection->save(['problem_at' => time() - 90000]);
        $services->connection->failed(self::SITE, 'unknown_site');
        $this->assertSame([Connection::NONE, 'removed', ''], [$services->connection->get()['state'], $services->connection->get()['lost'], $services->connection->get()['seed']]);
    }

    public function test_an_answer_for_an_earlier_connection_changes_nothing(): void
    {
        $services = $this->connected();
        $services->connection->failed('01KD7Q3T5V7X9Z1B3D5F7H9K2N', 'site_revoked');
        $services->connection->reached('01KD7Q3T5V7X9Z1B3D5F7H9K2N', ['plan' => 'paid']);
        $this->assertSame([Connection::ACTIVE, ''], [$services->connection->get()['state'], $services->connection->get()['plan']]);

        $services->connection->failed(self::SITE, 'site_revoked');
        $services->connection->reached(self::SITE, ['plan' => 'paid']);
        $this->assertSame([Connection::NONE, ''], [$services->connection->get()['state'], $services->connection->get()['plan']]);
    }

    /** @param array<string, mixed> $values */
    private function command(Services $services, array $values): array
    {
        $pair = sodium_crypto_sign_seed_keypair(str_repeat('k', 32));
        $payload = (string) json_encode($values + ['v' => 1, 'id' => '01KD7R5W7Y9A1C3E5G7J9M1P3S', 'site_id' => self::SITE, 'action' => 'ip.block', 'args' => ['ip' => self::VISITOR, 'seconds' => 3600], 'issued_at' => time(), 'expires_at' => time() + 60]);
        $id = $values['id'] ?? '01KD7R5W7Y9A1C3E5G7J9M1P3S';
        $commands = new Commands($services->config, $services->store, $services->connection, $services->blocks, $services->logins, ['test' => base64_encode(sodium_crypto_sign_publickey($pair))]);

        // The result cannot be delivered: the seed is gone. It is kept for the next time.
        $services->connection->save(['seed' => '']);
        $commands->handle(['id' => $id, 'key_id' => 'test', 'payload' => base64_encode($payload), 'sig' => base64_encode(sodium_crypto_sign_detached("towerhound-site-command-v1\n".$payload, sodium_crypto_sign_secretkey($pair)))]);

        return $services->store->read(Commands::NAME)[$id] ?? [];
    }

    public function test_a_command_is_carried_out_once(): void
    {
        $services = $this->connected();
        $done = $this->command($services, []);
        $this->assertSame(['succeeded', false], [$done['result']['status'], $done['sent']]);
        $this->assertArrayHasKey(self::VISITOR, $services->state->get()['blocks']);

        $services->blocks->remove(self::VISITOR);
        $this->command($services, []);
        $this->assertSame([], $services->state->get()['blocks']);
    }

    public function test_a_command_that_was_interrupted_is_not_repeated(): void
    {
        $services = $this->connected();
        $services->store->update(Commands::NAME, static function (): array {
            return ['01KD7R5W7Y9A1C3E5G7J9M1P3S' => ['expires' => time() + 60, 'result' => null, 'sent' => false]];
        });
        $this->assertSame('interrupted', $this->command($services, [])['result']['error']['code']);
        $this->assertSame([], $services->state->get()['blocks']);
    }

    /** @return array<string, array<int, mixed>> */
    public function refused(): array
    {
        $ip = self::VISITOR;

        return [
            'a scan' => [['action' => 'scan.start', 'args' => []], 'unknown_action'],
            'another file' => [['action' => 'finding.quarantine', 'args' => ['path' => 'index.php']], 'unknown_action'],
            'more than known' => [['args' => ['ip' => $ip, 'seconds' => 3600, 'x' => 1]], 'invalid_args'],
            'another duration' => [['args' => ['ip' => $ip, 'seconds' => 5]], 'invalid_args'],
            'a duration as text' => [['args' => ['ip' => $ip, 'seconds' => '3600']], 'invalid_args'],
            'everybody' => [['args' => ['ip' => '0.0.0.0/0', 'seconds' => 3600]], 'invalid_args'],
            'a private address' => [['args' => ['ip' => '10.0.0.1', 'seconds' => 3600]], 'invalid_args'],
            'a proxy of Cloudflare' => [['args' => ['ip' => '104.16.0.0/16', 'seconds' => 3600]], 'invalid_args'],
            'not an address' => [['action' => 'ip.unblock', 'args' => ['ip' => ['x']]], 'invalid_args'],
            'a network to allow' => [['action' => 'ip.allow', 'args' => ['ip' => '8.8.8.0/24']], 'invalid_args'],
        ];
    }

    /**
     * @param  array<string, mixed>  $values
     *
     * @dataProvider refused
     */
    public function test_what_no_command_can_do(array $values, string $code): void
    {
        $services = $this->connected();
        $result = $this->command($services, $values)['result'];
        $this->assertSame(['rejected', $code], [$result['status'], $result['error']['code']]);
        $this->assertSame([[], []], [$services->state->get()['blocks'], $services->state->get()['allow']]);
    }

    public function test_monitor_only_wins_over_the_panel(): void
    {
        $services = $this->connected(['monitor_only' => true]);
        $this->assertSame('monitor_only', $this->command($services, [])['result']['error']['code']);
        $this->assertSame([], $services->state->get()['blocks']);
    }

    public function test_a_copy_of_the_application_ignores_commands(): void
    {
        $this->connected();
        $copy = $this->services(['url' => 'https://staging.example']);
        $this->assertSame([], $this->command($copy, []));
        $this->assertSame([], $copy->state->get()['blocks']);
    }

    public function test_an_unsigned_answer_is_only_an_answer(): void
    {
        $this->assertFalse((new Answer(200, null))->worked());
        $this->assertFalse((new Answer(0, null))->worked());
        $this->assertSame('unreachable', (new Answer(0, null))->code);
        $this->assertSame('unreachable', (new Answer(502, null))->code);
    }

    /** @param string[] $answers */
    private function console(string $command, array $args = [], array $answers = [], array $values = []): array
    {
        $lines = [];
        $console = new Console($this->towerhound($values), static function (string $line) use (&$lines): void {
            $lines[] = $line;
        }, static function () use (&$answers): string {
            return (string) array_shift($answers);
        }, 'th %s');

        return [$console->run($command, $args), implode("\n", $lines)];
    }

    public function test_the_command_line(): void
    {
        [$code, $text] = $this->console('');
        $this->assertSame(0, $code);
        $this->assertStringContainsString('th disconnect', $text);
        $this->assertSame(1, $this->console('nonsense')[0]);
        $this->assertStringContainsString('Run: th connect', $this->console('status')[1]);

        $this->assertSame([1, 'Nothing was sent.'], [$this->console('connect', ['jane@example.com'], ['no'])[0], substr($this->console('connect', [], ['jane@example.com', ''])[1], -17)]);

        $this->assertSame(0, $this->console('block', [self::VISITOR, 'forever'])[0]);
        $this->assertStringContainsString(self::VISITOR.', until it is lifted', $this->console('status')[1]);
        $this->assertSame(1, $this->console('block', [self::VISITOR, '5'])[0]);
        $this->assertSame(1, $this->console('block', ['x'])[0]);
        $this->assertSame(1, $this->console('block', ['10.0.0.1'])[0]);
        $this->assertSame(0, $this->console('unblock', [self::VISITOR])[0]);
        $this->assertSame(1, $this->console('allow', ['8.8.8.0/24'])[0]);

        [$code, $text] = $this->console('status', [], [], ['storage' => '']);
        $this->assertSame([1, 'Error: No storage directory is configured.'], [$code, $text]);
    }

    public function test_visitors_do_not_control_the_terminal(): void
    {
        $services = $this->services();
        $services->events->add('x', self::VISITOR, self::request('GET', "/\x1b[2J"), "query:\x1b]0;", "a\nb\xC2\x9B", true);
        $text = $this->console('log')[1];
        $this->assertSame(0, preg_match('/[\x00-\x1F\x7F]/', $text), $text);
    }

    public function test_the_next_report_is_planned_before_it_starts(): void
    {
        $services = $this->connected();
        $services->state->set(['next' => 1]);
        $services->sync->run();
        $this->assertGreaterThan(time() + Sync::INTERVAL - 5, $services->state->get()['next']);
    }
}
