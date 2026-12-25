<?php

declare(strict_types=1);

namespace TowerHound\Tests;

use TowerHound\Core\Client;
use TowerHound\Core\Commands;
use TowerHound\Core\KeyPair;
use TowerHound\Core\Traffic;

/** The vectors come from the API, which checks its own side with the same file. */
final class ProtocolTest extends TestCase
{
    /** @return array<string, mixed> */
    private static function vectors(): array
    {
        return json_decode((string) file_get_contents(__DIR__.'/../test-vectors.json'), true);
    }

    public function test_requests_are_signed_as_the_api_expects(): void
    {
        $vectors = self::vectors();
        $keys = KeyPair::fromSeed(base64_encode((string) hex2bin($vectors['seed_hex'])));
        $this->assertSame($vectors['public_key'], $keys->publicKey());

        foreach ($vectors['requests'] as $request) {
            $headers = (new Client($keys, $request['site_id']))->headers($request['method'], $request['target'], $request['body'], $request['timestamp'], $request['nonce']);
            $this->assertSame($request['signature'], $headers['X-TH-Signature'], $request['name']);
            $this->assertSame($request['site_id'] !== '', isset($headers['X-TH-Site']));
        }
    }

    public function test_a_command_has_to_be_signed_for_this_application_and_in_time(): void
    {
        $command = self::vectors()['command'];
        $payload = json_decode($command['payload_json'], true);
        $envelope = $command['envelope'];
        $services = $this->services();
        $commands = new Commands($services->config, $services->store, $services->connection, $services->blocks, $services->logins, ['cmd-test-1' => $command['public_key']]);
        $verify = static function (array $changes, int $time = 1798099300, string $site = '01KD7Q3T5V7X9Z1B3D5F7H9K2M') use ($commands, $envelope): string {
            return $commands->verify($changes + $envelope, $site, $time)[1];
        };

        $this->assertSame('', $verify([]));
        $this->assertSame('unknown_key', $verify(['key_id' => 'cmd-2026-a']));
        $this->assertSame('unknown_key', $verify(['key_id' => ['x']]));
        $this->assertSame('bad_signature', $verify(['payload' => base64_encode(str_replace('quarantine', 'replace', $command['payload_json']))]));
        $this->assertSame('bad_signature', $verify(['sig' => 'AAAA']));
        $this->assertSame('invalid_envelope', $verify(['id' => '01KD7R5W7Y9A1C3E5G7J9M1P3S']));
        $this->assertSame('wrong_site', $verify([], 1798099300, '01KD7Q3T5V7X9Z1B3D5F7H9K2N'));
        $this->assertSame('not_yet_valid', $verify([], $payload['issued_at'] - 301));
        $this->assertSame('expired', $verify([], $payload['expires_at'] + 1));
    }

    public function test_paths_are_sent_without_what_could_be_secret(): void
    {
        foreach ([
            '' => '/',
            '/shop/?key=SECRET#x' => '/shop/',
            'http://app.example/a?b=1' => '/a',
            '/order/1234567/edit' => '/order/{id}/edit',
            '/u/9b2f6c1e-3d4a-4b5c-8d6e-7f8091a2b3c4' => '/u/{id}',
            '/reset/aB3dE5fG7hI9jK1lM3nO5' => '/reset/{token}',
            '/verify/a1b2c3d4e5f6a7b8c9d0.pdf' => '/verify/{token}.pdf',
            '/user/jane%40example.com' => '/user/{email}',
            '/login/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk/x' => '/login/{token}/x',
            '/bot123456:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/getMe' => '/{token}/getMe',
            '/k/12%3aabc' => '/k/{token}',
            '/reset/aB3dE5fG7h' => '/reset/{token}',
            '/products/iPhone15Pro/WH1000XM5' => '/products/iPhone15Pro/WH1000XM5',
            '/blog/a-long-title-about-2026-and-more' => '/blog/a-long-title-about-2026-and-more',
            "/a b\n<x>" => '/a%20b%0A%3Cx%3E',
        ] as $uri => $path) {
            $this->assertSame($path, Traffic::path((string) $uri));
        }

        $this->assertLessThanOrEqual(255, strlen(Traffic::path('/'.str_repeat('a-', 5000))));
    }
}
