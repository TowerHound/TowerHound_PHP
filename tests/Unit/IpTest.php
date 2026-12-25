<?php

declare(strict_types=1);

namespace TowerHound\Tests;

use TowerHound\Core\Address;
use TowerHound\Core\Blocks;
use TowerHound\Core\Ip;
use TowerHound\Core\Request;
use TowerHound\Core\Visitors;

final class IpTest extends TestCase
{
    public function test_ranges(): void
    {
        $this->assertSame('192.0.2.0/24', Ip::normalize('192.0.2.77/24'));
        $this->assertSame('192.0.2.7', Ip::normalize('192.0.2.7/32'));
        $this->assertSame('2001:db8::/33', Ip::normalize('2001:0DB8:0::1/33'));
        $this->assertSame('', Ip::normalize('192.0.2.7/33'));
        $this->assertSame('', Ip::normalize('nonsense'));
        $this->assertTrue(Ip::in('192.0.2.200', ['10.0.0.0/8', '192.0.2.0/24']));
        $this->assertTrue(Ip::in('192.0.3.255', ['192.0.2.0/23']));
        $this->assertFalse(Ip::in('192.0.4.0', ['192.0.2.0/23', '::/0', 'nonsense']));
        $this->assertTrue(Ip::overlaps('104.0.0.0/8', Ip::CLOUDFLARE));
        $this->assertSame('1.2.3.4', Ip::valid('::ffff:1.2.3.4'));
        $this->assertSame('2a01:4f8:1:2::/64', Ip::visitor('2a01:4f8:1:2:3:4:5:6'));
    }

    public function test_what_can_be_blocked(): void
    {
        foreach (['93.184.216.34', '93.184.0.0/16', '2a01:4f8::/32'] as $range) {
            $this->assertTrue(Blocks::isBlockable($range), $range);
        }

        foreach (['', '127.0.0.1', '10.0.0.1', '93.0.0.0/8', '104.16.1.1', '2a01::/16', '::1', '93.184.216.34/24'] as $range) {
            $this->assertFalse(Blocks::isBlockable($range), $range);
        }
    }

    public function test_headers_of_a_proxy_count_only_when_it_is_known(): void
    {
        $server = ['REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '1.1.1.1, 93.184.216.34, 10.0.0.9'];
        $this->assertSame('10.0.0.5', Ip::client($server));
        // What the visitor made up is on the left.
        $this->assertSame('93.184.216.34', Ip::client($server, ['10.0.0.0/8']));
        $this->assertSame('8.8.8.8', Ip::client(['REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_CLIENT_IP' => '8.8.8.8'] + $server, ['10.0.0.5'], 'HTTP_X_CLIENT_IP'));

        // When the chain cannot be read, a header that the proxy may only pass on is no help.
        foreach (['junk', '93.184.216.34:51234', ''] as $chain) {
            $this->assertSame('10.0.0.5', Ip::client(['REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $chain, 'HTTP_X_REAL_IP' => '8.8.8.8'], ['10.0.0.5']));
        }
    }

    private static function cloudflare(string $remote = '104.16.1.1'): Request
    {
        $request = self::request('POST', '/login', [], $remote);
        $request->server['HTTP_CF_CONNECTING_IP'] = self::VISITOR;

        return $request;
    }

    public function test_cloudflare_when_it_is_configured(): void
    {
        foreach ([[true, '104.16.1.1', self::VISITOR], [true, '8.8.8.8', '8.8.8.8'], [false, '104.16.1.1', '104.16.1.1'], [null, '104.16.1.1', '104.16.1.1']] as [$setting, $remote, $expected]) {
            $request = self::cloudflare($remote);
            $this->services(['cloudflare' => $setting])->visitors->identify($request);
            $this->assertSame($expected, $request->ip);
        }
    }

    public function test_cloudflare_is_recognized_by_the_domain_of_the_application(): void
    {
        $services = $this->services();
        $asked = [];
        $answer = ['93.184.216.1'];
        $visitors = new Visitors($services->config, $services->state, static function (string $host) use (&$asked, &$answer): ?array {
            $asked[] = $host;

            return $answer;
        });
        $visit = static function (string $remote = '104.16.1.1') use ($visitors, $services): string {
            $request = self::cloudflare($remote);
            $visitors->identify($request);
            $visitors->learn($request, self::stay());

            return $request->ip;
        };

        $this->assertSame('8.8.8.8', $visit('8.8.8.8'));
        $this->assertSame([], $asked);
        // Somebody else's Worker: the domain does not point to Cloudflare.
        $this->assertSame('104.16.1.1', $visit());
        $this->assertSame('104.16.1.1', $visit());
        $this->assertSame(['app.example'], $asked);

        foreach ([[['104.16.5.5', '93.184.216.1'], '104.16.1.1'], [['104.16.5.5', '104.16.6.6'], self::VISITOR], [null, self::VISITOR], [['93.184.216.1'], '104.16.1.1']] as [$answer, $expected]) {
            $services->state->set(['cloudflare_at' => time() - 3601]);
            $visit();
            $this->assertSame($expected, $visit());
        }

        $this->assertCount(5, $asked);
    }

    /** Visitor, Cloudflare, a proxy of one's own: the framework knows the proxy and takes Cloudflare for the visitor. */
    public function test_cloudflare_in_front_of_a_proxy(): void
    {
        $visit = static function (string $sender, string $header): Request {
            $request = self::request('POST', '/login', [], $sender);
            $request->server = ['REMOTE_ADDR' => '10.0.0.5', 'HTTP_CF_CONNECTING_IP' => $header];

            return $request;
        };
        $towerhound = $this->towerhound(['login' => ['max_attempts' => 2], 'cloudflare' => true]);
        $towerhound->loginFailed($visit('104.16.1.1', self::VISITOR), '/login');
        $towerhound->loginFailed($visit('104.16.1.1', self::VISITOR), '/login');
        $this->assertSame(429, $towerhound->check($visit('104.16.1.1', self::VISITOR))->status);
        $this->assertNull($towerhound->check($visit('104.16.1.1', '8.8.8.8')));
        // Whoever asks the proxy directly cannot pretend to be somebody else.
        $this->assertNull($towerhound->check($visit('8.8.4.4', self::VISITOR)));
        $towerhound->finish($visit('104.16.1.1', '8.8.8.8'), 200, self::stay());
        $this->assertSame('', $towerhound->services()->state->get()['proxy']);

        // Found out by itself, and looked up again although the address was replaced since.
        $services = $this->services();
        $services->state->set(['cloudflare' => true]);
        $visitors = new Visitors($services->config, $services->state, static function (): array {
            return ['93.184.216.1'];
        });
        $request = $visit('104.16.1.1', self::VISITOR);
        $visitors->identify($request);
        $this->assertSame(self::VISITOR, $request->ip);
        $visitors->learn($request, self::stay());
        $this->assertSame('104.16.1.1', $request->ip);

        // Not behind Cloudflare: somebody's Worker, and "status" says what it could be otherwise.
        $towerhound = $this->towerhound(['cloudflare' => false]);
        $towerhound->services()->state->set(['seen' => 0]);
        $towerhound->finish($visit('104.16.1.1', self::VISITOR), 200, self::stay());
        $this->assertSame('cloudflare', $towerhound->services()->state->get()['proxy']);
    }

    public function test_the_dns_is_asked_again_soon_when_it_did_not_answer(): void
    {
        $services = $this->services();
        $asked = 0;
        $visitors = new Visitors($services->config, $services->state, static function () use (&$asked): ?array {
            $asked++;

            return null;
        });
        $visitors->learn(self::cloudflare(), self::stay());
        $visitors->learn(self::cloudflare(), self::stay());
        $this->assertSame(1, $asked);
        $services->state->set(['cloudflare_at' => $services->state->get()['cloudflare_at'] - 301]);
        $visitors->learn(self::cloudflare(), self::stay());
        $this->assertSame(2, $asked);
    }

    public function test_a_header_from_a_worker_changes_nothing(): void
    {
        $towerhound = $this->towerhound(['login' => ['max_attempts' => 2], 'allow' => [self::VISITOR], 'cloudflare' => false]);
        $attack = self::cloudflare();
        $attack->query = ['q' => "1' UNION SELECT 1"];
        $this->assertNotNull($towerhound->check($attack)); // Not on the list of allowed addresses.

        for ($i = 0; $i < 2; $i++) {
            $towerhound->loginFailed(self::cloudflare(), '/login');
        }

        $this->assertSame(429, $towerhound->check(self::cloudflare())->status);
        $this->assertNull($towerhound->check(self::request('POST', '/login')));
        $towerhound->finish(self::cloudflare(), 200, self::stay());
        $this->assertSame('cloudflare', $towerhound->services()->state->get()['proxy']);
    }

    public function test_addresses_of_the_application(): void
    {
        $this->assertSame('https://app.example/shop', Address::clean('HTTPS://App.Example:443/shop/?a=1'));
        $this->assertSame('', Address::clean('ftp://app.example'));
        $this->assertTrue(Address::same('http://www.app.example', 'https://app.example/'));
        $this->assertFalse(Address::same('https://staging.app.example', 'https://app.example'));

        foreach (['http://localhost', 'http://127.0.0.1:8000', 'https://shop.test'] as $url) {
            $this->assertTrue(Address::isLocal($url), $url);
        }

        $this->assertFalse(Address::isLocal('https://app.example'));
    }
}
