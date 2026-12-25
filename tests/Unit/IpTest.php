<?php

declare(strict_types=1);

namespace TowerHound\Tests;

use TowerHound\Core\Address;
use TowerHound\Core\Blocks;
use TowerHound\Core\Ip;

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
        $this->assertSame('10.0.0.5', Ip::client(['REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => 'junk'], ['10.0.0.5']));
    }

    public function test_cloudflare(): void
    {
        $this->assertSame('93.184.216.34', Ip::behindCloudflare(['REMOTE_ADDR' => '104.16.1.1', 'HTTP_CF_CONNECTING_IP' => '93.184.216.34'], '104.16.1.1'));
        $this->assertSame('8.8.8.8', Ip::behindCloudflare(['REMOTE_ADDR' => '8.8.8.8', 'HTTP_CF_CONNECTING_IP' => '93.184.216.34'], '8.8.8.8'));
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
