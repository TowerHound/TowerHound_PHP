<?php

declare(strict_types=1);

namespace TowerHound\Tests;

use TowerHound\Core\Blocks;
use TowerHound\Core\LoginGuard;
use TowerHound\Core\Reply;
use TowerHound\Core\TowerHound;

final class ProtectionTest extends TestCase
{
    public function test_a_blocked_address_gets_nothing_until_the_block_ends(): void
    {
        $towerhound = $this->towerhound();
        $services = $towerhound->services();
        $this->assertNull($towerhound->check(self::request()));

        $this->assertSame('', $services->blocks->add('93.184.216.0/24', 3600));
        $this->assertSame(403, $towerhound->check(self::request())->status);
        $this->assertNull($towerhound->check(self::request('GET', '/', [], '93.184.217.1')));

        $services->state->set(['blocks' => ['93.184.216.0/24' => [time() - 100, time() - 1]]]);
        $this->assertNull($towerhound->check(self::request()));

        $services->blocks->add(self::VISITOR, 0);
        $this->assertNotNull($towerhound->check(self::request()));
        $services->blocks->remove(self::VISITOR);
        $this->assertNull($towerhound->check(self::request()));
    }

    public function test_allowed_addresses_and_the_server_itself_are_never_blocked(): void
    {
        $services = $this->services(['allow' => ['93.184.216.34']]);
        $this->assertSame('block_allowed', $services->blocks->add('93.184.216.0/24', 0));
        $services->state->set(['own' => ['93.184.216.1']]);
        $this->assertSame('block_server', $services->blocks->add('93.184.216.1', 0));
        $this->assertSame('block_invalid', $services->blocks->add('10.0.0.1', 0));

        $towerhound = $this->towerhound();
        $towerhound->services()->blocks->add('8.8.8.8', 0);
        $this->assertSame('', $towerhound->services()->blocks->allow('8.8.8.8'));
        $this->assertNull($towerhound->check(self::request('GET', '/?q=%3Cscript%3E', [], '8.8.8.8')));
        $this->assertTrue($towerhound->services()->blocks->disallow('8.8.8.8'));
        $this->assertNotNull($towerhound->check(self::request('GET', '/?q=%3Cscript%3E', [], '8.8.8.8')));
    }

    public function test_attacks_are_refused_and_logged_once_a_minute(): void
    {
        $towerhound = $this->towerhound();
        $attack = self::request('GET', '/search/aB3dE5fG7hI9jK1lM3nO5?q=1%27%20UNION%20SELECT%201');
        $reply = $towerhound->check($attack);
        $this->assertSame(403, $reply->status);
        $this->assertTrue($attack->isRefused);
        $this->assertStringContainsString('no-store', $reply->headers['Cache-Control']);
        $towerhound->check(self::request('GET', '/?q=1%27%20UNION%20SELECT%201'));

        $events = $towerhound->services()->events->latest(10);
        $this->assertCount(1, $events);
        $this->assertSame(['sqli.union_select', '/search/{token}', 'query:q', true], [$events[0]['rule'], $events[0]['path'], $events[0]['location'], $events[0]['refused']]);

        $attack->wantsJson = true;
        $this->assertSame('application/json', $towerhound->check($attack)->headers['Content-Type']);
    }

    public function test_too_many_failed_logins_lock_the_address_out(): void
    {
        $towerhound = $this->towerhound(['login' => ['max_attempts' => 3]]);
        $login = self::request('POST', '/login?next=/');

        for ($i = 0; $i < 2; $i++) {
            $towerhound->loginFailed($login, $login->path());
        }

        $this->assertNull($towerhound->check($login));
        $towerhound->loginFailed($login, $login->path());

        $reply = $towerhound->check(self::request('POST', '/Login/'));
        $this->assertSame(429, $reply->status);
        $this->assertGreaterThan(1700, (int) $reply->headers['Retry-After']);
        // Everything else goes on, also for the locked visitor.
        $this->assertNull($towerhound->check(self::request('GET', '/login')));
        $this->assertNull($towerhound->check(self::request('POST', '/cart')));
        $this->assertNull($towerhound->check(self::request('POST', '/login', [], '8.8.8.8')));
        $this->assertNotNull($towerhound->checkLogin(self::request('POST', '/cart')));
        $this->assertSame([3, 1], $towerhound->services()->logins->lastDay());


        $towerhound->services()->logins->unlock(self::VISITOR);
        $this->assertNull($towerhound->check($login));
        // What led to the lockout does not count again.
        $towerhound->loginFailed($login, $login->path());
        $this->assertNull($towerhound->check($login));
    }

    public function test_another_way_to_the_login_works_once(): void
    {
        foreach (['/index.php/login', '/test/login/1', '/test//login', '/x/../login', '/./login'] as $path) {
            $towerhound = $this->towerhound(['login' => ['max_attempts' => 2]]);
            $towerhound->services()->logins->unlock(self::VISITOR);
            $login = self::request('POST', '/login');
            $towerhound->loginFailed($login, '/login');
            $towerhound->loginFailed($login, '/login');
            $other = self::request('POST', $path);
            $this->assertNotNull($towerhound->checkLogin($other));
            $this->assertNull($towerhound->check($other));
            $towerhound->loginFailed($other, $other->path());
            $this->assertSame(429, $towerhound->check(self::request('POST', '/login/2'))->status, $path);
            $this->assertSame(429, $towerhound->check(self::request('PUT', '/anything'))->status);
            $this->assertNull($towerhound->check(self::request('GET', '/')));
            $this->assertNull($towerhound->check(self::request('POST', '/login/2', [], '8.8.8.8')));
        }
    }

    public function test_a_login_that_takes_get_as_well(): void
    {
        $towerhound = $this->towerhound(['login' => ['max_attempts' => 2]]);
        $towerhound->loginFailed(self::request('GET', '/login?p=1'), '/login');
        $towerhound->loginFailed(self::request('GET', '/login?p=2'), '/login');
        $this->assertNotNull($towerhound->check(self::request('GET', '/login')));
        $this->assertNull($towerhound->check(self::request('GET', '/')));
        $this->assertNull($towerhound->check(self::request('POST', '/login')));
        $towerhound->loginFailed(self::request('GET', '/login/2'), '/login/2');
        $this->assertNotNull($towerhound->check(self::request('GET', '/login/3')));
    }

    public function test_the_list_of_lockouts_stays_small(): void
    {
        $services = $this->services(['login' => ['max_attempts' => 20]]);

        for ($i = 0; $i < 20; $i++) {
            $services->logins->failed(self::VISITOR, '/login/'.$i.str_repeat('x', 8000));
        }

        // From as many addresses as this, it is not about one of them.
        $this->assertTrue(LoginGuard::covers($services->state->get(), self::VISITOR, '/other', true));
        $this->assertFalse(LoginGuard::covers($services->state->get(), self::VISITOR, '/other', false));

        $locks = [];

        for ($i = 0; $i < 1000; $i++) {
            $locks[long2ip(ip2long('93.0.0.0') + $i)] = [time() + 100 + $i, 5, ['w0123456789ab'], 0];
        }

        $services->state->set(['locks' => $locks]);

        for ($i = 0; $i < 20; $i++) {
            $services->logins->failed('8.8.8.8', '/login');
        }

        $left = $services->state->get()['locks'];
        $this->assertCount(1000, $left);
        $this->assertArrayHasKey('8.8.8.8', $left);
        $this->assertArrayNotHasKey('93.0.0.0', $left);
        $this->assertLessThan(100000, filesize($this->dir.'/state.php'));
        $this->assertLessThan(5000, filesize($this->dir.'/logins.php'));
    }

    public function test_an_ipv6_visitor_cannot_change_the_address_to_go_on(): void
    {
        $towerhound = $this->towerhound(['login' => ['max_attempts' => 2]]);

        foreach (['2a01:4f8:1:2::1', '2a01:4f8:1:2::2'] as $ip) {
            $towerhound->loginFailed(self::request('POST', '/login', [], $ip), '/login');
        }

        $this->assertNotNull($towerhound->check(self::request('POST', '/login', [], '2a01:4f8:1:2:ffff::3')));
        $this->assertNull($towerhound->check(self::request('POST', '/login', [], '2a01:4f8:1:3::1')));
    }

    public function test_a_proxy_nobody_told_us_about_does_not_lock_everybody_out(): void
    {
        $towerhound = $this->towerhound(['login' => ['max_attempts' => 2]]);

        for ($i = 0; $i < 5; $i++) {
            $towerhound->loginFailed(self::request('POST', '/login', [], '10.0.0.5'), '/login');
        }

        $this->assertNull($towerhound->check(self::request('POST', '/login', [], '10.0.0.5')));
        $request = self::request('GET', '/', [], '10.0.0.5');
        $towerhound->finish($request, 200, self::stay());
        $this->assertSame('private', $towerhound->services()->state->get()['proxy']);
    }

    public function test_a_flood_of_visitors_does_not_fill_the_disk(): void
    {
        $services = $this->services(['login' => ['max_attempts' => 100]]);
        $many = [];

        for ($i = 0; $i < 2100; $i++) {
            $many[long2ip(ip2long('93.0.0.0') + $i)] = [[time() - 5000 + $i, '/login']];
        }

        $services->store->update('logins', static function () use ($many): array {
            return $many;
        });
        $services->logins->failed(self::VISITOR, '/login');
        $left = $services->store->read('logins');
        $this->assertCount(2000, $left);
        $this->assertArrayHasKey(self::VISITOR, $left);
        $this->assertArrayNotHasKey('93.0.0.0', $left);

        $services->state->set(['blocks' => array_fill_keys(array_map('long2ip', range(ip2long('93.0.0.0'), ip2long('93.0.0.0') + Blocks::MAX - 1)), [time(), 0])]);
        $this->assertSame('block_full', $services->blocks->add(self::VISITOR, 0));
    }

    public function test_the_wake_up_request_says_nothing_and_does_nothing_without_a_connection(): void
    {
        $towerhound = $this->towerhound();
        $wake = self::request('POST', '/?'.TowerHound::WAKE.'=1');
        $reply = $towerhound->check($wake);
        $this->assertInstanceOf(Reply::class, $reply);
        $this->assertSame([204, ''], [$reply->status, $reply->body]);
        $towerhound->finish($wake, 204, self::stay());
        $this->assertSame([], glob($this->dir.'/*'));
        $this->assertNull($towerhound->check(self::request('GET', '/?'.TowerHound::WAKE.'=1')));
    }

    public function test_switched_off_means_off(): void
    {
        $this->towerhound()->services()->blocks->add(self::VISITOR, 0);
        $towerhound = $this->towerhound(['enabled' => false]);
        $this->assertNull($towerhound->check(self::request('GET', '/?q=%3Cscript%3E')));
        $towerhound->loginFailed(self::request('POST', '/login'), '/login');
        $this->assertNull($towerhound->checkLogin(self::request('POST', '/login')));
        $this->assertSame([0, 0], $towerhound->services()->logins->lastDay());
    }
}
