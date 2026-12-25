<?php

declare(strict_types=1);

namespace TowerHound\Core;

/**
 * What the connectors call. Every public method keeps its problems to itself (see Boundary), so the application never
 * notices when this package does not work.
 */
final class TowerHound
{
    public const WAKE = 'towerhound-wake';

    /** Seconds between two looks at how requests arrive; more often while something is wrong with it. */
    private const LOOK_EVERY = 3600;

    private const LOOK_AGAIN = 300;

    /** @var callable(): Config */
    private $configure;

    /** @var Services|null */
    private $services;

    /** @param callable(): Config $configure called when it is needed, so that a mistake in the configuration does not stop the application */
    public function __construct(callable $configure)
    {
        $this->configure = $configure;
    }

    /** What to answer instead of the application. Null lets the request through, also when this package has a problem. */
    public function check(Request $request): ?Reply
    {
        return Boundary::run(function () use ($request): ?Reply {
            $services = $this->services();

            if (! $services->config->enabled) {
                return null;
            }

            if ($request->method === 'POST' && isset($request->query[self::WAKE])) {
                $request->isWake = true;

                return Reply::nothing();
            }

            $services->visitors->identify($request);
            $reply = $this->judge($services, $request);
            $request->isRefused = $reply !== null;

            return $reply;
        });
    }

    /**
     * After the answer was given.
     *
     * @param  callable(): bool  $letGo  makes sure that the visitor has the answer and is no longer waiting for this process,
     *                                   returns whether that worked. Only called when there is something to do that takes time.
     */
    public function finish(Request $request, int $status, callable $letGo): void
    {
        Boundary::run(function () use ($request, $status, $letGo): void {
            $services = $this->services();

            if (! $services->config->enabled) {
                return;
            }

            if ($request->isWake) {
                $letGo();
                $services->sync->wake();

                return;
            }

            $services->visitors->identify($request);
            $services->visitors->learn($request, $letGo);
            $state = $services->state->get();
            $this->look($services, $state, $request);

            if ($state['live'] > time()) {
                $services->traffic->record($request, $status);

                if ($letGo()) {
                    $services->traffic->send();
                }
            } elseif ($state['live'] > 0) {
                $services->traffic->watch(0); // Nobody looks any more: what was not sent is deleted.
            }

            if ($state['next'] > 0 && $state['next'] <= time() && $letGo()) {
                $services->sync->run();
            }
        });
    }

    /** Notes a failed login. $path is empty when other things are sent to the same address as well. */
    public function loginFailed(Request $request, string $path): void
    {
        Boundary::run(function () use ($request, $path): void {
            $services = $this->services();

            if (! $services->config->enabled) {
                return;
            }

            $services->visitors->identify($request);
            $count = $services->logins->failed($request->ip, $path, $request->isWrite());

            if ($count > 0) {
                $services->events->add('login.lockout', $request->ip, $request, 'login', $count.' failed logins', false);
            }
        });
    }

    /** What to answer to a login of a visitor who failed too often. Null when the login can go on. */
    public function checkLogin(Request $request): ?Reply
    {
        return Boundary::run(function () use ($request): ?Reply {
            $services = $this->services();

            if (! $services->config->enabled) {
                return null;
            }

            $services->visitors->identify($request);

            return $this->lockout($services, $services->state->get(), $request);
        });
    }

    /** For the command line, which shows problems instead of hiding them. */
    public function services(): Services
    {
        if ($this->services === null) {
            $this->services = new Services(($this->configure)());
        }

        return $this->services;
    }

    private function judge(Services $services, Request $request): ?Reply
    {
        $state = $services->state->get();

        if ($services->blocks->isAllowed($state, $request->ip)) {
            return null;
        }

        $block = Blocks::find($state, $request->ip);

        if ($block !== '') {
            $this->log($services, 'ip.blocked', $request, 'address', $block, true);

            return Reply::blocked($request->wantsJson);
        }

        if (LoginGuard::covers($state, $request->ip, $request->path(), $request->isWrite())) {
            $reply = $this->lockout($services, $state, $request);

            if ($reply !== null) {
                return $reply;
            }
        }

        $hit = $services->firewall->inspect($request);

        if ($hit === null) {
            return null;
        }

        $this->log($services, $hit['id'], $request, $hit['location'], $hit['excerpt'], $hit['refuse']);

        if (! $hit['refuse']) {
            return null;
        }

        return $hit['id'] === Rules::LIMIT ? Reply::tooLarge($request->wantsJson) : Reply::attack($request->wantsJson);
    }

    /** @param array<string, mixed> $state */
    private function lockout(Services $services, array $state, Request $request): ?Reply
    {
        $seconds = $services->config->loginGuard && ! $services->blocks->isAllowed($state, $request->ip) ? LoginGuard::lockedFor($state, $request->ip) : 0;

        if ($seconds === 0) {
            return null;
        }

        $this->log($services, 'login.locked', $request, 'login', '', true);

        return Reply::locked($request->wantsJson, $seconds);
    }

    /** A log that cannot be written does not let an attack through. */
    private function log(Services $services, string $rule, Request $request, string $location, string $detail, bool $refused): void
    {
        Boundary::run(static function () use ($services, $rule, $request, $location, $detail, $refused): void {
            $services->events->add($rule, $request->ip, $request, $location, $detail, $refused);
        });
    }

    /**
     * Notes now and then that requests arrive and how: what the command line shows, which does not see any.
     *
     * @param  array<string, mixed>  $state
     */
    private function look(Services $services, array $state, Request $request): void
    {
        if (abs(time() - $state['seen']) < ($state['proxy'] === '' ? self::LOOK_EVERY : self::LOOK_AGAIN)) {
            return;
        }

        $own = Ip::valid($request->server['SERVER_ADDR'] ?? '');
        $services->state->set([
            'seen' => time(),
            'proxy' => self::addressProblem($request),
            'own' => $own === '' ? $state['own'] : array_slice(array_values(array_unique(array_merge([$own], $state['own']))), 0, 4),
        ]);
    }

    /** What is wrong with the address of the visitor: private, or that of Cloudflare or another proxy. Empty when all is well. */
    private static function addressProblem(Request $request): string
    {
        if (! Ip::isPublic($request->ip)) {
            return 'private';
        }

        // A visitor can have an address of Cloudflare as well (WARP). Then its header says the same.
        if (Visitors::isFromCloudflare($request) && $request->ip === $request->sender && $request->ip !== Ip::valid(trim((string) $request->server['HTTP_CF_CONNECTING_IP']))) {
            return 'cloudflare';
        }

        foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR'] as $header) {
            $visitor = Ip::valid(trim(explode(',', (string) ($request->server[$header] ?? ''))[0]));

            if ($visitor !== '' && $visitor !== $request->ip && Ip::isPublic($visitor) && $request->ip === Ip::valid($request->server['REMOTE_ADDR'] ?? '')) {
                return 'proxy';
            }
        }

        return '';
    }
}
