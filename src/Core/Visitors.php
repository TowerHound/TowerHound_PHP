<?php

declare(strict_types=1);

namespace TowerHound\Core;

/**
 * Finds the visitor behind Cloudflare.
 *
 * A request from an address of Cloudflare is no proof: anybody can have one sent from there to any server, with any
 * CF-Connecting-IP header (Workers). The header counts only when this application is behind Cloudflare. That is a setting,
 * or it is seen from the DNS records of the application.
 */
final class Visitors
{
    /** Seconds between two looks at the DNS records. */
    private const EVERY = 3600;

    /** The same when there was no answer. */
    private const AGAIN = 300;

    /** @var Config */
    private $config;

    /** @var State */
    private $state;

    /** @var callable(string): (string[]|null) */
    private $resolve;

    /** @param (callable(string): (string[]|null))|null $resolve IPv4 addresses of a host, null when that did not work */
    public function __construct(Config $config, State $state, ?callable $resolve = null)
    {
        $this->config = $config;
        $this->state = $state;
        $this->resolve = $resolve ?? [self::class, 'resolve'];
    }

    public function identify(Request $request): void
    {
        if ($request->isIdentified) {
            return;
        }

        $request->isIdentified = true;

        if (self::isFromCloudflare($request) && ($this->config->cloudflare ?? $this->state->get()['cloudflare'])) {
            $request->ip = Ip::valid(trim((string) $request->server['HTTP_CF_CONNECTING_IP'])) ?: $request->sender;
        }
    }

    /**
     * Looks the DNS records up when a request came from Cloudflare and nothing in the configuration says what that means.
     *
     * @param  callable(): bool  $letGo  see TowerHound::finish()
     */
    public function learn(Request $request, callable $letGo): void
    {
        if ($this->config->cloudflare !== null || ! self::isFromCloudflare($request)) {
            return;
        }

        $host = (string) parse_url($this->config->url, PHP_URL_HOST);

        if ($host === '' || abs(time() - $this->state->get()['cloudflare_at']) < self::EVERY) {
            return;
        }

        $this->state->set(['cloudflare_at' => time()]); // First, so that others do not do the same.
        $letGo();
        $addresses = ($this->resolve)($host);

        if ($addresses === null) {
            $this->state->set(['cloudflare_at' => time() - self::EVERY + self::AGAIN]); // What was known still holds.

            return;
        }

        $this->state->set(['cloudflare' => $addresses !== [] && array_filter($addresses, static function (string $ip): bool {
            return ! Ip::in($ip, Ip::CLOUDFLARE);
        }) === []]);
        $request->ip = $request->sender;
        $request->isIdentified = false;
        $this->identify($request);
    }

    /**
     * Whether Cloudflare is what the framework takes for the visitor. That is not always REMOTE_ADDR: with a proxy of one's
     * own behind Cloudflare it is the address that this proxy was asked from.
     */
    public static function isFromCloudflare(Request $request): bool
    {
        return isset($request->server['HTTP_CF_CONNECTING_IP']) && Ip::in($request->sender, Ip::CLOUDFLARE);
    }

    /**
     * Asks the DNS, not the hosts file, in which a server often has its own domains with a local address.
     *
     * @return string[]|null
     */
    private static function resolve(string $host): ?array
    {
        $records = function_exists('dns_get_record') ? @dns_get_record($host.'.', DNS_A) : false;

        return $records === false || $records === [] ? null : array_column($records, 'ip');
    }
}
