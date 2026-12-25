<?php

declare(strict_types=1);

namespace TowerHound\Core;

/**
 * Records requests and sends them to TowerHound while somebody has the live traffic of this application open in the panel.
 *
 * Every answer of TowerHound says for how many seconds this goes on, so it ends by itself. The path of a request is recorded,
 * never its query, form fields, cookies, browser or referrer. What was sent is deleted here, and so is what did not get through.
 */
final class Traffic
{
    public const NAME = 'traffic';

    /** Seconds that an answer can ask for at most. It is not signed. */
    private const LONGEST = 120;

    /** Seconds between two deliveries. */
    private const EVERY = 5;

    private const MAX_ITEMS = 200;

    private const MAX_BYTES = 262144;

    private const MAX_PATH = 255;

    /** @var Config */
    private $config;

    /** @var Store */
    private $store;

    /** @var State */
    private $state;

    /** @var Connection */
    private $connection;

    public function __construct(Config $config, Store $store, State $state, Connection $connection)
    {
        $this->config = $config;
        $this->store = $store;
        $this->state = $state;
        $this->connection = $connection;
    }

    /**
     * Starts, goes on or stops, as an answer of TowerHound says.
     *
     * @param  mixed  $seconds
     */
    public function watch($seconds): void
    {
        $seconds = is_int($seconds) && $this->config->liveTraffic ? max(0, min(self::LONGEST, $seconds)) : 0;

        if ($seconds === 0) {
            $this->state->set(['live' => 0]);
            $this->store->delete(self::NAME);
        } else {
            $this->state->set(['live' => time() + $seconds]);
        }
    }

    public function record(Request $request, int $status): void
    {
        $this->store->append(self::NAME, [
            'id' => (int) (microtime(true) * 1000000),
            'at' => time(),
            'ip' => $request->ip === '' ? null : $request->ip,
            'method' => $request->method,
            'path' => self::path($request->uri),
            'status' => $status,
            'blocked' => $request->isRefused,
        ], self::MAX_BYTES);
    }

    /** Sends what was recorded. One process at a time does this; the others leave theirs to it. */
    public function send(): void
    {
        $lock = $this->store->lock('traffic-send');

        if ($lock === null) {
            return;
        }

        try {
            $last = $this->store->read('traffic-sent')['at'] ?? 0;
            sleep(max(0, min(self::EVERY, $last + self::EVERY - time())));

            $connection = $this->connection->get();
            $client = $this->config->liveTraffic && $this->connection->wait() === 0 && $this->connection->isHome($connection['site_id']) ? $this->connection->client(5) : null;
            $requests = array_slice($this->store->takeLines(self::NAME), -self::MAX_ITEMS);

            if ($client === null || $requests === []) {
                return;
            }

            $this->store->update('traffic-sent', static function (): array {
                return ['at' => time()];
            });
            $answer = $client->send('POST', '/traffic', [
                'v' => 1,
                'site' => ['url' => $this->connection->address()],
                'now' => time(),
                'requests' => $requests,
            ]);
            // After an error it stops. The next report starts it again if somebody is still watching.
            $this->watch($answer->worked() ? $answer->data['live_traffic'] ?? 0 : 0);
        } finally {
            $lock->release();
        }
    }

    /**
     * Path of a request without query and fragment. Parts that look like an ID, a secret or an email address are replaced, so
     * that links with a token in their path do not end up in a list.
     */
    public static function path(string $uri): string
    {
        $path = (string) preg_replace('#^https?://[^/]*#i', '', substr($uri, 0, strcspn($uri, '?#')));

        if ($path === '' || $path[0] !== '/') {
            $path = '/'.$path;
        }

        $path = (string) preg_replace_callback('/[^\x21-\x7E]|["<>\\\\^`{}]/', static function (array $found): string {
            return rawurlencode($found[0]);
        }, substr($path, 0, 4000));

        return substr(implode('/', array_map([self::class, 'mask'], explode('/', $path))), 0, self::MAX_PATH);
    }

    private static function mask(string $part): string
    {
        if (strlen($part) >= 6 && preg_match('/@|%40/', $part) === 1) {
            return '{email}';
        }

        // A signed token has three parts with dots in between; a colon separates a name from its key (/bot<id>:<token>/).
        if (preg_match('/^eyJ[\w-]*\.|:|%3A/i', $part) === 1) {
            return '{token}';
        }

        // A file extension stays: /files/<token>.pdf becomes /files/{token}.pdf.
        $dot = strrpos($part, '.');
        $dot = $dot > 0 && strlen($part) - $dot <= 6 ? $dot : strlen($part);
        $name = substr($part, 0, $dot);
        $end = (string) substr($part, $dot);

        if (preg_match('/^(\d{6,}|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})$/i', $name) === 1) {
            return '{id}'.$end;
        }

        // Long random text mixes digits with both cases and, unlike a slug, has hardly any separators. Slugs in other
        // alphabets are sent percent-encoded, which looks random as well until it is decoded.
        $text = rawurldecode($name);
        $random = (preg_match('/^(?=.*\d)(?=.*[A-Z])(?=.*[a-z])[A-Za-z0-9_=+-]{20,}$/', $text) === 1 && 8 * preg_match_all('/[_-]/', $text) <= strlen($text))
            // A short code has digits in more than one place. "iPhone15Pro" does not.
            || (preg_match('/^(?=.*[A-Z])(?=.*[a-z])[A-Za-z0-9]{8,}$/', $text) === 1 && preg_match_all('/\d+/', $text) >= 2)
            // With a single case it is told from a long word by digits in more than one place.
            || (preg_match('/^[a-z0-9]{20,}$/i', $text) === 1 && preg_match_all('/\d+/', $text) >= 2)
            || preg_match('/^[0-9a-f]{16,}$/i', $name) === 1;

        return $random ? '{token}'.$end : $part;
    }
}
