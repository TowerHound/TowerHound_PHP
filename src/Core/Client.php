<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** Sends signed requests to TowerHound. */
final class Client
{
    private const SCHEME = 'TH-SITE-REQ-V1';

    /** Answers are a few kilobytes; anything much larger is not one. */
    private const MAX_ANSWER = 1048576;

    /** @var KeyPair */
    private $keys;

    /** @var string empty before the registration */
    private $siteId;

    /** @var int seconds */
    private $timeout;

    /** @var int difference between the clock of TowerHound and ours, once it complained about it */
    private $offset = 0;

    public function __construct(KeyPair $keys, string $siteId = '', int $timeout = 15)
    {
        $this->keys = $keys;
        $this->siteId = $siteId;
        $this->timeout = $timeout;
    }

    /**
     * A request that is refused because of the clock or a repeated number is sent once more.
     *
     * @param  string  $path  below the address of the API
     * @param  array<string, mixed>  $body
     */
    public function send(string $method, string $path, array $body = []): Answer
    {
        $json = $body === [] ? '' : (string) json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        $answer = $this->attempt($method, $path, $json);

        if ($answer->code === 'clock_skew' && is_int($answer->data['error']['server_time'] ?? null)) {
            $this->offset = $answer->data['error']['server_time'] - time();

            return $this->attempt($method, $path, $json);
        }

        return $answer->code === 'replayed_request' ? $this->attempt($method, $path, $json) : $answer;
    }

    /** @return array<string, string> */
    public function headers(string $method, string $target, string $json, string $timestamp, string $nonce): array
    {
        $digest = hash('sha256', $json);
        $text = implode("\n", [self::SCHEME, $method, $target, $this->siteId, $timestamp, $nonce, $digest]);

        return ($this->siteId === '' ? [] : ['X-TH-Site' => $this->siteId]) + [
            'X-TH-Timestamp' => $timestamp,
            'X-TH-Nonce' => $nonce,
            'X-TH-Content-SHA256' => $digest,
            'X-TH-Signature' => $this->keys->sign($text),
        ];
    }

    private function attempt(string $method, string $path, string $json): Answer
    {
        $target = parse_url(Package::API, PHP_URL_PATH).$path;
        $headers = ['Accept: application/json', 'Expect:'];

        foreach ($this->headers($method, $target, $json, (string) (time() + $this->offset), bin2hex(random_bytes(16))) as $name => $value) {
            $headers[] = $name.': '.$value;
        }

        if ($json !== '') {
            $headers[] = 'Content-Type: application/json';
        }

        $body = '';
        $wait = 0;
        $curl = curl_init(Package::API.$path);
        curl_setopt_array($curl, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_USERAGENT => 'TowerHound-PHP/'.Package::VERSION,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => min(5, $this->timeout),
            CURLOPT_TIMEOUT => $this->timeout,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (&$wait): int {
                if (preg_match('/^retry-after:\s*(\d{1,6})\s*$/i', $line, $found) === 1) {
                    $wait = (int) $found[1];
                }

                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($curl, string $part) use (&$body): int {
                $body .= $part;

                return strlen($body) > self::MAX_ANSWER ? 0 : strlen($part);
            },
        ]);

        if ($json !== '') {
            curl_setopt($curl, CURLOPT_POSTFIELDS, $json);
        }

        $complete = curl_exec($curl) !== false;
        $status = (int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        unset($curl);

        return $complete ? new Answer($status, json_decode($body, true), $wait) : new Answer(0, null);
    }
}
