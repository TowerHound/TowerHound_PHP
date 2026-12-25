<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** An answer that this package gives instead of the application. */
final class Reply
{
    /** @var int */
    public $status;

    /** @var array<string, string> */
    public $headers;

    /** @var string */
    public $body;

    /** @param array<string, string> $headers */
    private function __construct(int $status, array $headers, string $body)
    {
        $this->status = $status;
        $this->headers = $headers + ['Cache-Control' => 'no-store, private'];
        $this->body = $body;
    }

    /** Answer to a wake-up request. */
    public static function nothing(): self
    {
        return new self(204, [], '');
    }

    public static function attack(bool $json): self
    {
        return self::refusal(403, 'Request blocked', 'This request was blocked because it looks like an attack. If you believe this is a mistake, contact the owner of this site.', $json);
    }

    public static function tooLarge(bool $json): self
    {
        return self::refusal(413, 'Request too large', 'This request was refused because it holds more text than can be checked for attacks. If you believe this is a mistake, contact the owner of this site.', $json);
    }

    public static function blocked(bool $json): self
    {
        return self::refusal(403, 'Request blocked', 'Your address was blocked by the owner of this site. If you believe this is a mistake, contact them.', $json);
    }

    public static function locked(bool $json, int $seconds): self
    {
        $minutes = max(1, (int) ceil($seconds / 60));

        return self::refusal(429, 'Too many failed logins', 'Too many failed logins. Try again in '.($minutes === 1 ? 'a minute' : $minutes.' minutes').'.', $json, ['Retry-After' => (string) max(1, $seconds)]);
    }

    /** Sends it, for frameworks without a place to return it to. */
    public function send(): void
    {
        if (! headers_sent()) {
            http_response_code($this->status);

            foreach ($this->headers as $name => $value) {
                header($name.': '.$value);
            }
        }

        echo $this->body;
    }

    /** @param array<string, string> $headers */
    private static function refusal(int $status, string $title, string $text, bool $json, array $headers = []): self
    {
        if ($json) {
            return new self($status, $headers + ['Content-Type' => 'application/json'], (string) json_encode(['message' => $text]));
        }

        return new self($status, $headers + ['Content-Type' => 'text/html; charset=UTF-8'],
            '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            .'<meta name="robots" content="noindex"><title>'.$title.'</title></head>'
            .'<body style="font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:15vh auto;padding:0 1.5rem;color:#1d2433">'
            .'<h1 style="font-size:1.375rem;margin:0 0 .5rem">'.$title.'</h1><p style="margin:0">'.$text.'</p></body></html>');
    }
}
