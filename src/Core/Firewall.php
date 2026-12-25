<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** Compares the content of a request with the rules. */
final class Firewall
{
    /**
     * How much of a request is looked at: bytes of text, not counting files that are encoded in it, and values that are more
     * than a plain word or number. The rules take less than 0.1 s for the first and 0.5 s for the second. More is refused, or
     * only logged, like an attack: it would be the way around the firewall.
     */
    private const MAX_BYTES = 2097152;

    private const MAX_VALUES = 50000;

    private const TOO_MUCH = ['id' => Rules::LIMIT, 'category' => Rules::LIMIT, 'excerpt' => 'More than the firewall looks at'];

    /** Bytes of the name of a field that are logged. */
    private const MAX_LOCATION = 100;

    /** @var Config */
    private $config;

    /** @var int */
    private $bytes = 0;

    /** @var int */
    private $values = 0;

    /** @var array<string, string>|null first match that is only logged */
    private $logged;

    public function __construct(Config $config)
    {
        $this->config = $config;
    }

    /**
     * What matched first. A match that is refused goes before one that is only logged.
     *
     * @return array{id: string, category: string, excerpt: string, location: string, refuse: bool}|null
     */
    public function inspect(Request $request): ?array
    {
        if ($this->config->firewall === Config::OFF || $this->isExcepted($request->path())) {
            return null;
        }

        $this->bytes = 0;
        $this->values = 0;
        $this->logged = null;
        $hit = $this->find($request);

        if ($hit !== null) {
            return $hit + ['refuse' => $this->config->firewall === Config::BLOCK];
        }

        if ($this->logged === null && $request->isCut) {
            $this->logged = self::at('body', self::TOO_MUCH);
        }

        return $this->logged === null ? null : $this->logged + ['refuse' => false];
    }

    /** @return array<string, string>|null */
    private function find(Request $request): ?array
    {
        $rules = Rules::parameters();

        return self::at('user-agent', Rules::find($request->agent, Rules::agents()))
            ?? self::at('path', Rules::find($request->path(), Rules::paths()))
            ?? $this->walk($request->query, 'query', $rules, true)
            ?? $this->walk($request->form, 'form', $rules, $this->config->blockHtml)
            ?? $this->walk($request->json, 'json', $rules, $this->config->blockHtml)
            ?? ($request->isTooLarge ? self::at('json', self::TOO_MUCH) : null);
    }

    /**
     * @param  array<array-key, mixed>  $data
     * @param  array<int, array{string, string, string}>  $rules
     * @param  bool  $html  whether HTML with scripts is refused here. Editors send it for good reasons, and the views of
     *                      the frameworks escape what they show, so in forms it is only logged unless configured.
     * @return array<string, string>|null
     */
    private function walk(array $data, string $location, array $rules, bool $html): ?array
    {
        foreach ($data as $key => $value) {
            $at = $location;
            $hit = null;
            $isSecret = false;

            if (is_string($key)) {
                $at = substr($location.':'.substr($key, 0, self::MAX_LOCATION), 0, self::MAX_LOCATION);
                $hit = $this->judge(self::at($at, $this->match($key, $rules)), $html);
                $isSecret = self::isSecret(substr($key, 0, self::MAX_LOCATION));
            }

            if ($hit === null && ! $isSecret) {
                if (is_array($value)) {
                    $hit = $this->walk($value, $at, $rules, $html);
                } elseif (is_string($value)) {
                    $hit = $this->judge(self::at($at, $this->match($value, $rules)), $html);
                }
            }

            if ($hit !== null) {
                return $hit;
            }
        }

        return null;
    }

    /**
     * @param  array<int, array{string, string, string}>  $rules
     * @return array{id: string, category: string, excerpt: string}|null
     */
    private function match(string $value, array $rules): ?array
    {
        $text = Rules::reduce($value);
        $this->bytes += $text === '' ? strlen($value) >> 4 : strlen($text);
        $this->values += $text === '' ? 0 : 1;

        if ($this->bytes > self::MAX_BYTES || $this->values > self::MAX_VALUES) {
            return self::TOO_MUCH;
        }

        return Rules::findCode($value) ?? ($text === '' ? null : Rules::find($text, $rules));
    }

    /**
     * Sets a match aside that is only logged.
     *
     * @param  array<string, string>|null  $hit
     * @return array<string, string>|null
     */
    private function judge(?array $hit, bool $html): ?array
    {
        if ($hit === null || $html || $hit['category'] !== Rules::XSS) {
            return $hit;
        }

        $this->logged = $this->logged ?? $hit;

        return null;
    }

    /**
     * @param  array<string, string>|null  $hit
     * @return array<string, string>|null
     */
    private static function at(string $location, ?array $hit): ?array
    {
        return $hit === null ? null : $hit + ['location' => $location];
    }

    /** A password may hold any character. It is neither looked at nor logged. Words that only contain "pass" are not one. */
    private static function isSecret(string $key): bool
    {
        // newPass -> new_Pass
        $words = (string) preg_replace('/(?<=[a-z0-9])(?=[A-Z])/', '_', $key);

        return preg_match('/passw(?:or)?[dt]|passphrase|passcode|(?:^|[^a-z])(?:user|login|new|old|re)?(?:pass|pwd|secret|token)(?:$|[^a-z])|(?:csrf|xsrf|access|refresh|auth|api|client)(?:token|secret)$/i', $words) === 1;
    }

    private function isExcepted(string $path): bool
    {
        $path = trim(rawurldecode($path), '/');

        if (strpos($path, '..') !== false) {
            return false;
        }

        foreach ($this->config->except as $pattern) {
            if (preg_match('#^'.str_replace('\*', '.*', preg_quote(trim($pattern, '/'), '#')).'$#Ds', $path) === 1) {
                return true;
            }
        }

        return false;
    }
}
