<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** Compares the content of a request with the rules. */
final class Firewall
{
    private const MAX_VALUES = 1000;

    private const MAX_DEPTH = 8;

    /** @var Config */
    private $config;

    /** @var int */
    private $seen = 0;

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

        $this->seen = 0;
        $this->logged = null;
        $hit = $this->find($request);

        if ($hit !== null) {
            return $hit + ['refuse' => $this->config->firewall === Config::BLOCK];
        }

        return $this->logged === null ? null : $this->logged + ['refuse' => false];
    }

    /** @return array<string, string>|null */
    private function find(Request $request): ?array
    {
        $rules = Rules::parameters();

        return self::at('user-agent', Rules::match($request->agent, Rules::agents()))
            ?? self::at('path', Rules::match($request->path(), Rules::paths()))
            ?? $this->walk($request->query, 'query', $rules, 0, true)
            ?? $this->walk($request->form, 'form', $rules, 0, $this->config->blockHtml)
            ?? ($request->json === null ? null : $this->walk($request->json, 'json', $rules, 0, $this->config->blockHtml));
    }

    /**
     * @param  array<array-key, mixed>  $data
     * @param  array<int, array{string, string, string}>  $rules
     * @param  bool  $html  whether HTML with scripts is refused here. Editors send it for good reasons, and the views of
     *                      the frameworks escape what they show, so in forms it is only logged unless configured.
     * @return array<string, string>|null
     */
    private function walk(array $data, string $location, array $rules, int $depth, bool $html): ?array
    {
        if ($depth > self::MAX_DEPTH) {
            return null;
        }

        foreach ($data as $key => $value) {
            if (++$this->seen > self::MAX_VALUES) {
                return null;
            }

            $key = (string) $key;
            $at = $location.':'.$key;
            $hit = $this->judge(self::at($at, Rules::match($key, $rules)), $html);

            if ($hit === null && ! self::isSecret($key)) {
                if (is_array($value)) {
                    $hit = $this->walk($value, $at, $rules, $depth + 1, $html);
                } elseif (is_string($value)) {
                    $hit = $this->judge(self::at($at, Rules::match($value, $rules)), $html);
                }
            }

            if ($hit !== null) {
                return $hit;
            }
        }

        return null;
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

    /** A password may hold any character. It is neither looked at nor logged. */
    private static function isSecret(string $key): bool
    {
        return preg_match('/^pwd$|pass|secret|token/i', $key) === 1;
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
