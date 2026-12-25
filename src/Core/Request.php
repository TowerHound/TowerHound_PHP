<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** The parts of a request that this package looks at. */
final class Request
{
    /** Bytes of the largest JSON body that is looked at. */
    public const MAX_JSON = 1048576;

    /** @var string */
    public $method;

    /** @var string path and query as sent */
    public $uri;

    /** @var string address of the visitor, empty when it is not known */
    public $ip;

    /** @var string */
    public $agent = '';

    /** @var array<array-key, mixed> */
    public $query = [];

    /** @var array<array-key, mixed> form fields */
    public $form = [];

    /** @var array<array-key, mixed>|null */
    public $json;

    /** @var bool whether the client wants JSON */
    public $wantsJson = false;

    /** @var array<string, mixed> $_SERVER */
    public $server = [];

    /** @var bool set by TowerHound::check(): TowerHound asks the application to report */
    public $isWake = false;

    /** @var bool set by TowerHound::check() */
    public $isRefused = false;

    public function __construct(string $method, string $uri, string $ip)
    {
        $this->method = strtoupper($method);
        $this->uri = $uri;
        $this->ip = $ip;
    }

    /**
     * @param  array<string, mixed>  $server
     * @param  string  $ip  address of the visitor as the framework knows it
     */
    public static function fromGlobals(array $server, string $ip): self
    {
        $text = static function (string $key) use ($server): string {
            return isset($server[$key]) && is_string($server[$key]) ? $server[$key] : '';
        };
        $request = new self($text('REQUEST_METHOD'), $text('REQUEST_URI'), Ip::behindCloudflare($server, Ip::valid($ip)));
        $request->server = $server;
        $request->agent = $text('HTTP_USER_AGENT');
        $request->query = $_GET;
        $request->form = $_POST;
        $request->wantsJson = stripos($text('HTTP_ACCEPT'), 'json') !== false || strcasecmp($text('HTTP_X_REQUESTED_WITH'), 'XMLHttpRequest') === 0;
        $length = (int) $text('CONTENT_LENGTH');

        if (stripos($text('CONTENT_TYPE'), 'json') !== false && $length > 0 && $length <= self::MAX_JSON) {
            $request->json = self::decode((string) file_get_contents('php://input'));
        }

        return $request;
    }

    /** @return array<array-key, mixed>|null */
    public static function decode(string $json): ?array
    {
        $data = json_decode($json, true, 64);

        return is_array($data) ? $data : null;
    }

    /** Path without the query, as sent. */
    public function path(): string
    {
        return substr($this->uri, 0, strcspn($this->uri, '?#'));
    }

    /** Whether the request can carry a login. */
    public function isWrite(): bool
    {
        return ! in_array($this->method, ['GET', 'HEAD', 'OPTIONS'], true);
    }
}
