<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** The parts of a request that this package looks at. */
final class Request
{
    /** Bytes of the largest body that is taken in, apart from those that PHP reads itself. */
    private const MAX_BODY = 8388608;

    /** Levels of JSON, as many as json_decode() goes down in an application that does not say otherwise. */
    private const MAX_DEPTH = 512;

    private const FORM = 'application/x-www-form-urlencoded';

    /**
     * A control character that JSON cannot contain, neither in a string nor between two values: json_decode() fails at it. In a
     * compressed or encrypted file, every ninth byte is one. Those at the end do not count, because trim() removes them.
     */
    private const NOT_JSON = '/[\x00-\x08\x0B\x0C\x0E-\x1F][^\x00-\x20]/';

    /** @var string */
    public $method;

    /** @var string path and query as sent */
    public $uri;

    /** @var string address of the visitor, empty when it is not known. TowerHound looks behind Cloudflare, see Visitors */
    public $ip;

    /** @var string address that the framework worked out */
    public $sender;

    /** @var bool set by Visitors */
    public $isIdentified = false;

    /** @var string */
    public $agent = '';

    /** @var array<array-key, mixed> */
    public $query = [];

    /** @var array<array-key, mixed> form fields */
    public $form = [];

    /** @var array<array-key, mixed> */
    public $json = [];

    /** @var bool whether the body is too large or too deep to be looked at */
    public $isTooLarge = false;

    /** @var bool whether only the start of a large body was looked at, which is probably a file */
    public $isCut = false;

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
        $this->sender = $ip;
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
        $request = new self($text('REQUEST_METHOD'), $text('REQUEST_URI'), Ip::valid($ip));
        $request->server = $server;
        $request->agent = $text('HTTP_USER_AGENT');
        $request->query = $_GET;
        $request->form = $_POST;
        $request->wantsJson = stripos($text('HTTP_ACCEPT'), 'json') !== false || strcasecmp($text('HTTP_X_REQUESTED_WITH'), 'XMLHttpRequest') === 0;
        $body = fopen('php://input', 'rb');

        if ($body !== false) {
            $request->read($body, $text('CONTENT_TYPE'), true);
            fclose($body);
        }

        return $request;
    }

    /**
     * Takes in what PHP does not read itself: JSON, and forms sent with PUT or PATCH. What starts like JSON counts as that,
     * whatever its type says, because applications do not look at the type either.
     *
     * @param  resource  $body
     * @param  bool  $anyForm  whether the framework reads forms of any type too, as CodeIgniter does (getRawInput(), input_stream())
     */
    public function read($body, string $type, bool $anyForm = false): void
    {
        $text = '';
        $size = 0;

        do {
            $more = (string) fread($body, 8192);
            $size += strlen($more);
            $text = ltrim($text.$more, " \t\r\n");
        } while ($text === '' && $more !== '' && $size <= self::MAX_BODY);

        $isJson = $text !== '' && strpos('{["', $text[0]) !== false;
        $isForm = $this->form === [] && stripos($type, self::FORM) !== false;
        $isRaw = $this->form === [] && $anyForm && ! $isForm;

        if ($size <= self::MAX_BODY && ($text === '' || (! $isJson && ! $isForm && ! $isRaw))) {
            return; // Empty, a form that PHP has read, or a file.
        }

        $text .= stream_get_contents($body, self::MAX_BODY + 1);

        if (strlen($text) > self::MAX_BODY || $size > self::MAX_BODY) {
            // A file can start like JSON by chance. The type does not tell, because the client can write anything there.
            $isJson = $isJson && preg_match(self::NOT_JSON, $text) !== 1;

            if ($isJson || $isForm || $size > self::MAX_BODY) {
                $this->isTooLarge = true;

                return;
            }

            $this->isCut = $isRaw;
            $text = substr($text, 0, self::MAX_BODY);
        }

        if ($isJson) {
            $data = json_decode($text, true, self::MAX_DEPTH, JSON_INVALID_UTF8_SUBSTITUTE);
            $this->isTooLarge = json_last_error() === JSON_ERROR_DEPTH;
            $this->json = is_string($data) ? [$data] : (is_array($data) ? $data : []);
        }

        if ($isForm || $isRaw) {
            @parse_str($text, $fields); // It warns when there are more fields than PHP takes (max_input_vars).
            // In a file, chance makes fields as well. Those that an application asks for have a plain name.
            $this->form = $isForm ? $fields : array_filter($fields, static function ($name): bool {
                return preg_match('/^[\w-]{1,100}$/D', (string) $name) === 1;
            }, ARRAY_FILTER_USE_KEY);
        }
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
