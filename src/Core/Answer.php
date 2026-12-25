<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** What TowerHound answered to a request. */
final class Answer
{
    public const UNREACHABLE = 'unreachable';

    /** @var int HTTP status, 0 without an answer */
    public $status;

    /** @var array<string, mixed> */
    public $data;

    /** @var string error code, empty when it worked */
    public $code;

    /** @var int seconds to wait before the next request, 0 when nothing was said */
    public $wait;

    /** @param mixed $data decoded body */
    public function __construct(int $status, $data, int $wait = 0)
    {
        $worked = $status >= 200 && $status < 300 && is_array($data);
        $code = is_array($data) && isset($data['error']['code']) && is_string($data['error']['code']) ? $data['error']['code'] : self::UNREACHABLE;

        $this->status = $status;
        $this->data = is_array($data) ? $data : [];
        $this->code = $worked ? '' : $code;
        $this->wait = max(0, min(86400, $wait));
    }

    public function worked(): bool
    {
        return $this->code === '';
    }
}
