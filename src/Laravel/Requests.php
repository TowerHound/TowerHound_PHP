<?php

declare(strict_types=1);

namespace TowerHound\Laravel;

use Illuminate\Http\Request as LaravelRequest;
use TowerHound\Core\Ip;
use TowerHound\Core\Request;

/** Our view of a request, once per request. */
final class Requests
{
    private const KEY = 'towerhound.request';

    public static function of(LaravelRequest $laravel): Request
    {
        $known = $laravel->attributes->get(self::KEY);

        if ($known instanceof Request) {
            return $known;
        }

        $server = $laravel->server->all();
        $request = new Request($laravel->getRealMethod(), $laravel->getRequestUri(), Ip::valid($laravel->ip()));
        $request->server = $server;
        $request->agent = (string) $laravel->headers->get('User-Agent');
        $request->query = $laravel->query->all();
        $request->wantsJson = $laravel->expectsJson();

        if (! $laravel->isJson()) {
            $request->form = $laravel->request->all();
        }

        // As a stream: a large file must not be read into memory for this.
        $body = $laravel->getContent(true);
        $request->read($body, (string) $laravel->headers->get('Content-Type'));
        rewind($body);

        $laravel->attributes->set(self::KEY, $request);

        return $request;
    }
}
