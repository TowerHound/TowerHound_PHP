<?php

declare(strict_types=1);

namespace TowerHound\Laravel;

use Closure;
use Illuminate\Contracts\Container\Container;
use Illuminate\Http\Response;
use TowerHound\Core\Boundary;
use TowerHound\Core\Reply;
use TowerHound\Core\TowerHound;

/** Global middleware. The application itself runs outside of our boundary, so its errors stay its own. */
final class Protect
{
    /** @var Container */
    private $app;

    public function __construct(Container $app)
    {
        $this->app = $app;
    }

    /**
     * @param  \Illuminate\Http\Request  $request
     * @return mixed
     */
    public function handle($request, Closure $next)
    {
        $reply = Boundary::run(function () use ($request): ?Reply {
            return $this->app->make(TowerHound::class)->check(Requests::of($request));
        });

        return $reply === null ? $next($request) : self::respond($reply);
    }

    /**
     * @param  \Illuminate\Http\Request  $request
     * @param  \Symfony\Component\HttpFoundation\Response  $response
     */
    public function terminate($request, $response): void
    {
        Boundary::run(function () use ($request, $response): void {
            $this->app->make(TowerHound::class)->finish(Requests::of($request), $response->getStatusCode(), static function (): bool {
                ignore_user_abort(true);

                // Laravel has sent the answer by now, and where PHP can do that it has let the visitor go.
                return function_exists('fastcgi_finish_request') || function_exists('litespeed_finish_request');
            });
        });
    }

    public static function respond(Reply $reply): Response
    {
        return new Response($reply->body, $reply->status, $reply->headers);
    }
}
