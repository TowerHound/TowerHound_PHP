<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** For frameworks that have no place to go on after the answer was sent. */
final class PlainPhp
{
    /** Answers instead of the application if there is a reason to, and looks after the request when it has ended. */
    public static function protect(TowerHound $towerhound, Request $request): void
    {
        // Registered from within a shutdown function, so that it comes after those the application registers later on.
        register_shutdown_function(static function () use ($towerhound, $request): void {
            register_shutdown_function(static function () use ($towerhound, $request): void {
                $towerhound->finish($request, (int) http_response_code(), [self::class, 'letGo']);
            });
        });

        self::answer($towerhound->check($request));
    }

    /** Ends the request with an answer of ours, if there is one. */
    public static function answer(?Reply $reply): void
    {
        if ($reply !== null) {
            $reply->send();

            exit;
        }
    }

    /** Ends the answer, where PHP can do that before it ends itself. */
    public static function letGo(): bool
    {
        ignore_user_abort(true);

        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close(); // The next request of the visitor could need the session.
        }

        if (function_exists('fastcgi_finish_request')) {
            fastcgi_finish_request();

            return true;
        }

        if (function_exists('litespeed_finish_request')) {
            litespeed_finish_request();

            return true;
        }

        return false;
    }
}
