<?php

declare(strict_types=1);

namespace TowerHound\Core;

/**
 * The line between this package and the application. Whatever goes wrong behind it, a full disk, a damaged file or a
 * mistake of ours, ends here: the application goes on as if the package was not installed.
 */
final class Boundary
{
    /** Seconds between two messages in the error log. A site with many visitors must not fill it. */
    private const QUIET = 300;

    /** @var string where the time of the last message is kept */
    private static $directory = '';

    /** @var int time of the last message of this process */
    private static $last = 0;

    /** The directory of our files. Not the one for temporary files, where others could make our marker and silence us. */
    public static function useDirectory(string $directory): void
    {
        self::$directory = $directory;
    }

    /**
     * @param  mixed  $default  returned when the work did not succeed
     * @return mixed
     */
    public static function run(callable $work, $default = null)
    {
        // Without a handler of our own, a warning would reach the one of the application, which may show it to visitors.
        set_error_handler(static function (int $severity, string $message, string $file, int $line): bool {
            if ((error_reporting() & $severity) === 0 || ($severity & (E_DEPRECATED | E_USER_DEPRECATED)) !== 0) {
                return true;
            }

            throw new \ErrorException($message, 0, $severity, $file, $line);
        });

        try {
            return $work();
        } catch (\Throwable $e) {
            self::note($e);

            return $default;
        } finally {
            restore_error_handler();
        }
    }

    /** Writes a problem to the error log. Never throws. The trace stays out, it can hold values of the request. */
    public static function note(\Throwable $e): void
    {
        // Next to the directory, if the problem is that there is none. If that fails as well, every request says it once.
        $marker = is_dir(self::$directory) ? self::$directory.'/last-problem' : self::$directory.'-last-problem';
        $last = self::$directory === '' ? 0 : (int) @filemtime($marker);

        if (time() - max($last, self::$last) < self::QUIET) {
            return;
        }

        self::$last = time();

        if (self::$directory !== '') {
            @touch($marker);
        }

        @error_log(sprintf('TowerHound stood aside, the request went on without it: %s in %s:%d', $e->getMessage(), basename($e->getFile()), $e->getLine()));
    }
}
