<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** A lock that ends with the process at the latest, so a request that is cut off never leaves it behind. */
final class Lock
{
    /** Longest time in seconds that somebody waits. */
    private const PATIENCE = 2;

    /** @var resource|null */
    private $file;

    /** @param resource $file */
    private function __construct($file)
    {
        $this->file = $file;
    }

    public static function take(string $path, bool $wait): ?self
    {
        $file = fopen($path, 'c');

        if ($file === false) {
            throw new \RuntimeException('Cannot write to the storage directory.');
        }

        for ($end = microtime(true) + self::PATIENCE; ! flock($file, LOCK_EX | LOCK_NB); usleep(5000)) {
            if (! $wait) {
                fclose($file);

                return null;
            }

            if (microtime(true) > $end) {
                fclose($file);

                throw new \RuntimeException('Another process does not let go of '.basename($path).'.');
            }
        }

        return new self($file);
    }

    public function release(): void
    {
        if ($this->file !== null) {
            flock($this->file, LOCK_UN);
            fclose($this->file);
            $this->file = null;
        }
    }
}
