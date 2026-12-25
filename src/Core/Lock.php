<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** A lock that ends with the process at the latest, so a request that is cut off never leaves it behind. */
final class Lock
{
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

        if (! flock($file, $wait ? LOCK_EX : LOCK_EX | LOCK_NB)) {
            fclose($file);

            return null;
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
