<?php

declare(strict_types=1);

namespace TowerHound\Core;

/**
 * Our files. Each one is JSON behind a line that ends PHP, so that a web server which hands out this directory by mistake
 * shows nothing: it runs the file instead of sending it.
 *
 * Files are replaced in one step, so readers need no lock. Writers take turns.
 */
final class Store
{
    private const GUARD = "<?php exit; ?>\n";

    private const FLAGS = JSON_HEX_TAG | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;

    /** @var string */
    private $dir;

    public function __construct(string $dir)
    {
        $this->dir = $dir;
    }

    public function dir(): string
    {
        return $this->dir;
    }

    /** @return array<array-key, mixed> empty when there is no such file */
    public function read(string $name): array
    {
        $path = $this->path($name);

        if (! file_exists($path)) {
            return [];
        }

        $text = file_get_contents($path);

        if (! is_string($text)) {
            throw new \RuntimeException("Cannot read $name in the storage directory.");
        }

        $data = json_decode((string) substr($text, strlen(self::GUARD)), true);

        if (! is_array($data)) {
            throw new \RuntimeException("The file $name in the storage directory is damaged.");
        }

        return $data;
    }

    /**
     * Changes a file. Nobody else changes it in between.
     *
     * @param  callable(array<array-key, mixed>): (array<array-key, mixed>|null)  $change  gets the content, returns the new one or null to leave it
     * @return bool whether it was changed
     */
    public function update(string $name, callable $change): bool
    {
        $lock = $this->lock($name, true);

        try {
            try {
                $data = $this->read($name);
            } catch (\RuntimeException $e) {
                // Kept for whoever wants to look at it. A damaged file must not keep the protection off for good.
                rename($this->path($name), $this->path($name.'-damaged'));
                $data = [];
            }

            $new = $change($data);

            if ($new === null) {
                return false;
            }

            $this->put($name, self::GUARD.self::encode($new));

            return true;
        } finally {
            $lock->release();
        }
    }

    public function delete(string $name): void
    {
        if (file_exists($this->path($name))) {
            unlink($this->path($name));
        }
    }

    /**
     * Adds a line to a list.
     *
     * @param  array<string, mixed>  $line
     * @param  int  $max  bytes after which nothing is added
     * @return bool whether it was added
     */
    public function append(string $name, array $line, int $max): bool
    {
        $lock = $this->lock($name, true);

        try {
            $path = $this->path($name);
            clearstatcache(true, $path);
            $size = file_exists($path) ? (int) filesize($path) : 0;

            if ($size >= $max) {
                return false;
            }

            if (file_put_contents($path, ($size === 0 ? self::GUARD : '').self::encode($line)."\n", FILE_APPEND) === false) {
                throw new \RuntimeException("Cannot write $name to the storage directory.");
            }

            if ($size === 0) {
                chmod($path, 0600);
            }

            return true;
        } finally {
            $lock->release();
        }
    }

    /**
     * The newest lines of a list, oldest first.
     *
     * @param  int  $bytes  how much of the end of the file is read
     * @return array<int, array<string, mixed>>
     */
    public function lines(string $name, int $bytes): array
    {
        $path = $this->path($name);
        clearstatcache(true, $path);

        if (! file_exists($path)) {
            return [];
        }

        $size = (int) filesize($path);
        $text = (string) file_get_contents($path, false, null, max(0, $size - $bytes));
        $lines = [];

        foreach (explode("\n", $text) as $line) { // The guard and a line that is cut off are not JSON.
            $data = json_decode($line, true);

            if (is_array($data)) {
                $lines[] = $data;
            }
        }

        return $lines;
    }

    /**
     * Takes all lines out of a list.
     *
     * @return array<int, array<string, mixed>>
     */
    public function takeLines(string $name): array
    {
        $lock = $this->lock($name, true);

        try {
            $lines = $this->lines($name, PHP_INT_MAX);
            $this->delete($name);

            return $lines;
        } finally {
            $lock->release();
        }
    }

    /** @param callable(array<int, array<string, mixed>>): array<int, array<string, mixed>> $change */
    public function rewriteLines(string $name, callable $change): void
    {
        $lock = $this->lock($name, true);

        try {
            $lines = $this->lines($name, PHP_INT_MAX);
            $kept = $change($lines);

            if ($kept === []) {
                $this->delete($name);
            } elseif (count($kept) !== count($lines)) {
                $this->put($name, self::GUARD.implode("\n", array_map([self::class, 'encode'], $kept))."\n");
            }
        } finally {
            $lock->release();
        }
    }

    /**
     * Keeps others out until it is released or this process ends.
     *
     * @return Lock|null null when somebody else has it and $wait is false
     */
    public function lock(string $name, bool $wait = false): ?Lock
    {
        if (! is_dir($this->dir) && ! @mkdir($this->dir, 0700, true) && ! is_dir($this->dir)) {
            throw new \RuntimeException('The storage directory cannot be created: '.$this->dir);
        }

        return Lock::take($this->dir.'/'.$name.'.lock', $wait);
    }

    private function put(string $name, string $text): void
    {
        $path = $this->path($name);
        $new = $path.'.'.bin2hex(random_bytes(6)).'.tmp';

        try {
            // Readable for nobody else from the first byte on: one of the files holds the private key.
            $file = fopen($new, 'x');

            if ($file === false || ! chmod($new, 0600) || fwrite($file, $text) !== strlen($text) || ! fclose($file) || ! rename($new, $path)) {
                throw new \RuntimeException("Cannot write $name to the storage directory.");
            }
        } finally {
            if (file_exists($new)) {
                @unlink($new);
            }
        }
    }

    /** @param array<array-key, mixed> $data */
    private static function encode(array $data): string
    {
        $text = json_encode($data, self::FLAGS);

        if ($text === false) {
            throw new \RuntimeException('Cannot write JSON: '.json_last_error_msg());
        }

        return $text;
    }

    private function path(string $name): string
    {
        return $this->dir.'/'.$name.'.php';
    }
}
