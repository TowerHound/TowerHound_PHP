<?php

declare(strict_types=1);

namespace TowerHound\Tests;

use TowerHound\Core\Boundary;
use TowerHound\Core\Config;
use TowerHound\Core\Store;
use TowerHound\Core\TowerHound;

/** Whatever is wrong with this package, the application goes on. */
final class FailureTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        self::forget();
    }

    /** As in a new process. */
    private static function forget(): void
    {
        $last = new \ReflectionProperty(Boundary::class, 'last');
        PHP_VERSION_ID < 80100 && $last->setAccessible(true);
        $last->setValue(null, 0);
        Boundary::useDirectory('');
    }

    private function assertStandsAside(TowerHound $towerhound): void
    {
        $level = error_reporting();
        $handler = set_error_handler(null);
        restore_error_handler();

        foreach ([self::request(), self::request('POST', '/login', ['name' => 'jane'])] as $request) {
            $this->assertNull($towerhound->check($request));
            $towerhound->loginFailed($request, '/login');
            $this->assertNull($towerhound->checkLogin($request));
            $towerhound->finish($request, 200, self::stay());
        }

        $this->assertSame($level, error_reporting());
        $this->assertSame($handler, set_error_handler(null));
        restore_error_handler();
        // Whoever runs the application can find out, once.
        $this->assertSame(1, substr_count((string) file_get_contents($this->dir.'.log'), 'TowerHound stood aside'));
    }

    public function test_a_configuration_that_cannot_be_read(): void
    {
        $this->assertStandsAside(new TowerHound(static function (): Config {
            throw new \RuntimeException('No configuration.');
        }));
    }

    public function test_a_configuration_that_is_not_one(): void
    {
        $this->assertStandsAside(new TowerHound(static function () {
            return null;
        }));
    }

    public function test_no_storage_directory(): void
    {
        $this->assertStandsAside($this->towerhound(['storage' => '']));
    }

    public function test_a_storage_directory_that_cannot_be_created(): void
    {
        $this->assertStandsAside($this->towerhound(['storage' => '/proc/towerhound']));
    }

    public function test_a_storage_directory_that_cannot_be_written(): void
    {
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            $this->markTestSkipped('Root may write everywhere.');
        }

        mkdir($this->dir, 0500);
        $this->assertStandsAside($this->towerhound());
        // An attack is refused all the same: the log is not needed for that.
        $this->assertNotNull($this->towerhound()->check(self::request('GET', '/?q=%3Cscript%3E')));
    }

    public function test_a_damaged_file(): void
    {
        $towerhound = $this->towerhound();
        $towerhound->services()->blocks->add('8.8.8.8', 0);
        file_put_contents($this->dir.'/state.php', '<?php exit; ?>'."\n".'{"blocks": {"8.8');
        $this->assertNull($towerhound->check(self::request()));
        $this->assertStringContainsString('damaged', (string) file_get_contents($this->dir.'.log'));

        // It starts over at once and keeps the old file for whoever wants to look at it.
        $this->assertFileExists($this->dir.'/state-damaged.php');
        $this->assertNotNull($towerhound->check(self::request('GET', '/?q=%3Cscript%3E')));
        $this->assertGreaterThan(0, $towerhound->services()->state->get()['next']);
        $towerhound->services()->sync->run();
        $this->assertSame(0, $towerhound->services()->state->get()['next']);
    }

    public function test_a_lock_that_hangs(): void
    {
        $towerhound = $this->towerhound();
        $towerhound->services()->blocks->add('8.8.8.8', 0);
        $lock = $towerhound->services()->store->lock('state', true);
        $began = microtime(true);
        $towerhound->finish(self::request(), 200, self::stay());
        $this->assertLessThan(3, microtime(true) - $began);
        $this->assertStringContainsString('does not let go', (string) file_get_contents($this->dir.'.log'));
        $lock->release();
    }

    public function test_a_file_with_other_content_than_expected(): void
    {
        $store = new Store($this->dir);

        foreach (['state', 'logins', 'connection', 'commands'] as $name) {
            $store->update($name, static function (): array {
                return ['blocks' => 'x', 'allow' => 7, 'locks' => null, 'next' => [], 'state' => 5, 'live' => '9'];
            });
        }

        $this->assertNull($this->towerhound()->check(self::request()));
        $this->towerhound()->finish(self::request(), 200, self::stay());
        $this->addToAssertionCount(1);
    }

    public function test_the_error_log_is_not_filled_and_nobody_else_can_silence_it(): void
    {
        mkdir($this->dir);

        // The second is for when the directory could not be made.
        foreach ([$this->dir, $this->dir.'/none'] as $i => $directory) {
            for ($process = 0; $process < 3; $process++) {
                self::forget();
                Boundary::useDirectory($directory);
                Boundary::note(new \RuntimeException('Problem '.$i));
            }

            $this->assertSame(1, substr_count((string) file_get_contents($this->dir.'.log'), 'Problem '.$i));
        }

        $this->assertFileExists($this->dir.'/last-problem');
        $this->assertFileExists($this->dir.'/none-last-problem');
    }

    public function test_warnings_and_exceptions_end_at_the_boundary(): void
    {
        $seen = [];
        set_error_handler(static function (int $severity, string $message) use (&$seen): bool {
            $seen[] = $message;

            return true;
        });

        try {
            $this->assertSame('default', Boundary::run(static function (): string {
                return (string) file_get_contents('/no/such/file');
            }, 'default'));
            $this->assertNull(Boundary::run(static function (): void {
                throw new \Error('Not even this.');
            }));
            $this->assertSame([], $seen);
            trigger_error('of the application', E_USER_WARNING);
            $this->assertSame(['of the application'], $seen);
        } finally {
            restore_error_handler();
        }
    }

    public function test_the_files_show_nothing_and_only_we_may_read_them(): void
    {
        $services = $this->services();
        $services->store->update('connection', static function (): array {
            return ['seed' => 'SECRET'];
        });
        $services->events->add('x', self::VISITOR, self::request(), 'query', '<?php echo "ran"; ?>', true);

        foreach (['connection', 'events'] as $name) {
            $path = $this->dir.'/'.$name.'.php';
            $this->assertSame(0600, fileperms($path) & 0777);
            $this->assertSame('', shell_exec(escapeshellarg(PHP_BINARY).' '.escapeshellarg($path)) ?? '');
            $this->assertSame(1, substr_count((string) file_get_contents($path), '<?php'));
        }

        $this->assertSame(0700, fileperms($this->dir) & 0777);
    }

    public function test_the_log_has_an_end(): void
    {
        $services = $this->services();
        $long = str_repeat('x', 100);

        for ($i = 0; $i < 9000; $i++) {
            $services->store->append('events', ['at' => time() - 100, 'ip' => 'x', 'rule' => $long, 'agent' => $long], 1048576);
        }

        $services->events->add('newest', self::VISITOR, self::request(), '', '', true);
        $this->assertSame('newest', $services->events->latest(1)[0]['rule']);
        $this->assertFileExists($this->dir.'/events-older.php');
        $this->assertCount(50, $services->events->latest(50));
        $services->events->prune(time() - 50);
        $this->assertCount(1, $services->events->latest(50));
    }
}
