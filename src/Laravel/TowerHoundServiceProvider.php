<?php

declare(strict_types=1);

namespace TowerHound\Laravel;

use Illuminate\Auth\Events\Attempting;
use Illuminate\Auth\Events\Failed;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Container\Container;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\Exceptions\HttpResponseException;
use Illuminate\Http\Request as LaravelRequest;
use Illuminate\Support\ServiceProvider;
use TowerHound\Core\Boundary;
use TowerHound\Core\Config;
use TowerHound\Core\Console;
use TowerHound\Core\TowerHound;

final class TowerHoundServiceProvider extends ServiceProvider
{
    private const CONFIG = __DIR__.'/../../config/towerhound.php';

    public function register(): void
    {
        $this->app->singleton(TowerHound::class, function (): TowerHound {
            return new TowerHound(function (): Config {
                $values = (array) $this->app['config']->get('towerhound');

                return new Config($values + [
                    'url' => $this->app['config']->get('app.url'),
                    'storage' => $this->app->storagePath().'/towerhound',
                    'kind' => 'laravel',
                    'framework_version' => $this->app->version(),
                ]);
            });
        });

        Boundary::run(function (): void {
            $this->mergeConfigFrom(self::CONFIG, 'towerhound');
        });
    }

    public function boot(): void
    {
        Boundary::run(function (): void {
            if ($this->app->runningInConsole()) {
                $this->publishes([self::CONFIG => $this->app->configPath('towerhound.php')], 'towerhound');
                $this->commands(array_map(static function (string $name): string {
                    return 'command.towerhound.'.$name;
                }, $this->registerCommands()));
                $this->schedule();
            }

            // Last of the global middleware: by then the application has worked out the address behind its proxies.
            $this->app->make(Kernel::class)->pushMiddleware(Protect::class);
            $this->watchLogins();
        });
    }

    /** @return string[] */
    private function registerCommands(): array
    {
        foreach (Console::COMMANDS as $name => [$arguments, $text]) {
            $this->app->singleton('command.towerhound.'.$name, function () use ($name, $text): TowerHoundCommand {
                return new TowerHoundCommand($this->app->make(TowerHound::class), $name, $text);
            });
        }

        return array_keys(Console::COMMANDS);
    }

    /** Every quarter of an hour, at minutes that differ from one application to the next. */
    private function schedule(): void
    {
        $this->callAfterResolving(Schedule::class, function (Schedule $schedule): void {
            Boundary::run(function () use ($schedule): void {
                $schedule->command('towerhound:sync')->cron((crc32((string) $this->app['config']->get('app.url')) % 15).'-59/15 * * * *');
            });
        });
    }

    private function watchLogins(): void
    {
        $events = $this->app['events'];

        $events->listen(Failed::class, function (): void {
            Boundary::run(function (): void {
                $laravel = self::current();

                if ($laravel !== null) {
                    $request = Requests::of($laravel);
                    // Livewire sends everything to one address. Attempting covers its logins.
                    $this->app->make(TowerHound::class)->loginFailed($request, $laravel->headers->has('X-Livewire') ? '' : $request->path());
                }
            });
        });

        $events->listen(Attempting::class, function (): void {
            $reply = Boundary::run(function () {
                $laravel = self::current();

                return $laravel === null ? null : $this->app->make(TowerHound::class)->checkLogin(Requests::of($laravel));
            });

            if ($reply !== null) {
                throw new HttpResponseException(Protect::respond($reply));
            }
        });
    }

    /** The request that is being answered. Not from $this->app: a server that answers many keeps the application of the first. */
    private static function current(): ?LaravelRequest
    {
        $app = Container::getInstance();

        return $app->bound('request') && ! $app->runningInConsole() ? $app->make('request') : null;
    }
}
