<?php

declare(strict_types=1);

namespace TowerHound\Laravel;

use Illuminate\Console\Command;
use TowerHound\Core\Console;
use TowerHound\Core\TowerHound;

/** One of the commands of the core, as an Artisan command. */
final class TowerHoundCommand extends Command
{
    /** @var TowerHound */
    private $towerhound;

    /** @var string */
    private $command;

    public function __construct(TowerHound $towerhound, string $command, string $description)
    {
        $this->towerhound = $towerhound;
        $this->command = $command;
        $this->signature = 'towerhound:'.$command.' {arguments?* : '.(Console::COMMANDS[$command][0] ?: 'none').'}';
        $this->description = $description;

        parent::__construct();
    }

    public function handle(): int
    {
        $console = new Console($this->towerhound, function (string $line): void {
            $this->output->writeln($line, \Symfony\Component\Console\Output\OutputInterface::OUTPUT_RAW);
        }, function (string $question): string {
            return (string) $this->ask($question);
        }, 'php artisan towerhound:%s');

        return $console->run($this->command, array_values((array) $this->argument('arguments')));
    }
}
