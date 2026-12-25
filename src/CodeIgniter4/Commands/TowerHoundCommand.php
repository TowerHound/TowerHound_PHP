<?php

namespace TowerHound\CodeIgniter4\Commands;

use CodeIgniter\CLI\BaseCommand;
use CodeIgniter\CLI\CLI;
use TowerHound\CodeIgniter4\Guard;
use TowerHound\Core\Console;

class TowerHoundCommand extends BaseCommand
{
    protected $group = 'TowerHound';

    protected $name = 'towerhound';

    protected $description = 'Firewall, login protection and connection to TowerHound. Without a command it lists them.';

    protected $usage = 'towerhound [command] [arguments]';

    public function run(array $params)
    {
        $console = new Console(Guard::towerhound(), static function (string $line): void {
            CLI::write($line);
        }, static function (string $question): string {
            return CLI::prompt($question);
        }, 'php spark towerhound %s');

        // Old versions take every number, also 0, for a failure.
        return $console->run((string) array_shift($params), array_values(array_filter($params, 'is_string'))) ?: null;
    }
}
