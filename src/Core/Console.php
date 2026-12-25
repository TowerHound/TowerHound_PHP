<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** The commands, the same in every framework. */
final class Console
{
    /** Command => {arguments, what it does}. */
    public const COMMANDS = [
        'status' => ['', 'Show whether the application is protected and connected'],
        'connect' => ['[email or site key]', 'Connect the application to your TowerHound panel'],
        'disconnect' => ['', 'End the connection to TowerHound'],
        'sync' => ['', 'Report to TowerHound now and carry out waiting commands'],
        'log' => ['', 'List what was refused or noticed last'],
        'block' => ['<address> [hour|day|week|forever]', 'Block an IP address or network, for a day unless you say otherwise'],
        'unblock' => ['<address>', 'Lift a block'],
        'allow' => ['<address>', 'Never block this IP address'],
        'disallow' => ['<address>', 'Take an IP address off the list of those that are never blocked'],
        'unlock' => ['<address>', 'End the login lockout of an IP address'],
    ];

    /** @var TowerHound */
    private $towerhound;

    /** @var callable(string): void */
    private $write;

    /** @var callable(string): string */
    private $ask;

    /** @var string how a command is started here, with %s for its name */
    private $usage;

    /**
     * @param  callable(string): void  $write  writes a line
     * @param  callable(string): string  $ask  asks a question, returns the answer
     */
    public function __construct(TowerHound $towerhound, callable $write, callable $ask, string $usage)
    {
        $this->towerhound = $towerhound;
        $this->write = $write;
        $this->ask = $ask;
        $this->usage = $usage;
    }

    /**
     * @param  string[]  $args
     * @return int exit code
     */
    public function run(string $command, array $args): int
    {
        try {
            $services = $this->towerhound->services();
            $this->refuseRoot($services->config->storage);

            switch ($command) {
                case 'status':
                    return $this->status($services);
                case 'connect':
                    return $this->connect($services, $args[0] ?? '');
                case 'disconnect':
                    return $this->say($services->registration->disconnect());
                case 'sync':
                    return $this->say($services->sync->run());
                case 'log':
                    return $this->log($services);
                case 'block':
                case 'unblock':
                case 'allow':
                case 'disallow':
                case 'unlock':
                    return $this->address($services, $command, $args);
            }
        } catch (\Throwable $e) {
            ($this->write)('Error: '.$e->getMessage());

            return 1;
        }

        ($this->write)('Commands:');

        foreach (self::COMMANDS as $name => [$arguments, $text]) {
            ($this->write)('  '.str_pad(trim(sprintf($this->usage, $name).' '.$arguments), 62).' '.$text);
        }

        return $command === '' || $command === 'help' ? 0 : 1;
    }

    /** What root writes, the website can no longer read. */
    private function refuseRoot(string $storage): void
    {
        for ($dir = $storage; ! is_dir($dir) && dirname($dir) !== $dir;) {
            $dir = dirname($dir);
        }

        if (function_exists('posix_geteuid') && posix_geteuid() === 0 && fileowner($dir) !== 0) {
            throw new \RuntimeException('Run this as the user of the website, not as root: sudo -u '.(posix_getpwuid((int) fileowner($dir))['name'] ?? 'user').' …');
        }
    }

    private function say(string $code): int
    {
        ($this->write)(Messages::text($code));

        return Messages::worked($code) ? 0 : 1;
    }

    private function connect(Services $services, string $who): int
    {
        $who = trim($who);

        if ($services->connection->get()['state'] === Connection::ACTIVE) {
            return $this->say('already_connected');
        }

        if ($who === '') {
            $who = trim(($this->ask)('Your email address (we send you a free key), or a site key'));
        }

        if (strpos($who, 'th_lic_') === 0) {
            return $this->say($services->registration->withKey($who));
        }

        ($this->write)('We create an account for this address and send the key there.');
        ($this->write)('Terms: '.Package::TERMS);
        ($this->write)('Privacy: '.Package::PRIVACY);

        if (! in_array(strtolower(trim(($this->ask)('Do you accept the terms? (yes/no)'))), ['y', 'yes'], true)) {
            ($this->write)('Nothing was sent.');

            return 1;
        }

        return $this->say($services->registration->withEmail($who));
    }

    private function status(Services $services): int
    {
        $services->registration->check();
        $config = $services->config;
        $state = $services->state->get();
        $connection = $services->connection->get();
        $now = time();
        [$failed, $visitors] = $services->logins->lastDay();
        $locks = array_filter($state['locks'], static function (array $lock) use ($now): bool {
            return $lock[0] > $now;
        });

        $this->line('Protection', $config->enabled ? 'on' : 'OFF (enabled is false in the configuration)');
        $this->line('Firewall', [Config::BLOCK => 'refuses attacks', Config::LOG => 'only logs attacks', Config::OFF => 'off'][$config->firewall]);
        $this->line('Login protection', $config->loginGuard ? sprintf('%d failed logins within %d minutes lock an address out for %d minutes', $config->maxAttempts, $config->window / 60, $config->lockout / 60) : 'off');
        $this->line('Failed logins', sprintf('%d from %d addresses in the last 24 hours', $failed, $visitors));
        $this->line('Connection', $this->connectionText($services, $connection));

        if ($connection['state'] !== Connection::NONE) {
            $this->line('Address', $connection['url']);
            $this->line('Last contact', $connection['contact_at'] > 0 ? self::ago($connection['contact_at']) : 'never');
        }

        if ($connection['problem'] !== '') {
            $this->line('Last problem', $connection['problem'].', since '.self::ago($connection['problem_at']));
        }

        if ($connection['state'] === Connection::ACTIVE) {
            $this->line('Panel', Package::PANEL);
            $this->line('Actions from panel', $config->monitorOnly ? 'off (monitor_only)' : ($connection['remote_actions'] ? 'allowed' : 'not in the plan'));
        }

        $this->line('Requests', $state['seen'] === 0 ? 'none seen yet. Open the website; if this stays, the storage directory is not writable for it.' : 'last looked at '.self::ago($state['seen']));

        if ($state['proxy'] === 'private') {
            $this->line('Warning', 'Visitors arrive with a private address. Login lockouts and IP blocks do nothing until the framework trusts your proxy.');
        } elseif ($state['proxy'] === 'proxy') {
            $this->line('Warning', 'Visitors seem to arrive with the address of a proxy. Tell the framework about it, or a lockout hits everybody.');
        } elseif ($state['proxy'] === 'cloudflare') {
            $this->line('Warning', 'Requests arrive from Cloudflare, but '.($config->url ?: 'the address of the application').' does not point there. If visitors come through Cloudflare, set "cloudflare" to true, or a lockout hits everybody.');
        }

        foreach (Blocks::active($state) as $range => $block) {
            $this->line('Blocked', $range.($block[1] === 0 ? ', until it is lifted' : ', until '.self::at($block[1])));
        }

        foreach ($locks as $visitor => $lock) {
            $this->line('Locked out', $visitor.', until '.self::at($lock[0]));
        }

        foreach (array_merge($config->allow, $state['allow']) as $ip) {
            $this->line('Never blocked', $ip);
        }

        return 0;
    }

    /** @param array<string, mixed> $connection */
    private function connectionText(Services $services, array $connection): string
    {
        if ($connection['state'] === Connection::PENDING) {
            return 'waiting for you to open the link we sent to '.$connection['email'];
        }

        if ($connection['state'] === Connection::ACTIVE) {
            return Address::same($services->connection->address(), $connection['url'])
                ? 'connected ('.$connection['plan'].' plan, key '.$connection['hint'].'…)'
                : 'the address is now '.$services->connection->address().'. Answer in the panel whether the application moved or this is a copy.';
        }

        $lost = [
            'removed' => 'removed in the panel. ',
            'copied' => 'this is a copy of another application. ',
            'expired' => 'the link in the email was not opened in time. ',
        ];

        return ($lost[$connection['lost']] ?? '').'not connected. Run: '.sprintf($this->usage, 'connect');
    }

    private function log(Services $services): int
    {
        $events = $services->events->latest(50);

        foreach (array_reverse($events) as $event) {
            ($this->write)(implode('  ', [
                self::at((int) $event['at']),
                $event['refused'] ? 'refused' : 'noticed',
                str_pad((string) $event['ip'], 15),
                self::plain($event['rule'].'  '.$event['method'].' '.$event['path'].'  '.$event['location'].'  '.$event['detail']),
            ]));
        }

        if ($events === []) {
            ($this->write)('Nothing yet.');
        }

        return 0;
    }

    /** @param string[] $args */
    private function address(Services $services, string $command, array $args): int
    {
        $range = Ip::normalize(trim($args[0] ?? ''));

        if ($range === '' || ($command !== 'block' && $command !== 'unblock' && strpos($range, '/') !== false)) {
            ($this->write)('Usage: '.sprintf($this->usage, $command).' '.self::COMMANDS[$command][0]);

            return 1;
        }

        $code = '';
        $done = $range.': done.';

        switch ($command) {
            case 'block':
                $duration = $args[1] ?? 'day';

                if (! isset(Blocks::DURATIONS[$duration])) {
                    ($this->write)('How long? '.implode(', ', array_keys(Blocks::DURATIONS)));

                    return 1;
                }

                $code = $services->blocks->add($range, Blocks::DURATIONS[$duration]);
                break;
            case 'unblock':
                $services->blocks->remove($range);
                break;
            case 'allow':
                $code = $services->blocks->allow($range);
                break;
            case 'disallow':
                $done = $services->blocks->disallow($range) ? $done : $range.' was not on the list. Addresses in the configuration are removed there.';
                break;
            default:
                $services->logins->unlock($range);
        }

        ($this->write)($code === '' ? $done : Blocks::REASONS[$code]);

        return $code === '' ? 0 : 1;
    }

    private function line(string $name, string $value): void
    {
        ($this->write)(str_pad($name, 20).self::plain($value));
    }

    /** Visitors choose parts of this text. It must not control the terminal. */
    private static function plain(string $text): string
    {
        return (string) preg_replace('/[\x00-\x1F\x7F]|\xC2[\x80-\x9F]/', '?', $text);
    }

    private static function at(int $time): string
    {
        return gmdate('Y-m-d H:i', $time).' UTC';
    }

    private static function ago(int $time): string
    {
        $seconds = max(0, time() - $time);

        return $seconds < 60 ? 'a moment ago' : ($seconds < 7200 ? intdiv($seconds, 60).' minutes ago' : ($seconds < 172800 ? intdiv($seconds, 3600).' hours ago' : intdiv($seconds, 86400).' days ago'));
    }
}
