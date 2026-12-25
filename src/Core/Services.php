<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** The parts of the package, put together. */
final class Services
{
    /** @var Config */
    public $config;

    /** @var Store */
    public $store;

    /** @var State */
    public $state;

    /** @var Blocks */
    public $blocks;

    /** @var Visitors */
    public $visitors;

    /** @var Firewall */
    public $firewall;

    /** @var LoginGuard */
    public $logins;

    /** @var EventLog */
    public $events;

    /** @var Connection */
    public $connection;

    /** @var Registration */
    public $registration;

    /** @var Traffic */
    public $traffic;

    /** @var Sync */
    public $sync;

    public function __construct(Config $config)
    {
        if ($config->storage === '') {
            throw new \RuntimeException('No storage directory is configured.');
        }

        Boundary::useDirectory($config->storage);
        $this->config = $config;
        $this->store = new Store($config->storage);
        $this->state = new State($this->store);
        $this->blocks = new Blocks($this->state, $config->allow);
        $this->visitors = new Visitors($config, $this->state);
        $this->firewall = new Firewall($config);
        $this->logins = new LoginGuard($config, $this->store, $this->state, $this->blocks);
        $this->events = new EventLog($this->store);
        $this->connection = new Connection($config, $this->store, $this->state);
        $this->registration = new Registration($config, $this->store, $this->connection);
        $this->traffic = new Traffic($config, $this->store, $this->state, $this->connection);
        $commands = new Commands($config, $this->store, $this->connection, $this->blocks, $this->logins);
        $this->sync = new Sync($config, $this->store, $this->state, $this->connection, $this->registration, $commands, $this->traffic, $this->logins, $this->events);
    }
}
