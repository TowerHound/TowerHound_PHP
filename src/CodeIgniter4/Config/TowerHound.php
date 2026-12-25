<?php

namespace TowerHound\CodeIgniter4\Config;

use CodeIgniter\Config\BaseConfig;

/**
 * To change a setting, create app/Config/TowerHound.php:
 *
 *     namespace Config;
 *
 *     class TowerHound extends \TowerHound\CodeIgniter4\Config\TowerHound
 *     {
 *         public $allow = ['198.51.100.7'];
 *     }
 *
 * or use the .env file: towerhound.enabled = false
 */
class TowerHound extends BaseConfig
{
    /**
     * Turns everything off: no firewall, no login protection, no contact with TowerHound. Your way out if the package ever
     * gets in your way.
     */
    public $enabled = true;

    public $firewall = [
        // "block" refuses requests that look like an attack, "log" only writes them down, "off" does not look.
        'mode' => 'block',

        // Paths whose content is not inspected, with * for anything: 'admin/pages/*'. For screens where people type code.
        'except' => [],

        // HTML with scripts or frames in form fields and JSON is only logged, because editors send it for good reasons.
        // Turn this on when no form of the application accepts HTML.
        'block_html_in_forms' => false,
    ];

    public $login = [
        'enabled' => true,
        'max_attempts' => 5,
        'window_minutes' => 15,
        'lockout_minutes' => 30,
    ];

    /** IP addresses and networks that are never blocked: an array, or a list with commas. */
    public $allow = '';

    /**
     * Whether visitors come through Cloudflare. true: always. false: never. null: when the domain in $baseURL points there.
     * Close direct access to your server as well, see the README.
     */
    public $cloudflare = null;

    /** The panel can see this application but not change anything on it. */
    public $monitorOnly = false;

    /** Whether the panel may ask for the requests that arrive while somebody has the live traffic open there. */
    public $liveTraffic = true;

    /** Days after which entries of the local log are deleted. */
    public $logDays = 30;

    /** Address of the application. Empty: $baseURL of Config\App. */
    public $url = '';

    /** Directory for our files. Empty: writable/towerhound. */
    public $storage = '';
}
