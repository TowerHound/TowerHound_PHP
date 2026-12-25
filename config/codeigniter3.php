<?php

defined('BASEPATH') or exit('No direct script access allowed');

// Copy this file to application/config/towerhound.php to change something. It is not needed otherwise.

// Turns everything off: no firewall, no login protection, no contact with TowerHound. Your way out if the package ever gets in
// your way.
$config['enabled'] = true;

// "block" refuses requests that look like an attack, "log" only writes them down, "off" does not look.
$config['firewall']['mode'] = 'block';

// Paths whose content is not inspected, with * for anything: 'admin/pages/*'. For screens where people type code.
$config['firewall']['except'] = [];

// HTML with scripts or frames in form fields and JSON is only logged, because editors send it for good reasons. Turn this on
// when no form of the application accepts HTML.
$config['firewall']['block_html_in_forms'] = false;

$config['login']['enabled'] = true;
$config['login']['max_attempts'] = 5;
$config['login']['window_minutes'] = 15;
$config['login']['lockout_minutes'] = 30;

// IP addresses and networks that are never blocked.
$config['allow'] = [];

// Whether visitors come through Cloudflare. true: always. false: never. null: when the domain in $config['base_url'] points
// there. Close direct access to your server as well, see the README.
$config['cloudflare'] = null;

// The panel can see this application but not change anything on it.
$config['monitor_only'] = false;

// Whether the panel may ask for the requests that arrive while somebody has the live traffic open there.
$config['live_traffic'] = true;

// Days after which entries of the local log are deleted.
$config['log_days'] = 30;

// Address of the application, when $config['base_url'] is empty.
// $config['url'] = 'https://www.example.com';

// Directory for the files of the package. It must not be served by the web server.
// $config['storage'] = APPPATH.'cache/towerhound';
