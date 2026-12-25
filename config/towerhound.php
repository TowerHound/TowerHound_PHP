<?php

return [

    /*
    | Turns everything off: no firewall, no login protection, no contact with TowerHound. Your way out if the package
    | ever gets in your way.
    */
    'enabled' => env('TOWERHOUND_ENABLED', true),

    'firewall' => [
        // "block" refuses requests that look like an attack, "log" only writes them down, "off" does not look.
        'mode' => env('TOWERHOUND_FIREWALL', 'block'),

        // Paths whose content is not inspected, with * for anything: 'admin/pages/*'. For screens where people type code.
        'except' => [],

        // HTML with scripts or frames in form fields and JSON is only logged, because editors send it for good reasons.
        // Turn this on when no form of the application accepts HTML.
        'block_html_in_forms' => false,
    ],

    'login' => [
        'enabled' => true,
        'max_attempts' => 5,
        'window_minutes' => 15,
        'lockout_minutes' => 30,
    ],

    // IP addresses and networks that are never blocked: an array, or a list with commas in the environment.
    'allow' => env('TOWERHOUND_ALLOW', ''),

    // Whether visitors come through Cloudflare. true: always. false: never. null: when the domain in APP_URL points there.
    // Close direct access to your server as well, see the README.
    'cloudflare' => env('TOWERHOUND_CLOUDFLARE'),

    // The panel can see this application but not change anything on it.
    'monitor_only' => env('TOWERHOUND_MONITOR_ONLY', false),

    // Whether the panel may ask for the requests that arrive while somebody has the live traffic open there.
    'live_traffic' => env('TOWERHOUND_LIVE_TRAFFIC', true),

    // Days after which entries of the local log are deleted.
    'log_days' => 30,

];
