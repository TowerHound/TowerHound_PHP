<?php

return [
    'kind' => 'codeigniter',
    'public' => '',
    'storage' => 'application/cache/towerhound',
    'console' => 'index.php %s',
    'command' => 'towerhound %s',
    'require' => 'codeigniter/framework:'.$constraint,
    'error' => version_compare($version, '3.1.1', '<') ? 200 : 500, // Before 3.1.1 CodeIgniter did not set the status.

    'install' => static function (string $composer, string $app, string $constraint): void {
        // Not with create-project: Composer no longer accepts the composer.json that old versions bring along.
        mkdir($app);
        file_put_contents($app.'/composer.json', '{}');
        must($composer.' require --prefer-dist --no-progress codeigniter/framework:'.$constraint.' '.getenv('COMPOSER_FLAGS'), $app);
        must('cp -r vendor/codeigniter/framework/application vendor/codeigniter/framework/system vendor/codeigniter/framework/index.php .', $app);
    },

    'prepare' => static function (string $app): void {
        copy(__DIR__.'/Test.php', $app.'/application/controllers/Test.php');
        file_put_contents($app.'/application/config/hooks.php', "\n\$hook['pre_system'][] = \\TowerHound\\CodeIgniter3\\Guard::hook();\n", FILE_APPEND);
        file_put_contents($app.'/application/config/config.php', implode("\n", [
            '', "\$config['base_url'] = '".APP_URL."/';", "\$config['index_page'] = '';", "\$config['enable_hooks'] = true;",
            "\$config['composer_autoload'] = FCPATH.'vendor/autoload.php';", "\$config['proxy_ips'] = '127.0.0.1';", '',
        ]), FILE_APPEND);
        file_put_contents($app.'/application/config/routes.php', "\n\$route['default_controller'] = 'test';\n\$route['(broken|show|login|signin)'] = 'test/\$1';\n\$route['echo'] = 'test/show';\n", FILE_APPEND);
        file_put_contents($app.'/application/config/towerhound.php', "<?php\n\n\$config['cloudflare'] = true;\n");
        // As in production. In development PHP 8 fills the pages of CodeIgniter 3 with notices.
        file_put_contents($app.'/index.php', preg_replace('/^<\?php/', "<?php\n\$_SERVER['CI_ENV'] = 'production';", (string) file_get_contents($app.'/index.php'), 1));
    },
];
