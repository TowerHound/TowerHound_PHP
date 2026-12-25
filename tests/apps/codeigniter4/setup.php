<?php

return [
    'kind' => 'codeigniter',
    'public' => 'public',
    'storage' => 'writable/towerhound',
    'console' => 'spark %s',
    'command' => 'towerhound %s',
    'require' => 'codeigniter4/framework:'.$constraint,

    'install' => static function (string $composer, string $app, string $constraint): void {
        must($composer.' create-project --no-install --no-scripts --prefer-dist codeigniter4/appstarter '.escapeshellarg($app).' '.escapeshellarg($constraint));
    },

    'prepare' => static function (string $app): void {
        file_put_contents($app.'/.env', "CI_ENVIRONMENT = production\napp.baseURL = '".APP_URL."/'\ntowerhound.cloudflare = true\n");
        copy(__DIR__.'/Test.php', $app.'/app/Controllers/Test.php');
        copy(__DIR__.'/Routes.php', $app.'/app/Config/Routes.php');

        // The test is the proxy.
        $config = $app.'/app/Config/App.php';
        $text = (string) file_get_contents($config);
        $isMap = strpos($text, 'public array $proxyIPs') !== false;
        file_put_contents($config, preg_replace('/(\$proxyIPs\s*=\s*)[^;]*;/', '$1'.($isMap ? "['127.0.0.1' => 'X-Forwarded-For']" : "'127.0.0.1'").';', $text));
    },
];
