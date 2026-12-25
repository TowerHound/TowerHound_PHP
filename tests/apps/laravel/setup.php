<?php

return [
    'kind' => 'laravel',
    'public' => 'public',
    'storage' => 'storage/towerhound',
    'console' => 'artisan %s',
    'command' => 'towerhound:%s',
    'require' => 'laravel/framework:'.$constraint,

    'install' => static function (string $composer, string $app, string $constraint): void {
        // The application is released separately, but not ahead of the framework.
        must($composer.' create-project --no-install --no-scripts --prefer-dist laravel/laravel '.escapeshellarg($app).' "'.$constraint.'"');
    },

    'prepare' => static function (string $app): void {
        file_put_contents($app.'/.env', implode("\n", [
            'APP_NAME=Test', 'APP_ENV=production', 'APP_DEBUG=false', 'APP_URL='.APP_URL, 'APP_KEY=base64:'.base64_encode(random_bytes(32)),
            'SESSION_DRIVER=file', 'CACHE_DRIVER=file', 'CACHE_STORE=file', 'LOG_CHANNEL=single', 'QUEUE_CONNECTION=sync', 'TOWERHOUND_CLOUDFLARE=true', '',
        ]));
        copy(__DIR__.'/web.php', $app.'/routes/web.php');
        file_put_contents($app.'/config/auth.php', strtr((string) file_get_contents($app.'/config/auth.php'), ["'driver' => 'eloquent'" => "'driver' => 'fixed'"]));

        // The test is the proxy.
        $old = $app.'/app/Http/Middleware/TrustProxies.php';
        $new = $app.'/bootstrap/app.php';
        is_file($old)
            ? file_put_contents($old, str_replace('protected $proxies;', "protected \$proxies = '127.0.0.1';", (string) file_get_contents($old)))
            : file_put_contents($new, preg_replace('/(->withMiddleware\(function \(Middleware \$middleware\)[^{]*\{)/', "$1\n        \$middleware->trustProxies(at: '127.0.0.1');", (string) file_get_contents($new)));
    },
];
