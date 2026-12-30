<?php

declare(strict_types=1);

/*
 * Installs the package in a new application and uses it from outside: over HTTP and on the command line.
 *
 *     php tests/apps/run.php laravel 8.0.0 [server,fpm]
 *
 * The first argument is a directory next to this file, the second a version of the framework, or its start for the newest of them. "server" is the web server of PHP,
 * where nothing can go on after the answer, "fpm" is PHP-FPM, where it can.
 *
 * PHP and PHP_FPM in the environment name other programs than those that are found.
 */

require __DIR__.'/FastCgi.php';

[, $framework, $version] = $argv + ['', '', ''];
$servers = explode(',', $argv[3] ?? 'server,fpm');

if (! is_file(__DIR__.'/'.$framework.'/setup.php') || preg_match('/^\d+(\.\d+)*$/D', $version) !== 1) {
    fwrite(STDERR, "Usage: php tests/apps/run.php laravel|codeigniter4|codeigniter3 <version> [server,fpm]\n");
    exit(2);
}

const APP_URL = 'https://app.example';
const SITE_ID = '01KD7Q3T5V7X9Z1B3D5F7H9K2M';
const VISITOR = '93.184.216.34';
const OTHER = '8.8.8.8';
const CLOUDFLARE = '104.16.1.1';

$constraint = substr_count($version, '.') === 2 ? $version : $version.'.*';
$php = getenv('PHP') ?: PHP_BINARY;
$root = dirname(__DIR__, 2);
$build = $root.'/build/'.$framework.'-'.$version;
$app = $build.'/app';
$apiDir = $build.'/api';
$children = [];
$failures = 0;

function run(string $command, string $input = '', ?int &$code = null, string $dir = ''): string
{
    $process = proc_open($command.' 2>&1', [['pipe', 'r'], ['pipe', 'w']], $pipes, $dir ?: null);
    fwrite($pipes[0], $input);
    fclose($pipes[0]);
    $output = (string) stream_get_contents($pipes[1]);
    $code = proc_close($process);

    return $output;
}

function must(string $command, string $dir = ''): void
{
    $output = run($command, '', $code, $dir);

    if ($code !== 0) {
        fwrite(STDERR, '$ '.$command."\n".$output);
        exit(1);
    }
}

/** @param array<string, string> $env */
function start(array $command, string $log, array $env = []): void
{
    global $children;
    $children[] = proc_open('exec '.implode(' ', array_map('escapeshellarg', $command)), [['file', '/dev/null', 'r'], ['file', $log, 'a'], ['file', $log, 'a']], $pipes, null, $env + getenv());
}

function stop(): void
{
    global $children;

    foreach ($children as $child) {
        proc_terminate($child);
        proc_close($child);
    }

    $children = [];
}

register_shutdown_function('stop');

function free(): int
{
    $socket = stream_socket_server('tcp://127.0.0.1:0');
    $port = (int) substr((string) strrchr((string) stream_socket_get_name($socket, false), ':'), 1);
    fclose($socket);

    return $port;
}

function listening(int $port): void
{
    for ($i = 0; $i < 100; $i++) {
        $socket = @stream_socket_client('tcp://127.0.0.1:'.$port, $code, $message, 1);

        if ($socket !== false) {
            fclose($socket);

            return;
        }

        usleep(50000);
    }

    fwrite(STDERR, "Nothing listens on port $port.\n");
    exit(1);
}

function until(callable $done, float $seconds = 15): bool
{
    for ($end = microtime(true) + $seconds; microtime(true) < $end; usleep(50000)) {
        if ($done()) {
            return true;
        }
    }

    return false;
}

/** @param mixed $detail */
function check(string $what, bool $ok, $detail = null): void
{
    global $failures;
    echo $ok ? '  ok    ' : '  FAIL  ', $what, "\n";

    if (! $ok) {
        $failures++;
        echo '        ', substr(str_replace("\n", "\n        ", is_string($detail) ? $detail : (string) json_encode($detail)), 0, 3000), "\n";
    }
}

/** What the API got: {path, status, body}. */
function received(string $path = ''): array
{
    global $apiDir;
    $all = array_map(static function (string $line): array {
        return json_decode($line, true);
    }, is_file($apiDir.'/log') ? file($apiDir.'/log', FILE_IGNORE_NEW_LINES) : []);

    return array_values(array_filter($all, static function (array $request) use ($path): bool {
        return $path === '' || strpos($request['path'], $path) === 0;
    }));
}

/** What the API answers. */
function plan(array $values): void
{
    global $apiDir;
    file_put_contents($apiDir.'/plan.new', json_encode($values + ['site_id' => SITE_ID, 'delay' => 0, 'live' => 0, 'commands' => []]));
    rename($apiDir.'/plan.new', $apiDir.'/plan.json');
}

// ---- The application, with a copy of the package that trusts our API and our key. ----

must('rm -rf '.escapeshellarg($build));
mkdir($apiDir, 0700, true);
$apiPort = free();
$pair = sodium_crypto_sign_keypair();
must('mkdir '.escapeshellarg($build.'/package').' && cp -r composer.json src config '.escapeshellarg($build.'/package'), $root);
$package = $build.'/package/src/Core/Package.php';
file_put_contents($package, strtr((string) file_get_contents($package), [
    'https://api.towerhound.com' => 'http://127.0.0.1:'.$apiPort,
    'gQg+Z2MPsHRkLTItjbwy8H9hdi94PSmdRbkyssutY1w=' => base64_encode(sodium_crypto_sign_publickey($pair)),
]));
// So that the test does not have to wait.
$sync = $build.'/package/src/Core/Sync.php';
file_put_contents($sync, str_replace('WAKE_EVERY = 10;', 'WAKE_EVERY = 1;', (string) file_get_contents($sync)));

// CodeIgniter 4.1 would think that it is the one being tested.
putenv('CI');

// Old versions of a framework have known holes, and Composer would not install them.
putenv('COMPOSER_NO_SECURITY_BLOCKING=1');
putenv('COMPOSER_NO_AUDIT=1');
putenv('COMPOSER_NO_INTERACTION=1');
putenv('COMPOSER_ALLOW_SUPERUSER=1');
$composer = escapeshellarg($php).' '.escapeshellarg(getenv('COMPOSER_PHAR') ?: trim((string) shell_exec('command -v composer')));
$setup = require __DIR__.'/'.$framework.'/setup.php';
echo $framework, ' ', $version, ' on PHP ', trim(run(escapeshellarg($php).' -r "echo PHP_VERSION;"')), "\n";
$setup['install']($composer, $app, $constraint);
must($composer.' config repositories.towerhound '.escapeshellarg((string) json_encode([
    'type' => 'path', 'url' => $build.'/package', 'options' => ['symlink' => false, 'versions' => ['towerhound/php' => '0.1.0']],
])), $app);
must($composer.' require -W towerhound/php:0.1.0 '.escapeshellarg($setup['require']).' --prefer-dist --no-progress '.getenv('COMPOSER_FLAGS'), $app);
$setup['prepare']($app);

$console = static function (string $arguments, string $input = '') use ($php, $app, $setup, &$code): string {
    return run(escapeshellarg($php).' '.sprintf($setup['console'], $arguments), $input, $code, $app);
};

foreach ($servers as $server) {
    echo ' ', $server, "\n";
    $detached = $server === 'fpm';
    $storage = $app.'/'.$setup['storage'];
    must('chmod -R u+rwX '.escapeshellarg($app).' && rm -rf '.escapeshellarg($storage).' '.escapeshellarg($apiDir).'/*');
    plan([]);
    $port = free();
    $public = $app.($setup['public'] === '' ? '' : '/'.$setup['public']);
    // Several workers, because one is busy with a report while the next visitor arrives.
    start([$php, '-S', '127.0.0.1:'.$apiPort, __DIR__.'/api.php'], $build.'/api.log', ['TH_API_DIR' => $apiDir, 'PHP_CLI_SERVER_WORKERS' => '4']);

    if ($detached) {
        file_put_contents($build.'/fpm.conf', implode("\n", [
            '[global]', 'error_log = '.$build.'/fpm.log', 'daemonize = no',
            '[www]', 'listen = 127.0.0.1:'.$port, 'pm = static', 'pm.max_children = 4', 'catch_workers_output = yes', 'clear_env = no', '',
        ]));
        start([getenv('PHP_FPM') ?: 'php-fpm', '-d', 'post_max_size=32M', '-d', 'opcache.revalidate_freq=0', '-d', 'opcache.file_update_protection=0', '-y', $build.'/fpm.conf'], $build.'/fpm.log');
    } else {
        start([$php, '-d', 'post_max_size=32M', '-S', '127.0.0.1:'.$port, '-t', $public], $build.'/server.log');
    }

    listening($apiPort);
    listening($port);

    /** @return array{int, string, float} {status, body, seconds} */
    $visit = static function (string $method, string $uri, $body = '', string $ip = VISITOR, array $headers = []) use ($port, $public, $detached): array {
        $type = $headers['Content-Type'] ?? (is_array($body) ? 'application/x-www-form-urlencoded' : 'application/json');
        unset($headers['Content-Type']);
        $body = is_array($body) ? http_build_query($body) : $body;
        $began = microtime(true);

        if ($detached) {
            [$path, $query] = explode('?', $uri, 2) + ['', ''];
            $params = [
                'GATEWAY_INTERFACE' => 'CGI/1.1', 'SERVER_PROTOCOL' => 'HTTP/1.1', 'SERVER_SOFTWARE' => 'test', 'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri,
                'QUERY_STRING' => $query, 'SCRIPT_NAME' => '/index.php', 'SCRIPT_FILENAME' => $public.'/index.php', 'DOCUMENT_ROOT' => $public,
                'DOCUMENT_URI' => '/index.php', 'REMOTE_ADDR' => '127.0.0.1', 'SERVER_ADDR' => '127.0.0.1', 'SERVER_PORT' => '80', 'SERVER_NAME' => 'app.example',
                'HTTP_HOST' => 'app.example', 'HTTP_X_FORWARDED_FOR' => $ip, 'HTTP_USER_AGENT' => 'Test',
            ] + ($body === '' ? [] : ['CONTENT_TYPE' => $type, 'CONTENT_LENGTH' => (string) strlen($body)]);

            foreach ($headers as $name => $value) {
                $params['HTTP_'.strtoupper(strtr($name, '-', '_'))] = $value;
            }

            [$head, $text] = explode("\r\n\r\n", FastCgi::send($port, $params, $body), 2) + ['', ''];
            $status = preg_match('/^Status: (\d+)/mi', $head, $found) === 1 ? (int) $found[1] : 200;
        } else {
            $curl = curl_init('http://127.0.0.1:'.$port.$uri);
            $lines = ['Host: app.example', 'X-Forwarded-For: '.$ip, 'User-Agent: Test', 'Expect:'];

            foreach ($headers as $name => $value) {
                $lines[] = $name.': '.$value;
            }

            if ($body !== '') {
                $lines[] = 'Content-Type: '.$type;
                curl_setopt($curl, CURLOPT_POSTFIELDS, $body);
            }

            curl_setopt_array($curl, [CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $lines, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 30]);
            $text = (string) curl_exec($curl);
            $status = (int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        }

        return [$status, $text, microtime(true) - $began];
    };
    $is = static function (string $what, array $answer, int $status, string $text = '', string $not = "\0"): void {
        check($what, $answer[0] === $status && ($text === '' || strpos($answer[1], $text) !== false) && strpos($answer[1], $not) === false, $answer);
    };

    // ---- What the application does stays as it is. ----
    $is('a page', $visit('GET', '/'), 200, 'Hello');
    $is('a form with HTML', $visit('POST', '/echo', ['text' => '<p>Tom & "Jerry" select from the menu</p>']), 200, '[<p>Tom & "Jerry" select from the menu</p>]');
    $is('a JSON request', $visit('POST', '/echo', '{"text":"it\'s"}'), 200, '[it\'s]');
    $is('a page that does not exist', $visit('GET', '/missing'), 404);
    $is('an error of the application', $visit('GET', '/broken'), $setup['error'] ?? 500, '', 'Hello');

    // ---- Firewall. ----
    $is('an attack in the query', $visit('GET', '/?q='.rawurlencode("1' UNION SELECT password FROM users")), 403, '', 'Hello');
    $is('an attack in a form', $visit('POST', '/echo', ['text' => '../../../../etc/passwd']), 403);
    $is('an attack in JSON', $visit('POST', '/echo', '{"a":{"b":"../../../../etc/passwd"}}', VISITOR, ['Accept' => 'application/json']), 403, '{');

    $is('an attack in JSON with another type', $visit('POST', '/echo', '{"a":"1\u0027 UNION SELECT 1"}', VISITOR, ['Content-Type' => 'text/plain']), 403);
    $is('code in an encoded file', $visit('GET', '/?page='.rawurlencode('data:image/png;base64,'.base64_encode('<?php system(1);'))), 403);

    if ($setup['kind'] !== 'laravel') {
        $is('an attack in a form with another type', $visit('PUT', '/echo', 'a='.rawurlencode("1' UNION SELECT 1"), VISITOR, ['Content-Type' => 'text/plain']), 403);
        $is('an attack in a form that is JSON as well', $visit('PUT', '/echo', '{"a":"&id=1\'+UNION+SELECT+password+FROM+users&b=","a":1}'), 403);
    }

    $is('an attack behind blanks', $visit('POST', '/echo', ['a' => str_repeat(' ', 70000).'../../../../etc/passwd']), 403);
    $is('more than can be looked at', $visit('POST', '/echo', ['text' => str_repeat("it's ", 500000)]), 413);

    foreach (['{', '[', '"'] as $start) {
        $file = ['Content-Type' => 'application/octet-stream'];
        $is('a large file that starts with '.$start, $visit('POST', '/echo', $start.random_bytes(9000000), VISITOR, $file), 200, '[]');
        $json = ['{' => '{"text":"%s"}', '[' => '["%s"]', '"' => '"%s"'][$start];
        $is('large JSON that says it is a file', $visit('POST', '/echo', sprintf($json, str_repeat('a', 9000000)), VISITOR, $file), 413);
    }

    // ---- Logins. ----
    $is('a login', $visit('POST', '/login', ['name' => 'jane', 'password' => 'right']), 200, 'Welcome');

    for ($i = 1; $i <= 5; $i++) {
        $answer = $visit('POST', '/login', ['name' => 'jane', 'password' => 'wrong']);
        $i === 5 && $is('the fifth wrong password', $answer, 401, 'Wrong');
    }

    $is('the next login is refused, even with the right password', $visit('POST', '/login', ['name' => 'jane', 'password' => 'right']), 429, '', 'Welcome');
    $is('also with an address made up in front', $visit('POST', '/login', ['name' => 'jane', 'password' => 'right'], OTHER.', '.VISITOR), 429, '', 'Welcome');
    $is('also at a login that asks us first', $visit('POST', '/signin', ['name' => 'jane', 'password' => 'right']), 429, '', 'Welcome');
    $is('the visitor can still use the site', $visit('GET', '/'), 200, 'Hello');
    $is('and send forms', $visit('POST', '/echo', ['text' => 'fine']), 200, '[fine]');
    $is('another way to the login', $visit('POST', '/index.php/login', ['name' => 'jane', 'password' => 'wrong']), $setup['kind'] === 'laravel' ? 429 : 401);

    if ($setup['kind'] !== 'laravel') {
        $is('works once', $visit('POST', '/index.php//login', ['name' => 'jane', 'password' => 'right']), 429, '', 'Welcome');
    }

    $is('somebody else can log in', $visit('POST', '/login', ['name' => 'jane', 'password' => 'right'], OTHER), 200, 'Welcome');
    $is('and sign in', $visit('POST', '/signin', ['name' => 'jane', 'password' => 'right'], OTHER), 200, 'Welcome');
    $output = $console(sprintf($setup['command'], 'unlock').' '.VISITOR);
    check('unlock on the command line', $code === 0, $output);
    $is('the visitor can log in again', $visit('POST', '/login', ['name' => 'jane', 'password' => 'right']), 200, 'Welcome');

    // ---- Behind Cloudflare and a proxy of one's own (the test), as the application is told. ----
    $behind = static function (string $what, string $from, string $visitor, string $password, int $status) use ($is, $visit): void {
        $is($what, $visit('POST', '/login', ['name' => 'jane', 'password' => $password], $from, ['CF-Connecting-IP' => $visitor]), $status);
    };

    for ($i = 1; $i <= 5; $i++) {
        $behind('wrong password '.$i.' through Cloudflare', '93.184.220.7, '.CLOUDFLARE, '93.184.220.7', 'wrong', 401);
    }

    $behind('locks that visitor out', '93.184.220.7, '.CLOUDFLARE, '93.184.220.7', 'right', 429);
    $behind('and nobody else who comes the same way', '93.184.220.8, '.CLOUDFLARE, '93.184.220.8', 'right', 200);
    $behind('a stranger with a header of Cloudflare is still themselves', '93.184.220.9', '93.184.220.7', 'right', 200);

    // ---- Blocks. ----
    $output = $console(sprintf($setup['command'], 'block').' 93.184.216.0/24 hour');
    check('block on the command line', $code === 0, $output);
    $is('a blocked visitor', $visit('GET', '/'), 403, '', 'Hello');
    $is('another visitor', $visit('GET', '/', '', OTHER), 200, 'Hello');
    $console(sprintf($setup['command'], 'unblock').' 93.184.216.0/24');
    $is('after the block', $visit('GET', '/'), 200, 'Hello');

    // ---- Connection. ----
    $output = $console(sprintf($setup['command'], 'connect').' th_lic_'.str_repeat('aB3d', 8));
    check('connect', $code === 0 && strpos($output, 'onnected') !== false, $output);
    $site = received('/register')[0]['body']['site'] ?? [];
    check('it says what it is', ($site['kind'] ?? '') === $setup['kind'] && strpos((string) ($site['platform_version'] ?? ''), $setup['version'] ?? $version) === 0 && ($site['url'] ?? '') === APP_URL, $site);

    if ($detached) {
        plan(['delay' => 2]);
        $answer = $visit('GET', '/');
        $is('a visitor starts the report', $answer, 200, 'Hello');
        check('and does not wait for it', $answer[2] < 1.5, $answer[2]);
        check('it arrives', until(static function (): bool {
            return received('/sync') !== [];
        }), received());
        sleep(1);
        $is('meanwhile and afterwards others are served', $visit('GET', '/'), 200, 'Hello');
    } else {
        $output = $console(sprintf($setup['command'], 'sync'));
        check('report on the command line', $code === 0 && count(received('/sync')) === 1, $output);
    }

    $output = $console(sprintf($setup['command'], 'status'));
    check('status', $code === 0 && strpos($output, 'connected (paid plan') !== false, $output);
    check('no warning about proxies', strpos($output, 'Warning') === false, $output);

    // ---- A command from the panel. ----
    $payload = (string) json_encode(['v' => 1, 'id' => '01KD7R5W7Y9A1C3E5G7J9M1P3S', 'site_id' => SITE_ID, 'action' => 'ip.block', 'args' => ['ip' => OTHER, 'seconds' => 3600], 'issued_at' => time(), 'expires_at' => time() + 3600]);
    plan(['live' => 60, 'commands' => [[
        'id' => '01KD7R5W7Y9A1C3E5G7J9M1P3S', 'key_id' => 'cmd-2026-a', 'payload' => base64_encode($payload),
        'sig' => base64_encode(sodium_crypto_sign_detached("towerhound-site-command-v1\n".$payload, sodium_crypto_sign_secretkey($pair))),
    ]]]);
    sleep(2); // Longer than Sync::WAKE_EVERY.
    $is('the wake-up request', $visit('POST', '/?towerhound-wake=1'), 204);
    check('the command is carried out', until(static function (): bool {
        return received('/commands/') !== [];
    }) && (received('/commands/')[0]['body']['status'] ?? '') === 'succeeded', received());
    $is('and works', $visit('GET', '/', '', OTHER), 403);

    // ---- Live traffic. ----
    $visit('GET', '/missing/aB3dE5fG7hI9jK1lM3nO5?key=SECRET');
    $detached || $visit('POST', '/?towerhound-wake=1') && $console(sprintf($setup['command'], 'sync'));
    $seen = static function (): array {
        return array_merge([], ...array_map(static function (array $request): array {
            return $request['body']['requests'];
        }, received('/traffic')));
    };
    check('live traffic', until(static function () use ($seen, $visit, $detached): bool {
        // While a delivery is on its way, what comes in waits for the next visitor.
        $detached && usleep(500000) === null && $visit('GET', '/');

        return in_array(['/missing/{token}', 404, VISITOR], array_map(static function (array $request): array {
            return [$request['path'], $request['status'], $request['ip']];
        }, $seen()), true);
    }), received());
    check('without secrets', strpos((string) json_encode(received()), 'SECRET') === false, received());

    // ---- Whatever goes wrong with us, the application goes on. ----
    $broken = static function (string $what) use ($is, $visit): void {
        $is($what.': a page', $visit('GET', '/'), 200, 'Hello');
        $is($what.': a login', $visit('POST', '/login', ['name' => 'jane', 'password' => 'right']), 200, 'Welcome');
        $is($what.': a wrong password', $visit('POST', '/login', ['name' => 'jane', 'password' => 'wrong']), 401, 'Wrong');
    };
    proc_terminate($children[0]); // the API
    proc_close(array_shift($children));
    must('find '.escapeshellarg($storage).' -name "traffic-sent.php" -delete');
    $broken('TowerHound cannot be reached');

    foreach (glob($storage.'/*.php') as $file) {
        file_put_contents($file, '{"broken');
    }

    $broken('damaged files');
    must('chmod 0400 '.escapeshellarg($storage).'/* && chmod 0500 '.escapeshellarg($storage));
    $broken('files that cannot be written');
    must('chmod 0700 '.escapeshellarg($storage).' && rm -rf '.escapeshellarg($storage).' && touch '.escapeshellarg($storage));
    $broken('no directory');
    $is('an attack is still refused', $visit('GET', '/?q='.rawurlencode("1' UNION SELECT password FROM users")), 403);
    unlink($storage);

    // The worst case: the package itself is broken.
    $config = $app.'/vendor/towerhound/php/src/Core/Config.php';
    $original = (string) file_get_contents($config);
    file_put_contents($config, "<?php\n\nthis is not PHP");
    $broken('a syntax error in the package');
    file_put_contents($config, $original);
    stop();
}

printf("%s %d s\n", $failures === 0 ? 'All good.' : $failures.' failed.', microtime(true) - $_SERVER['REQUEST_TIME_FLOAT']);
exit($failures === 0 ? 0 : 1);
