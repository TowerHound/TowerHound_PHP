<?php

// Stands in for the API of TowerHound. Started by run.php with "php -S"; both talk through files in TH_API_DIR.

$dir = getenv('TH_API_DIR');
$plan = json_decode((string) file_get_contents($dir.'/plan.json'), true);
$path = substr((string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), strlen('/site/v1'));
$body = (string) file_get_contents('php://input');
$data = json_decode($body, true);
$siteId = $_SERVER['HTTP_X_TH_SITE'] ?? '';

$answer = static function (int $status, array $data) use ($dir, $path, $body): void {
    file_put_contents($dir.'/log', json_encode(['path' => $path, 'status' => $status, 'body' => json_decode($body, true)])."\n", FILE_APPEND | LOCK_EX);
    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode($data);
};

if ($path === '/register') {
    file_put_contents($dir.'/public-key', $data['public_key'] ?? '');
}

$signed = implode("\n", [
    'TH-SITE-REQ-V1', $_SERVER['REQUEST_METHOD'], $_SERVER['REQUEST_URI'], $siteId,
    $_SERVER['HTTP_X_TH_TIMESTAMP'] ?? '', $_SERVER['HTTP_X_TH_NONCE'] ?? '', hash('sha256', $body),
]);
$signature = base64_decode($_SERVER['HTTP_X_TH_SIGNATURE'] ?? '', true);
$key = base64_decode((string) file_get_contents($dir.'/public-key'), true);

if (strlen((string) $signature) !== 64 || strlen((string) $key) !== 32 || ! sodium_crypto_sign_verify_detached($signature, $signed, $key)) {
    $answer(401, ['error' => ['code' => 'invalid_signature']]);

    return;
}

sleep($plan['delay']);

if ($path === '/register') {
    $answer(201, ['site_id' => $plan['site_id'], 'state' => 'active', 'license' => ['hint' => 'th_lic_abcd'], 'entitlements' => ['plan' => 'paid', 'remote_actions' => true]]);
} elseif ($path === '/sync') {
    $answer(200, [
        'address' => ['state' => 'confirmed', 'registered_url' => $data['site']['url'] ?? null],
        'settings' => ['live_traffic' => $plan['live']],
        'entitlements' => ['plan' => 'paid', 'remote_actions' => true],
        'commands' => array_values(array_filter($plan['commands'], static function (array $command) use ($dir): bool {
            return ! file_exists($dir.'/done-'.$command['id']);
        })),
    ]);
} elseif ($path === '/traffic') {
    $answer(200, ['live_traffic' => $plan['live']]);
} elseif (preg_match('#^/commands/([0-9A-Z]{26})/result$#', $path, $found) === 1) {
    touch($dir.'/done-'.$found[1]);
    $answer(200, []);
} else {
    $answer(200, []);
}
