<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** What the command line says: code => {whether it worked, text}. */
final class Messages
{
    private const TEXTS = [
        'connected' => [true, 'Connected. The application appears in the panel under My applications.'],
        'email_sent' => [true, 'We sent you an email with your key and a link. Open the link to confirm; the application connects by itself within a few minutes.'],
        'already_connected' => [true, 'The application is connected already.'],
        'disconnected' => [true, 'Disconnected. The firewall and login protection go on.'],
        'disconnected_here' => [true, 'Disconnected here, but TowerHound could not be reached. Remove the application in the panel as well.'],
        'reported' => [true, 'Reported to TowerHound.'],
        'pending' => [true, 'The email address is not confirmed yet. Open the link in the email.'],
        'not_connected' => [true, 'Not connected. Run the connect command with your email address or a site key.'],
        'busy' => [true, 'Another process is doing this right now.'],
        'waiting' => [true, 'Nothing was sent: TowerHound asked to wait, or did not answer a moment ago. It is tried again by itself.'],
        'not_reported' => [false, 'TowerHound did not accept the report. The status command shows why.'],
        'cancelled' => [false, 'The connection was ended in the meantime.'],
        'email_invalid' => [false, 'This is not a valid email address.'],
        'key_format' => [false, 'This is not a site key. A key starts with th_lic_ and has 39 characters.'],
        'key_unknown' => [false, 'TowerHound does not know this key, or it was replaced by a new one.'],
        'key_unconfirmed' => [false, 'Open the link in the email first, then the key works.'],
        'account_closed' => [false, 'The account of this key is closed or read-only.'],
        'address_invalid' => [false, 'The address of the application is not a public one. Set it in the configuration (APP_URL, app.baseURL or base_url).'],
        'rate_limited' => [false, 'Too many attempts. Try again in an hour.'],
        'clock' => [false, 'The clock of this server is wrong. Correct it and try again.'],
        'unreachable' => [false, 'TowerHound cannot be reached. Try again later.'],
        'failed' => [false, 'TowerHound did not accept the registration. Update the package and try again.'],
    ];

    public static function worked(string $code): bool
    {
        return self::TEXTS[$code][0];
    }

    public static function text(string $code): string
    {
        return self::TEXTS[$code][1];
    }
}
