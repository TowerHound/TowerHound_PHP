<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** What this package is, and whom it trusts. */
final class Package
{
    public const VERSION = '0.1.0';

    public const API = 'https://api.towerhound.com/site/v1';

    /** Panel with all sites and applications of an account. */
    public const PANEL = 'https://app.towerhound.com/app';

    public const TERMS = 'https://towerhound.com/terms';

    public const PRIVACY = 'https://towerhound.com/privacy';

    /** Date of the terms linked above. Sent with a registration by email. */
    public const TERMS_VERSION = '2026-12-22';

    /** Ed25519 public keys that sign commands: key ID => base64. */
    public const COMMAND_KEYS = [
        'cmd-2026-a' => 'gQg+Z2MPsHRkLTItjbwy8H9hdi94PSmdRbkyssutY1w=',
    ];
}
