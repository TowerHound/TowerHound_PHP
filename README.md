# TowerHound for PHP

Security for PHP applications by [TowerHound](https://towerhound.com), as a Composer package for **Laravel**, **CodeIgniter 4**
and **CodeIgniter 3**. It works inside the application, so it needs neither root nor access to the server.

- **Request firewall**: refuses SQL injection, cross-site scripting, path traversal, code injection, known attack tools and
  probes for sensitive files before the application sees them.
- **Login protection**: locks an address out for a while after too many failed logins.
- **IP blocking**: addresses and networks, for an hour, a day, a week or until you lift the block.
- **Panel** (optional): your applications next to your sites and servers at TowerHound. With a paid plan you block addresses
  and end lockouts from there, and watch requests as they arrive.

If something goes wrong in the package, it steps aside: your application answers as if it was not installed, and a line in the
PHP error log says why.

## Requirements

| | Supported |
|---|---|
| PHP | 7.3 or later, with curl, json and sodium |
| Laravel | 8 to 13 |
| CodeIgniter 4 | 4.1 or later |
| CodeIgniter 3 | 3.1 |

If your hosting has no sodium, add `paragonie/sodium_compat_ext_sodium` to your application.

## Installation

```sh
composer require towerhound/php
```

### Laravel

Nothing else to do. Logins through Laravel's authentication are watched. Reports use Laravel's scheduler, if it runs.

`php artisan vendor:publish --tag=towerhound` creates `config/towerhound.php` with all settings.

### CodeIgniter 4

Nothing else to do for the firewall. [Shield](https://shield.codeigniter.com) logins are watched. If you wrote the login yourself, tell the
package when one fails:

```php
\TowerHound\CodeIgniter4\Guard::loginFailed();
```

All settings are described in [`TowerHound.php`](src/CodeIgniter4/Config/TowerHound.php). To change one, create
`app/Config/TowerHound.php`:

```php
namespace Config;

class TowerHound extends \TowerHound\CodeIgniter4\Config\TowerHound
{
    public $allow = ['8.8.8.8'];
}
```

### CodeIgniter 3

1. In `application/config/config.php`, turn hooks on and load Composer's autoloader:

   ```php
   $config['enable_hooks'] = true;
   $config['composer_autoload'] = FCPATH.'vendor/autoload.php';
   ```

2. In `application/config/hooks.php`:

   ```php
   $hook['pre_system'][] = \TowerHound\CodeIgniter3\Guard::hook();
   ```

3. Where a login fails:

   ```php
   \TowerHound\CodeIgniter3\Guard::loginFailed();
   ```

To change a setting, copy [`config/codeigniter3.php`](config/codeigniter3.php) to `application/config/towerhound.php`.

## Commands

| Laravel | CodeIgniter 4 | CodeIgniter 3 |
|---|---|---|
| `php artisan towerhound:status` | `php spark towerhound status` | `php index.php towerhound status` |

Run them as the user the website runs as, not as root.

| Command | |
|---|---|
| `status` | whether the application is protected and connected |
| `log` | what was refused or noticed last |
| `block <address> [hour\|day\|week\|forever]`, `unblock <address>` | an IP address or a network |
| `allow <address>`, `disallow <address>` | the list of addresses that are never blocked |
| `unlock <address>` | end a login lockout |
| `connect [email or site key]`, `disconnect` | the connection to TowerHound |
| `sync` | report to TowerHound now |

## Behind a proxy or load balancer

Lockouts and blocks need the address of the visitor. Tell your framework which proxies to trust: `trustProxies` in Laravel,
`$proxyIPs` in `app/Config/App.php`, or `$config['proxy_ips']` in CodeIgniter 3. Cloudflare is recognized without that when it asks
your server directly. `status` warns when visitors seem to arrive with the address of a proxy.

## Connecting to TowerHound

The firewall, login protection and blocks work without a connection. To see the application in the panel, run `connect` with your
email address. You get a free key and a link to confirm; the application appears under **My applications**.

After that it reports about every 15 minutes. Under PHP-FPM and LiteSpeed this happens after a visitor has the answer, so nobody
waits for it. Under anything else, such as Apache's mod_php, add a cron job (Laravel: its
[scheduler](https://laravel.com/docs/scheduling) is enough):

```
*/15 * * * * cd /path/to/application && php spark towerhound sync
```

### What is sent

Nothing before you run `connect`. Then:

- **To connect**: your email address and the version of the terms you accepted, or your key; the address of the application; the
  versions of the framework, PHP and this package; a public key that the application makes for itself.
- **About every 15 minutes**: the address and versions as above, and whether changes from the panel and live traffic are allowed.
- **Results** of what you start in the panel.
- **Only while somebody in your account has the live traffic of this application open** (paid plan): the IP address of the visitor,
  time, method, path, status and whether the request was refused, for each request. Parts of a path that look like an ID, a token
  or an email address are replaced. TowerHound deletes the requests within 48 hours. `live_traffic` turns it off. If you use it,
  mention it in your privacy policy.
- **When you disconnect**: the address of the application.

Query strings, form fields, cookies, passwords, your code and your database are never sent. The log of refused requests stays on your
server.

### What the panel can do

Block and unblock addresses, add them to the list of those never blocked, and end lockouts. Nothing else: the package knows no other
action. Each command is signed by TowerHound for this one application, expires and is carried out once. `monitor_only` turns
commands off.

When something is started in the panel, TowerHound calls `POST /?towerhound-wake=1` so that the application asks for it right away. The
call contains nothing.

## Good to know

- **HTML in forms** is logged but not refused, because editors send it for good reasons. If no form of your application accepts HTML, set
  `block_html_in_forms`.
- **False alarms**: `log` shows the rule and field. Set the firewall mode to `log` to only watch, or add the path to `except`.
- **Off switch**: `enabled` turns everything off (Laravel: `TOWERHOUND_ENABLED=false`).
- **Files** are kept in `storage/towerhound`, `writable/towerhound` or `application/cache/towerhound`. Keep this directory between
  deployments, like uploads. It holds the private key of the application: do not commit or publish it.
- **Several servers** behind one address need this directory in common, otherwise each has its own blocks and lockouts.
- The rules catch common attacks. They do not replace updates and secure code.

## Development

```sh
composer install
composer test                          # unit tests
php tests/apps/run.php laravel 13      # installs the package in a new application and uses it from outside
php tests/apps/run.php codeigniter3 3.1.0 server    # without PHP-FPM
```

CI does the latter for the oldest and the newest supported version of each framework.

## Security

Please do not report vulnerabilities in a public issue. Write to us through [towerhound.com](https://towerhound.com).

## License

[MIT](LICENSE)
