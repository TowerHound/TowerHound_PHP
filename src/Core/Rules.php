<?php

declare(strict_types=1);

namespace TowerHound\Core;

/**
 * Basic request rules: SQL injection, cross-site scripting, path traversal and file inclusion, code injection, known attack
 * tools and probes for sensitive files.
 *
 * They are conservative on purpose and look for payloads that do not occur in normal form input, so ordinary page views,
 * searches and comments pass.
 */
final class Rules
{
    public const SQLI = 'sqli';

    public const XSS = 'xss';

    public const LFI = 'lfi';

    public const RCE = 'rce';

    public const SCANNER = 'scanner';

    public const PROBE = 'probe';

    /** Bytes of one value that are looked at. */
    private const MAX_VALUE = 65536;

    /** @return array<int, array{string, string, string}> {id, category, pattern} for the query string, form fields and JSON */
    public static function parameters(): array
    {
        return [
            // SQL injection.
            ['sqli.union_select', self::SQLI, '/\bunion(?:\s+(?:all|distinct))?[\s(]+select\b/i'],
            ['sqli.tautology', self::SQLI, '/[\'"`)]\s*(?:or|and|\|\||&&)\s*\(?\s*([\'"`]?)(\w+)\1\s*(?:=|<=>|like)\s*[\'"`]?\2\b/i'],
            ['sqli.numeric_tautology', self::SQLI, '/\b(?:or|and)\s+(\d+)\s*=\s*\1\s*(?:--|#|\/\*|;|$)/i'],
            ['sqli.time_based', self::SQLI, '/\b(?:sleep|pg_sleep)\s*\(\s*\d+(?:\.\d+)?\s*\)|\bbenchmark\s*\(\s*\d+\s*,|\bwaitfor\s+delay\s+[\'"]\d/i'],
            ['sqli.schema_probe', self::SQLI, '/\binformation_schema\b|\bmysql\.user\b|\bsys\.(?:schema|user)_/i'],
            ['sqli.file_access', self::SQLI, '/\bload_file\s*\(|\binto\s+(?:out|dump)file\s/i'],
            ['sqli.error_based', self::SQLI, '/\b(?:extractvalue|updatexml)\s*\(|\bconcat(?:_ws)?\s*\(\s*0x[0-9a-f]+/i'],
            ['sqli.stacked_query', self::SQLI, '/;\s*(?:drop|truncate|alter)\s+table\b|;\s*(?:insert\s+into|delete\s+from)\s+[`"]?\w+[`"]?\s*(?:\(|where\b|values\b|select\b|;|$)|;\s*update\s+[`"]?\w+[`"]?\s+set\s+[`"]?\w+[`"]?\s*=/i'],

            // Cross-site scripting.
            ['xss.script_tag', self::XSS, '/<\s*script\b/i'],
            ['xss.event_handler', self::XSS, '/<[a-z][^>]*[\s\/"\']on(?:error|load|mouseover|mouseenter|focus|focusin|blur|click|toggle|begin|animationstart|pointerover|pageshow)\s*=/i'],
            ['xss.js_uri', self::XSS, '/\b(?:java|vb)script\s*:\s*[\w.$\[\]\'"]+\s*[(`=]/i'],
            ['xss.embed_tag', self::XSS, '/<\s*(?:iframe|frame|frameset|object|embed|applet)\b/i'],
            ['xss.cookie_access', self::XSS, '/\bdocument\s*\.\s*cookie\b/i'],

            // Path traversal and file inclusion.
            ['lfi.traversal', self::LFI, '/(?:\.\.[\\\\\/]){2,}/'],
            ['lfi.config_file', self::LFI, '/\.\.[\\\\\/].{0,200}?(?:wp-config\.php|\.htaccess|\.env\b|\.git\/)/i'],
            ['lfi.system_file', self::LFI, '/(?:^|[\\\\\/])(?:etc[\\\\\/](?:passwd|shadow|group|hosts)|proc[\\\\\/]self[\\\\\/]|windows[\\\\\/]win\.ini|boot\.ini)\b/i'],
            ['lfi.stream_wrapper', self::LFI, '/\b(?:php|phar|zip|glob|expect|data|file):\/\//i'],

            // Code and command injection.
            ['rce.php_code', self::RCE, '/<\?(?:php|=)/i'],
            ['rce.php_function', self::RCE, '/\b(?:system|passthru|shell_exec|proc_open|popen|eval|assert|base64_decode)\s*\(\s*[\'"$]/i'],
            ['rce.shell_command', self::RCE, '/(?:[;|`]|\$\()\s*(?:wget|curl|bash|sh|nc|ncat|python[23]?|perl|chmod|whoami|uname|id)\b(?:\s|$|;|\)|`)/i'],
            ['rce.object_injection', self::RCE, '/\b[OC]:\d+:"[a-z_\\\\][\w\\\\]*":\d+:\{/i'],
            ['rce.jndi', self::RCE, '/\$\{\s*jndi\s*:/i'],
        ];
    }

    /** @return array<int, array{string, string, string}> for the path */
    public static function paths(): array
    {
        return [
            ['probe.sensitive_file', self::PROBE, '/\/(?:\.(?:git|svn|hg)\/|(?:\.env(?:\.\w+)?|\.DS_Store|\.htpasswd|(?:backup|dump|db|database)\.(?:sql|tar|tar\.gz|zip))$)/i'],
            ['probe.app_internals', self::PROBE, '/\/(?:phpunit\/(?:[\w-]+\/)*eval-stdin\.php$|(?:storage|writable|application)\/logs\/)/i'],
            ['lfi.traversal', self::LFI, '/(?:\.\.[\\\\\/]){2,}/'],
            ['xss.script_tag', self::XSS, '/<\s*script\b/i'],
        ];
    }

    /** @return array<int, array{string, string, string}> for the User-Agent header */
    public static function agents(): array
    {
        return [
            ['scanner.attack_tool', self::SCANNER, '/\b(?:sqlmap|nikto|nmap|masscan|acunetix|netsparker|wpscan|dirbuster|gobuster|nuclei|zgrab|havij|w3af|fimap|commix|jaeles)\b/i'],
        ];
    }

    /**
     * The first rule that matches.
     *
     * @param  array<int, array{string, string, string}>  $rules
     * @return array{id: string, category: string, excerpt: string}|null
     */
    public static function match(string $value, array $rules): ?array
    {
        // Plain words, numbers, slugs and email addresses cannot carry anything these rules look for.
        if ($value === '' || preg_match('/^[\w@.,+\-]*$/D', $value) === 1) {
            return null;
        }

        $text = self::normalize(substr($value, 0, self::MAX_VALUE));

        foreach ($rules as [$id, $category, $pattern]) {
            if (preg_match($pattern, $text, $found, PREG_OFFSET_CAPTURE) === 1) {
                return ['id' => $id, 'category' => $category, 'excerpt' => self::excerpt(substr($text, max(0, $found[0][1] - 30), 120))];
            }
        }

        return null;
    }

    /** Undoes repeated URL encoding and removes null bytes and SQL comments ("UNION/**\/SELECT"). */
    private static function normalize(string $value): string
    {
        for ($i = 0; $i < 3; $i++) {
            $decoded = rawurldecode($value);

            if ($decoded === $value) {
                break;
            }

            $value = $decoded;
        }

        $value = str_replace("\0", '', $value);

        return preg_replace('#/\*.*?\*/#s', ' ', $value) ?? $value;
    }

    /** One line of printable text. */
    private static function excerpt(string $text): string
    {
        return (string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', $text);
    }
}
