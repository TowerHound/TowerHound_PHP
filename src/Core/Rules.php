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

    /** What separates two parts of a path: "/", but also "//" and "/./". */
    private const SLASH = '[\\\\\/]++(?:\.[\\\\\/]++)*+';

    /** The only pattern for parameters that can match letters, digits and slashes alone, as in an encoded file. */
    private const SYSTEM_FILE = '/(?:^|[\\\\\/])(?:etc'.self::SLASH.'(?:passwd|shadow|group|hosts)|proc'.self::SLASH.'self[\\\\\/]|windows'.self::SLASH.'win\.ini|boot\.ini)\b/i';

    /** Rule and category of a request that is too much to look at. */
    public const LIMIT = 'request.limit';

    /**
     * The time a pattern takes may only grow in step with the text: "++", "*+" and "(?>" keep it from trying again what
     * cannot match, and (*SKIP) from starting again where it was before. RulesTest measures this for every pattern.
     *
     * @return array<int, array{string, string, string}> {id, category, pattern} for the query string, form fields and JSON
     */
    public static function parameters(): array
    {
        return [
            // SQL injection.
            ['sqli.union_select', self::SQLI, '/\bunion(?:\s+(?:all|distinct))?[\s(]+select\b/i'],
            ['sqli.tautology', self::SQLI, '/[\'"`)]\s*+(?:or|and|\|\||&&)\s*+(?:\(\s*+)?([\'"`]?)(\w++)\1\s*+(?:=|<=>|like)\s*+[\'"`]?\2\b/i'],
            ['sqli.numeric_tautology', self::SQLI, '/\b(?:or|and)\s+(\d+)\s*=\s*\1\s*(?:--|#|\/\*|;|$)/i'],
            ['sqli.time_based', self::SQLI, '/\b(?:sleep|pg_sleep)\s*\(\s*\d+(?:\.\d+)?\s*\)|\bbenchmark\s*\(\s*\d+\s*,|\bwaitfor\s+delay\s+[\'"]\d/i'],
            ['sqli.schema_probe', self::SQLI, '/\binformation_schema\b|\bmysql\.user\b|\bsys\.(?:schema|user)_/i'],
            ['sqli.file_access', self::SQLI, '/\bload_file\s*\(|\binto\s+(?:out|dump)file\s/i'],
            ['sqli.error_based', self::SQLI, '/\b(?:extractvalue|updatexml)\s*\(|\bconcat(?:_ws)?\s*\(\s*0x[0-9a-f]+/i'],
            ['sqli.stacked_query', self::SQLI, '/;\s*(?:drop|truncate|alter)\s+table\b|;\s*(?:insert\s+into|delete\s+from)\s+[`"]?\w+[`"]?\s*(?:\(|where\b|values\b|select\b|;|$)|;\s*update\s+[`"]?\w+[`"]?\s+set\s+[`"]?\w+[`"]?\s*=/i'],

            // Cross-site scripting.
            ['xss.script_tag', self::XSS, '/<\s*script\b/i'],
            ['xss.event_handler', self::XSS, '/<[a-z](?:[^>]*[\s\/"\']on(?:error|load|mouseover|mouseenter|focus|focusin|blur|click|toggle|begin|animationstart|pointerover|pageshow)\s*+=|[^>]*+(*SKIP)(*FAIL))/i'],
            ['xss.js_uri', self::XSS, '/\b(?:java|vb)script\s*:\s*[\w.$\[\]\'"]+\s*[(`=]/i'],
            ['xss.embed_tag', self::XSS, '/<\s*(?:iframe|frame|frameset|object|embed|applet)\b/i'],
            ['xss.cookie_access', self::XSS, '/\bdocument\s*\.\s*cookie\b/i'],

            // Path traversal and file inclusion.
            ['lfi.traversal', self::LFI, '/(?:\.\.'.self::SLASH.'){2,}/'],
            ['lfi.config_file', self::LFI, '/\.\.[\\\\\/](?:(?!\.\.[\\\\\/]).){0,200}?(?:wp-config\.php|\.htaccess|\.env\b|\.git\/)/i'],
            ['lfi.system_file', self::LFI, self::SYSTEM_FILE],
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
            ['probe.app_internals', self::PROBE, '/\/(?:phpunit\/(?:(?!phpunit\/)[\w-]++\/)*+eval-stdin\.php$|(?:storage|writable|application)\/logs\/)/i'],
            ['lfi.traversal', self::LFI, '/(?:\.\.'.self::SLASH.'){2,}/'],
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

    /** What the rules for parameters have to look at. Plain words, numbers, slugs, email addresses and encoded files cannot match. */
    public static function reduce(string $value): string
    {
        // "/etc/passwd" could be a part of an encoded file as well. "/etc/" alone is in every 15th file of 3 MB by chance.
        if (preg_match('/^[\w@.,+\-]*+$/D', $value) === 1
            || (preg_match('/^(?:data:\w[\w.+-]*+\/[\w.+-]++;base64,)?[a-z0-9+\/]*+={0,2}$/iD', $value) === 1 && preg_match(self::SYSTEM_FILE, $value) === 0)) {
            return '';
        }

        // Editors put pictures into their HTML.
        return strlen($value) < 1000 ? $value : preg_replace('/;base64,[a-z0-9+\/]{100,}+={0,2}/i', ';base64,', $value) ?? $value;
    }

    /**
     * PHP in a file that is encoded in a value. include() runs it, from "data:image/png;base64,…" as well as from "data://".
     *
     * @return array{id: string, category: string, excerpt: string}|null
     */
    public static function findCode(string $value): ?array
    {
        if (strncasecmp($value, 'data:', 5) !== 0 || ($at = stripos($value, ';base64,')) === false) {
            return null;
        }

        $file = (string) base64_decode(substr($value, $at + 8));
        // "<?=" is so short that every other large picture has one by chance.
        $pattern = strlen($file) > 8192 ? '/<\?php\s/i' : '/<\?(?:php\s|=)/i';

        return preg_match($pattern, $file) === 1 ? ['id' => 'rce.php_code', 'category' => self::RCE, 'excerpt' => substr($value, 0, 120)] : null;
    }

    /**
     * The first rule that matches.
     *
     * @param  array<int, array{string, string, string}>  $rules
     * @return array{id: string, category: string, excerpt: string}|null
     */
    public static function find(string $value, array $rules): ?array
    {
        $text = self::normalize($value);
        $limit = null;

        foreach ($rules as [$id, $category, $pattern]) {
            $result = preg_match($pattern, $text, $found, PREG_OFFSET_CAPTURE);

            if ($result === 1) {
                return ['id' => $id, 'category' => $category, 'excerpt' => self::excerpt(substr($text, max(0, $found[0][1] - 30), 120))];
            }

            if ($result === false) {
                // PHP gave up (pcre.backtrack_limit). That is not the same as nothing found.
                $limit = ['id' => self::LIMIT, 'category' => self::LIMIT, 'excerpt' => $id.': '.preg_last_error()];
            }
        }

        return $limit;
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

        $text = '';
        $at = 0;

        while (($open = strpos($value, '/*', $at)) !== false && ($close = strpos($value, '*/', $open + 2)) !== false) {
            $text .= substr($value, $at, $open - $at).' ';
            $at = $close + 2;
        }

        return $text.substr($value, $at);
    }

    /** One line of printable text. */
    private static function excerpt(string $text): string
    {
        return (string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', $text);
    }
}
