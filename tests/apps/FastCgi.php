<?php

declare(strict_types=1);

/** Asks PHP-FPM as a web server does. Tells when the visitor has the answer, which is before the process is done. */
final class FastCgi
{
    /**
     * @param  array<string, string>  $params
     * @return string headers and body
     */
    public static function send(int $port, array $params, string $body): string
    {
        $socket = stream_socket_client('tcp://127.0.0.1:'.$port, $code, $message, 5);
        stream_set_timeout($socket, 30);
        $text = '';

        foreach ($params as $name => $value) {
            $text .= pack('NN', strlen($name) | 0x80000000, strlen($value) | 0x80000000).$name.$value;
        }

        fwrite($socket, self::record(1, pack('nCx5', 1, 0)).self::record(4, $text).self::record(4, '').implode('', array_map(static function (string $part): string {
            return self::record(5, $part);
        }, $body === '' ? [] : str_split($body, 65535))).self::record(5, ''));
        $answer = '';

        while (strlen($head = (string) stream_get_contents($socket, 8)) === 8) {
            $record = unpack('Cversion/Ctype/nid/nlength/Cpadding', $head);
            $content = $record['length'] > 0 ? (string) stream_get_contents($socket, $record['length']) : '';

            if ($record['padding'] > 0) {
                stream_get_contents($socket, $record['padding']);
            }

            if ($record['type'] === 6) {
                $answer .= $content;
            } elseif ($record['type'] === 3) {
                break;
            }
        }

        fclose($socket);

        return $answer;
    }

    private static function record(int $type, string $content): string
    {
        return pack('CCnnCx', 1, $type, 1, strlen($content), 0).$content;
    }
}
