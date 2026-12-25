<?php

declare(strict_types=1);

namespace TowerHound\Core;

/** Ed25519 key pair the application signs its requests with. */
final class KeyPair
{
    /** @var string */
    private $secret;

    /** @var string */
    private $public;

    private function __construct(string $seed)
    {
        $pair = sodium_crypto_sign_seed_keypair($seed);
        $this->secret = sodium_crypto_sign_secretkey($pair);
        $this->public = sodium_crypto_sign_publickey($pair);
    }

    public static function newSeed(): string
    {
        return base64_encode(random_bytes(32));
    }

    /** Null when the seed is damaged. */
    public static function fromSeed(string $seed): ?self
    {
        $raw = base64_decode($seed, true);

        return is_string($raw) && strlen($raw) === 32 ? new self($raw) : null;
    }

    public function publicKey(): string
    {
        return base64_encode($this->public);
    }

    public function sign(string $text): string
    {
        return base64_encode(sodium_crypto_sign_detached($text, $this->secret));
    }

    public static function verify(string $signature, string $text, string $publicKey): bool
    {
        $raw = base64_decode($signature, true);
        $key = base64_decode($publicKey, true);

        if (! is_string($raw) || strlen($raw) !== 64 || ! is_string($key) || strlen($key) !== 32) {
            return false;
        }

        try {
            return sodium_crypto_sign_verify_detached($raw, $text, $key);
        } catch (\SodiumException $e) { // Values that are not on the curve.
            return false;
        }
    }
}
