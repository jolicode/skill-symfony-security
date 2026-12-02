<?php

namespace App\Security;

use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Encrypts per-client secrets (e.g. HMAC secrets) before storing them in the database.
 * The encryption key itself lives in the Symfony secrets vault:
 *   php -r 'echo base64_encode(sodium_crypto_secretbox_keygen());' | php bin/console secrets:set SECRET_BOX_KEY -
 */
final readonly class SecretBox
{
    public function __construct(
        #[Autowire('%env(base64:SECRET_BOX_KEY)%')] #[\SensitiveParameter] private string $key,
    ) {
    }

    public function encrypt(#[\SensitiveParameter] string $plaintext): string
    {
        $nonce = random_bytes(\SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        return base64_encode($nonce.sodium_crypto_secretbox($plaintext, $nonce, $this->key));
    }

    public function decrypt(string $encoded): string
    {
        $raw = (string) base64_decode($encoded, true);
        $nonce = substr($raw, 0, \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $plaintext = sodium_crypto_secretbox_open(substr($raw, \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), $nonce, $this->key);

        return false !== $plaintext ? $plaintext : throw new \RuntimeException('Unable to decrypt secret.');
    }
}
