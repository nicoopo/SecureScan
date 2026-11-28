<?php

namespace App\Service;

/**
 * Chiffre les tokens Git des utilisateurs avant stockage (sodium secretbox : chiffrement authentifié).
 * La clé vient de GIT_TOKEN_KEY ; vide = fonctionnalité désactivée, sans erreur 500.
 */
class GitTokenCipher
{
    private ?string $key;

    public function __construct(string $gitTokenKey)
    {
        // Hash de la variable : accepte n'importe quelle chaîne et donne toujours 32 octets
        $this->key = $gitTokenKey === '' ? null : sodium_crypto_generichash($gitTokenKey, '', SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
    }

    public function isConfigured(): bool
    {
        return $this->key !== null;
    }

    public function encrypt(string $token): string
    {
        if ($this->key === null) {
            throw new \LogicException('GIT_TOKEN_KEY n\'est pas configurée.');
        }

        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        return base64_encode($nonce . sodium_crypto_secretbox($token, $nonce, $this->key));
    }

    /** null si la clé manque, a changé, ou si la valeur stockée est altérée. */
    public function decrypt(string $stored): ?string
    {
        $raw = base64_decode($stored, true);
        if ($this->key === null || $raw === false || strlen($raw) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
            return null;
        }

        $token = sodium_crypto_secretbox_open(
            substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
            substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
            $this->key,
        );

        return $token === false ? null : $token;
    }
}
