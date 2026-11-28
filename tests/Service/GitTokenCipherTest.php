<?php

namespace App\Tests\Service;

use App\Service\GitTokenCipher;
use PHPUnit\Framework\TestCase;

class GitTokenCipherTest extends TestCase
{
    public function testEncryptsAndDecryptsWithoutStoringPlainText(): void
    {
        $cipher = new GitTokenCipher('une-cle');

        $stored = $cipher->encrypt('ghp_secret123');

        $this->assertStringNotContainsString('ghp_secret123', $stored);
        $this->assertSame('ghp_secret123', $cipher->decrypt($stored));
    }

    public function testSameTokenGivesDifferentCiphertexts(): void
    {
        $cipher = new GitTokenCipher('une-cle');

        $this->assertNotSame($cipher->encrypt('ghp_secret123'), $cipher->encrypt('ghp_secret123'));
    }

    public function testWrongKeyOrTamperedValueGivesNull(): void
    {
        $stored = (new GitTokenCipher('une-cle'))->encrypt('ghp_secret123');
        $tampered = base64_encode(substr(base64_decode($stored), 0, -1) . 'x');

        $this->assertNull((new GitTokenCipher('autre-cle'))->decrypt($stored));
        $this->assertNull((new GitTokenCipher('une-cle'))->decrypt($tampered));
        $this->assertNull((new GitTokenCipher('une-cle'))->decrypt('pas du base64 !'));
    }

    public function testWithoutKeyNothingIsEncrypted(): void
    {
        $cipher = new GitTokenCipher('');

        $this->assertFalse($cipher->isConfigured());
        $this->assertNull($cipher->decrypt('abc'));
        $this->expectException(\LogicException::class);
        $cipher->encrypt('ghp_secret123');
    }
}
