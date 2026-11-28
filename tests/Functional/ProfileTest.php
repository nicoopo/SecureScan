<?php

namespace App\Tests\Functional;

use App\Entity\User;
use App\Service\GitTokenCipher;

final class ProfileTest extends FunctionalTestCase
{
    public function testTokenIsStoredEncryptedAndNeverShownAgain(): void
    {
        $this->client->loginUser($this->createUser('a@test.local'));

        $this->saveGitCredentials('moi', 'ghp_secret123');

        self::assertResponseRedirects('/profile');
        $user = $this->reloadedUser('a@test.local');
        self::assertSame('moi', $user->getGitUsername());
        self::assertNotSame('ghp_secret123', $user->getGitToken());
        self::assertSame('ghp_secret123', static::getContainer()->get(GitTokenCipher::class)->decrypt($user->getGitToken()));

        $this->client->request('GET', '/profile');
        self::assertSelectorTextContains('[data-git-token-status]', 'Token enregistré');
        self::assertStringNotContainsString('ghp_secret123', $this->client->getResponse()->getContent());
        self::assertStringNotContainsString($user->getGitToken(), $this->client->getResponse()->getContent());
    }

    public function testEmptyTokenFieldKeepsExistingToken(): void
    {
        $this->client->loginUser($this->createUser('a@test.local'));
        $this->saveGitCredentials('moi', 'ghp_secret123');
        $stored = $this->reloadedUser('a@test.local')->getGitToken();

        $this->saveGitCredentials('autre-nom', '');

        $user = $this->reloadedUser('a@test.local');
        self::assertSame('autre-nom', $user->getGitUsername());
        self::assertSame($stored, $user->getGitToken());
    }

    public function testTokenCanBeDeleted(): void
    {
        $this->client->loginUser($this->createUser('a@test.local'));
        $this->saveGitCredentials('moi', 'ghp_secret123');

        $crawler = $this->client->request('GET', '/profile');
        $this->client->submit($crawler->selectButton('Supprimer le token')->form());

        self::assertResponseRedirects('/profile');
        self::assertNull($this->reloadedUser('a@test.local')->getGitToken());
    }

    public function testDeleteWithoutCsrfTokenIsRefused(): void
    {
        $this->client->loginUser($this->createUser('a@test.local'));
        $this->saveGitCredentials('moi', 'ghp_secret123');

        $this->client->request('POST', '/profile/git-token/delete', ['_token' => 'invalide']);

        self::assertResponseStatusCodeSame(403);
        self::assertNotNull($this->reloadedUser('a@test.local')->getGitToken());
    }

    private function saveGitCredentials(string $username, string $token): void
    {
        $this->client->request('GET', '/profile');
        $this->client->submitForm('Enregistrer', [
            'git_credentials[gitUsername]' => $username,
            'git_credentials[gitToken]' => $token,
        ]);
    }

    private function reloadedUser(string $email): User
    {
        $this->em->clear();

        return $this->em->getRepository(User::class)->findOneBy(['email' => $email]);
    }
}
