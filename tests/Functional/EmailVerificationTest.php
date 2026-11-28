<?php

namespace App\Tests\Functional;

use App\Entity\Scan;
use App\Entity\User;

final class EmailVerificationTest extends FunctionalTestCase
{
    public function testRegistrationSendsLinkThatVerifiesTheAccount(): void
    {
        $this->register('jean@test.local');

        self::assertQueuedEmailCount(1);
        self::assertEmailAddressContains(self::getMailerMessage(), 'to', 'jean@test.local');
        self::assertFalse($this->reloadedUser('jean@test.local')->isVerified(), 'pas vérifié avant le clic');

        // Lien ouvert ailleurs, sans session (autre navigateur, téléphone)
        $this->client->getCookieJar()->clear();
        $this->client->request('GET', $this->linkFromLastEmail());

        self::assertResponseRedirects('/');
        self::assertTrue($this->reloadedUser('jean@test.local')->isVerified());
    }

    public function testTamperedLinkDoesNotVerify(): void
    {
        $this->register('jean@test.local');
        $link = preg_replace('/signature=[^&]+/', 'signature=falsifiee', $this->linkFromLastEmail());

        $this->client->request('GET', $link);

        self::assertResponseRedirects('/register');
        self::assertFalse($this->reloadedUser('jean@test.local')->isVerified());
    }

    public function testUnverifiedUserCanLogInButCannotScan(): void
    {
        $user = $this->createUser('a@test.local', verified: false);
        $scan = $this->createScan($user)->setStatus(Scan::STATUS_DONE);
        $this->em->flush();
        $this->client->loginUser($user);

        $this->client->request('GET', '/');
        self::assertResponseIsSuccessful();
        self::assertSelectorExists('[data-verify-email-banner]');

        $this->client->request('GET', '/scan/new');
        self::assertResponseRedirects('/');

        $crawler = $this->client->request('GET', '/scan/'.$scan->getId());
        self::assertResponseIsSuccessful();
        self::assertCount(0, $crawler->filter('form[action$="/rescan"]'), 'pas de bouton Rescanner');
        $this->client->request('POST', '/scan/'.$scan->getId().'/rescan', ['_token' => 'peu importe']);
        self::assertResponseStatusCodeSame(403);
    }

    public function testLinkCanBeResent(): void
    {
        $this->client->loginUser($this->createUser('a@test.local', verified: false));

        $crawler = $this->client->request('GET', '/');
        $this->client->submit($crawler->selectButton('Renvoyer le lien')->form());

        self::assertQueuedEmailCount(1);
        self::assertResponseRedirects('/');
    }

    public function testVerifiedUserSeesNoBanner(): void
    {
        $this->client->loginUser($this->createUser('a@test.local'));

        $this->client->request('GET', '/');

        self::assertSelectorNotExists('[data-verify-email-banner]');
    }

    private function register(string $email): void
    {
        $this->client->request('GET', '/register');
        $this->client->submitForm('Créer votre compte', [
            'registration_form[fullName]' => 'Jean Dupont',
            'registration_form[email]' => $email,
            'registration_form[plainPassword]' => 'motdepasse-solide',
            'registration_form[agreeTerms]' => true,
        ]);
    }

    private function linkFromLastEmail(): string
    {
        preg_match('#href="([^"]+/verify/email[^"]+)"#', self::getMailerMessage()->getHtmlBody(), $m);
        self::assertNotEmpty($m, 'lien de confirmation absent de l\'email');

        return html_entity_decode($m[1]);
    }

    private function reloadedUser(string $email): User
    {
        $this->em->clear();

        return $this->em->getRepository(User::class)->findOneBy(['email' => $email]);
    }
}
