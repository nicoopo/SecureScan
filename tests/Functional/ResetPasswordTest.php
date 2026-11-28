<?php

namespace App\Tests\Functional;

use App\Entity\User;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;

final class ResetPasswordTest extends FunctionalTestCase
{
    public function testFullResetJourney(): void
    {
        $this->createUser('jean@test.local');

        $this->requestReset('jean@test.local');
        self::assertResponseRedirects('/reset-password/check-email');
        self::assertQueuedEmailCount(1);
        self::assertEmailAddressContains(self::getMailerMessage(), 'to', 'jean@test.local');
        $link = $this->linkFromLastEmail();

        // Le jeton quitte l'URL : il passe en session
        $this->client->request('GET', $link);
        self::assertResponseRedirects('/reset-password');
        $this->client->followRedirect();
        $this->client->submitForm('Changer le mot de passe', [
            'change_password_form[plainPassword][first]' => 'nouveau-mot-de-passe',
            'change_password_form[plainPassword][second]' => 'nouveau-mot-de-passe',
        ]);

        self::assertResponseRedirects('/login');
        $hasher = static::getContainer()->get(UserPasswordHasherInterface::class);
        self::assertTrue($hasher->isPasswordValid($this->reloadedUser('jean@test.local'), 'nouveau-mot-de-passe'));

        // Usage unique : le même lien ne marche plus
        $this->client->request('GET', $link);
        $this->client->followRedirect();
        self::assertResponseRedirects('/forgot-password');
    }

    public function testLinkUsesDefaultUriNotTheRequestHost(): void
    {
        $this->createUser('jean@test.local');

        // 127.0.0.1 est accepté par trusted_hosts (#114) mais diffère de DEFAULT_URI : seconde protection
        $this->client->request('GET', 'http://127.0.0.1/forgot-password');
        $this->client->submitForm('Envoyer le lien', ['reset_password_request_form[email]' => 'jean@test.local']);

        $link = $this->linkFromLastEmail();
        self::assertStringStartsWith(rtrim($_ENV['DEFAULT_URI'] ?? $_SERVER['DEFAULT_URI'], '/') . '/reset-password/', $link);
        self::assertStringNotContainsString('127.0.0.1', $link);
    }

    public function testForgedHostHeaderIsRejected(): void
    {
        $this->client->request('POST', 'http://site-malveillant.example/forgot-password', ['reset_password_request_form' => ['email' => 'jean@test.local']]);

        self::assertResponseStatusCodeSame(400);
        self::assertQueuedEmailCount(0);
    }

    public function testResponseIsTheSameWhetherTheAccountExistsOrNot(): void
    {
        $this->createUser('jean@test.local');

        $this->requestReset('jean@test.local');
        $existing = $this->client->followRedirect()->filter('[data-check-email]')->text();
        $this->requestReset('inconnu@test.local');
        $unknown = $this->client->followRedirect()->filter('[data-check-email]')->text();

        self::assertSame($existing, $unknown);
        self::assertQueuedEmailCount(0, message: 'compteur remis à zéro à chaque requête : aucun email pour le compte inconnu');
    }

    public function testSecondRequestWithinAnHourSendsNothing(): void
    {
        $this->createUser('jean@test.local');
        $this->requestReset('jean@test.local');

        $this->requestReset('jean@test.local');

        self::assertResponseRedirects('/reset-password/check-email');
        self::assertQueuedEmailCount(0);
    }

    public function testShortPasswordIsRefused(): void
    {
        $this->createUser('jean@test.local');
        $this->requestReset('jean@test.local');
        $this->client->request('GET', $this->linkFromLastEmail());
        $this->client->followRedirect();

        $this->client->submitForm('Changer le mot de passe', [
            'change_password_form[plainPassword][first]' => 'court',
            'change_password_form[plainPassword][second]' => 'court',
        ]);

        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('body', 'au moins 8 caractères');
    }

    public function testResetPageWithoutLinkIs404(): void
    {
        $this->client->request('GET', '/reset-password');

        self::assertResponseStatusCodeSame(404);
    }

    private function requestReset(string $email): void
    {
        $this->client->request('GET', '/forgot-password');
        $this->client->submitForm('Envoyer le lien', ['reset_password_request_form[email]' => $email]);
    }

    private function linkFromLastEmail(): string
    {
        preg_match('#href="([^"]+/reset-password/[^"]+)"#', self::getMailerMessage()->getHtmlBody(), $m);
        self::assertNotEmpty($m, 'lien de réinitialisation absent de l\'email');

        return html_entity_decode($m[1]);
    }

    private function reloadedUser(string $email): User
    {
        $this->em->clear();

        return $this->em->getRepository(User::class)->findOneBy(['email' => $email]);
    }
}
