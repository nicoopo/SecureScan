<?php

namespace App\Tests\Functional;

use App\Entity\User;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;

final class LoginThrottlingTest extends FunctionalTestCase
{
    private const PASSWORD = 'mot-de-passe-correct';

    protected function setUp(): void
    {
        parent::setUp();
        // Formulaire de connexion envoyé sans JavaScript : le CSRF « stateless » se valide par l'en-tête Origin
        $this->client->setServerParameter('HTTP_ORIGIN', 'http://localhost');
    }

    public function testAccountIsBlockedAfterFiveFailedAttempts(): void
    {
        // Email unique : le compteur vit dans le cache, qui survit d'un lancement de la suite à l'autre
        $email = $this->createUserWithPassword();

        for ($i = 1; $i <= 5; $i++) {
            $this->login($email, 'mauvais-mot-de-passe');
            $this->client->followRedirect();
            self::assertSelectorTextContains('.alert-danger', 'Identifiants invalides');
        }

        // Le bon mot de passe est refusé tant que le blocage dure
        $this->login($email, self::PASSWORD);

        self::assertResponseRedirects('/login');
        $this->client->followRedirect();
        self::assertSelectorTextContains('.alert-danger', 'Plusieurs tentatives de connexion ont échoué');
        $this->client->request('GET', '/');
        self::assertResponseRedirects('/login');
    }

    public function testBlockingOneAccountDoesNotBlockAnother(): void
    {
        $blocked = $this->createUserWithPassword();
        $other = $this->createUserWithPassword();
        for ($i = 1; $i <= 5; $i++) {
            $this->login($blocked, 'mauvais-mot-de-passe');
        }

        $this->login($other, self::PASSWORD);

        self::assertResponseRedirects('/');
    }

    private function createUserWithPassword(): string
    {
        $email = 'throttle-' . bin2hex(random_bytes(6)) . '@test.local';
        $user = $this->createUser($email);
        $user->setPassword(static::getContainer()->get(UserPasswordHasherInterface::class)->hashPassword($user, self::PASSWORD));
        $this->em->flush();

        return $email;
    }

    private function login(string $email, string $password): void
    {
        $this->client->request('GET', '/login');
        $this->client->submitForm('Login', ['_username' => $email, '_password' => $password]);
    }
}
