<?php

namespace App\Tests\Functional;

use App\Entity\User;

final class RegistrationTest extends FunctionalTestCase
{
    public function testPasswordShorterThan8CharactersIsRejected(): void
    {
        $this->client->request('GET', '/register');
        $this->client->submitForm('Créer votre compte', [
            'registration_form[fullName]' => 'Jean Dupont',
            'registration_form[email]' => 'jean@test.local',
            'registration_form[plainPassword]' => 'court',
            'registration_form[agreeTerms]' => true,
        ]);

        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('body', 'au moins 8 caractères');
        self::assertNull($this->em->getRepository(User::class)->findOneBy(['email' => 'jean@test.local']));
    }
}
