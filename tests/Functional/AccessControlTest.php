<?php

namespace App\Tests\Functional;

use PHPUnit\Framework\Attributes\DataProvider;

final class AccessControlTest extends FunctionalTestCase
{
    public static function scanPages(): iterable
    {
        yield ['/scan/%d'];
        yield ['/report/%d'];
    }

    #[DataProvider('scanPages')]
    public function testUserCannotSeeAnotherUsersScan(string $pattern): void
    {
        $scanOfA = $this->createScan($this->createUser('a@test.local'));
        $this->client->loginUser($this->createUser('b@test.local'));

        $this->client->request('GET', sprintf($pattern, $scanOfA->getId()));

        self::assertResponseStatusCodeSame(403);
    }

    #[DataProvider('scanPages')]
    public function testOwnerCanSeeOwnScan(string $pattern): void
    {
        $owner = $this->createUser('a@test.local');
        $scan = $this->createScan($owner);
        $this->client->loginUser($owner);

        $this->client->request('GET', sprintf($pattern, $scan->getId()));

        self::assertResponseIsSuccessful();
    }
}
