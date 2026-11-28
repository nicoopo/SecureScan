<?php

namespace App\Tests\Functional;

use PHPUnit\Framework\Attributes\DataProvider;

final class RouteSmokeTest extends FunctionalTestCase
{
    public static function publicRoutes(): iterable
    {
        yield ['/login'];
        yield ['/register'];
        yield ['/forgot-password'];
    }

    public static function protectedRoutes(): iterable
    {
        yield ['/'];
        yield ['/scan'];
        yield ['/scan/new'];
        yield ['/report'];
        yield ['/admin'];
    }

    #[DataProvider('publicRoutes')]
    public function testPublicRouteIsReachableAnonymously(string $url): void
    {
        $this->client->request('GET', $url);

        self::assertResponseIsSuccessful();
    }

    #[DataProvider('protectedRoutes')]
    public function testProtectedRouteRedirectsToLogin(string $url): void
    {
        $this->client->request('GET', $url);

        self::assertResponseRedirects('/login');
    }

    public function testUserPagesRenderWhenLoggedIn(): void
    {
        $this->client->loginUser($this->createUser('a@test.local'));

        foreach (['/', '/scan', '/scan/new', '/report'] as $url) {
            $this->client->request('GET', $url);
            self::assertResponseIsSuccessful($url);
        }
    }
}
