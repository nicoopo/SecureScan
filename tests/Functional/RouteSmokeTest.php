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

    public function testAdminPagesRenderForAdmin(): void
    {
        $admin = $this->createUser('admin@test.local')->setRoles(['ROLE_ADMIN']);
        $this->createScan($admin);
        $this->em->flush();
        $this->client->loginUser($admin);

        $this->client->request('GET', '/admin');
        self::assertResponseRedirects('/admin/user'); // le dashboard ouvre la liste des utilisateurs

        foreach (['/admin/project', '/admin/scan', '/admin/finding', '/admin/fix', '/admin/scan-report', '/admin/user'] as $url) {
            $this->client->request('GET', $url);
            self::assertResponseIsSuccessful($url);
        }
    }

    public function testAdminPagesAreForbiddenForUser(): void
    {
        $this->client->loginUser($this->createUser('a@test.local'));

        $this->client->request('GET', '/admin');

        self::assertResponseStatusCodeSame(403);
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
