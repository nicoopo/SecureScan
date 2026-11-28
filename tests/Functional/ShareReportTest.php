<?php

namespace App\Tests\Functional;

use App\Entity\Scan;

final class ShareReportTest extends FunctionalTestCase
{
    public function testOwnerGetsPublicLinkReadableAnonymously(): void
    {
        $owner = $this->createUser('a@test.local');
        $scan = $this->createScan($owner);
        $this->client->loginUser($owner);

        $url = $this->share($scan, $this->csrfTokenFromReport($scan));

        self::assertResponseIsSuccessful();
        self::assertMatchesRegularExpression('#/report/[0-9a-f]{32}/public$#', $url);

        $this->client->getCookieJar()->clear(); // plus de session : visiteur anonyme
        $this->client->request('GET', $url);

        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('h1', 'Projet de a@test.local');
        self::assertSelectorNotExists('a[href="/report/'.$scan->getId().'"]');
    }

    public function testNewLinkDisablesPreviousOne(): void
    {
        $owner = $this->createUser('a@test.local');
        $scan = $this->createScan($owner);
        $this->client->loginUser($owner);
        $token = $this->csrfTokenFromReport($scan);

        $first = $this->share($scan, $token);
        $second = $this->share($scan, $token);

        self::assertNotSame($first, $second);
        $this->client->request('GET', $first);
        self::assertResponseStatusCodeSame(404);
    }

    public function testUnknownTokenIs404(): void
    {
        $this->client->request('GET', '/report/'.str_repeat('0', 32).'/public');

        self::assertResponseStatusCodeSame(404);
    }

    public function testShareWithoutCsrfTokenIsRefused(): void
    {
        $owner = $this->createUser('a@test.local');
        $scan = $this->createScan($owner);
        $this->client->loginUser($owner);

        $this->share($scan, 'invalide');

        self::assertResponseStatusCodeSame(403);
        self::assertNull($this->reloadedScan($scan)->getShareToken());
    }

    public function testUserCannotShareAnotherUsersReport(): void
    {
        $scanOfA = $this->createScan($this->createUser('a@test.local'));
        $userB = $this->createUser('b@test.local');
        $ownScanOfB = $this->createScan($userB);
        $this->client->loginUser($userB);

        $this->share($scanOfA, $this->csrfTokenFromReport($ownScanOfB));

        self::assertResponseStatusCodeSame(403);
        self::assertNull($this->reloadedScan($scanOfA)->getShareToken());
    }

    private function csrfTokenFromReport(Scan $scan): string
    {
        $crawler = $this->client->request('GET', '/report/'.$scan->getId());

        return $crawler->filter('[data-share-report-csrf-token-value]')->attr('data-share-report-csrf-token-value');
    }

    /** Retourne l'URL du lien public si la requête a réussi. */
    private function share(Scan $scan, string $csrfToken): ?string
    {
        $this->client->request('POST', '/report/'.$scan->getId().'/share', server: ['HTTP_X_CSRF_TOKEN' => $csrfToken]);

        return json_decode($this->client->getResponse()->getContent(), true)['url'] ?? null;
    }

    private function reloadedScan(Scan $scan): Scan
    {
        $this->em->clear();

        return $this->em->find(Scan::class, $scan->getId());
    }
}
