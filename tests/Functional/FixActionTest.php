<?php

namespace App\Tests\Functional;

use App\Entity\Finding;
use App\Entity\Fix;
use App\Entity\Scan;

final class FixActionTest extends FunctionalTestCase
{
    public function testAcceptingTheSameFixTwiceIsRefused(): void
    {
        [$scan, $fix] = $this->scanWithFix();
        $token = $this->csrfToken($scan);

        $this->post("/report/fix/{$fix->getId()}/accept", $token);
        self::assertResponseIsSuccessful();

        // Double clic : sans le contrôle, l'annotation serait insérée et commitée une seconde fois
        $this->post("/report/fix/{$fix->getId()}/accept", $token);
        self::assertResponseStatusCodeSame(409);
        self::assertSame('Ce fix a déjà été traité.', $this->json()['message']);
    }

    public function testAiFixIsGeneratedOnlyOnce(): void
    {
        [$scan, $fix] = $this->scanWithFix(Fix::TYPE_AI);

        $this->post("/report/fix/{$fix->getId()}/generate-ai", $this->csrfToken($scan));

        self::assertResponseStatusCodeSame(409);
        self::assertFalse($this->json()['success']);
    }

    /** @return array{Scan, Fix} */
    private function scanWithFix(string $type = Fix::TYPE_TEMPLATE): array
    {
        $owner = $this->createUser('a@test.local');
        $scan = $this->createScan($owner)->setStatus(Scan::STATUS_DONE);
        $finding = (new Finding())->setTool('securescan')->setOwaspCategory(Finding::OWASP_A05)->setTitle('Injection SQL');
        $fix = (new Fix())->setProposedCode('// correction')->setType($type);
        $finding->addFix($fix);
        $scan->addFinding($finding);
        $this->em->persist($finding);
        $this->em->persist($fix);
        $this->em->flush();
        $this->client->loginUser($owner);

        return [$scan, $fix];
    }

    private function csrfToken(Scan $scan): string
    {
        $crawler = $this->client->request('GET', '/report/' . $scan->getId());

        return $crawler->filter('[data-fix-modal-csrf-token-value]')->attr('data-fix-modal-csrf-token-value');
    }

    private function post(string $url, string $csrfToken): void
    {
        $this->client->request('POST', $url, server: ['HTTP_X_CSRF_TOKEN' => $csrfToken]);
    }

    private function json(): array
    {
        return json_decode($this->client->getResponse()->getContent(), true);
    }
}
