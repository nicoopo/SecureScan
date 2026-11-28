<?php

namespace App\Tests\Functional;

use App\Entity\Project;
use App\Entity\Scan;
use App\Message\RunScanMessage;
use Doctrine\ORM\EntityManagerInterface;

final class RescanTest extends FunctionalTestCase
{
    public function testRescanOfGitProjectCreatesScanAndForcesFreshClone(): void
    {
        $owner = $this->createUser('a@test.local');
        $scan = $this->scanWithLocalPath($owner, Project::SOURCE_GIT);
        $this->client->loginUser($owner);

        $this->rescan($scan, $this->csrfToken($scan));

        $scans = $this->scansOf($scan->getProject());
        self::assertCount(2, $scans);
        $newScan = $scans[1];
        self::assertResponseRedirects('/scan/'.$newScan->getId());
        self::assertSame(Scan::STATUS_PENDING, $newScan->getStatus());
        self::assertNull($newScan->getProject()->getLocalPath(), 'le dépôt Git doit être recloné');

        $sent = static::getContainer()->get('messenger.transport.async')->getSent();
        self::assertCount(1, $sent);
        self::assertInstanceOf(RunScanMessage::class, $sent[0]->getMessage());
        self::assertSame($newScan->getId(), $sent[0]->getMessage()->getScanId());
    }

    public function testRescanOfZipProjectKeepsExtractedCode(): void
    {
        $owner = $this->createUser('a@test.local');
        $scan = $this->scanWithLocalPath($owner, Project::SOURCE_ZIP);
        $this->client->loginUser($owner);

        $this->rescan($scan, $this->csrfToken($scan));

        $scans = $this->scansOf($scan->getProject());
        self::assertCount(2, $scans);
        self::assertSame('/chemin/du/code', $scans[1]->getProject()->getLocalPath());
    }

    public function testRescanWithoutCsrfTokenIsRefused(): void
    {
        $owner = $this->createUser('a@test.local');
        $scan = $this->doneScan($owner);
        $this->client->loginUser($owner);

        $this->rescan($scan, 'invalide');

        self::assertResponseStatusCodeSame(403);
        self::assertCount(1, $this->scansOf($scan->getProject()));
    }

    public function testUserCannotRescanAnotherUsersProject(): void
    {
        $scanOfA = $this->doneScan($this->createUser('a@test.local'));
        $userB = $this->createUser('b@test.local');
        $ownScanOfB = $this->doneScan($userB);
        $this->client->loginUser($userB);

        $this->rescan($scanOfA, $this->csrfToken($ownScanOfB));

        self::assertResponseStatusCodeSame(403);
        self::assertCount(1, $this->scansOf($scanOfA->getProject()));
    }

    public function testRescanIsRefusedWhileAnotherScanOfTheUserIsRunning(): void
    {
        $owner = $this->createUser('a@test.local');
        $scan = $this->doneScan($owner);
        $this->createScan($owner); // autre projet, scan encore en attente
        $this->client->loginUser($owner);

        $this->rescan($scan, $this->csrfToken($scan));

        self::assertResponseRedirects('/scan');
        self::assertCount(1, $this->scansOf($scan->getProject()));
        $this->client->followRedirect();
        self::assertSelectorTextContains('[role="alert"]', 'déjà en cours');
        self::assertCount(0, static::getContainer()->get('messenger.transport.async')->getSent());
    }

    public function testRescanDeletesTheOldCloneWhenItHoldsNoFixBranch(): void
    {
        $owner = $this->createUser('a@test.local');
        $scan = $this->scanWithCloneOnDisk($owner, fixBranch: null);
        $oldClone = $scan->getProject()->getLocalPath();
        $this->client->loginUser($owner);

        $this->rescan($scan, $this->csrfToken($scan));

        self::assertDirectoryDoesNotExist($oldClone);
    }

    public function testRescanKeepsAnOldCloneThatHoldsAFixBranch(): void
    {
        $owner = $this->createUser('a@test.local');
        // Corrections acceptées sur ce clone, peut-être pas encore poussées : on ne les perd pas
        $scan = $this->scanWithCloneOnDisk($owner, fixBranch: 'fix/securescan-1');
        $oldClone = $scan->getProject()->getLocalPath();
        $this->client->loginUser($owner);

        $this->rescan($scan, $this->csrfToken($scan));

        self::assertDirectoryExists($oldClone);
        (new \Symfony\Component\Filesystem\Filesystem())->remove($oldClone);
    }

    /** Clone Git réel sur le disque, dans app.projects_dir (le cache en test). */
    private function scanWithCloneOnDisk($owner, ?string $fixBranch): Scan
    {
        $clone = static::getContainer()->getParameter('app.projects_dir') . '/project_' . bin2hex(random_bytes(6));
        mkdir($clone . '/src', 0777, true);
        file_put_contents($clone . '/src/index.php', '<?php');
        $scan = $this->doneScan($owner)->setFixBranch($fixBranch);
        $scan->getProject()->setSource(Project::SOURCE_GIT)->setLocalPath($clone);
        $this->em->flush();

        return $scan;
    }

    public function testAScanStuckForMoreThanAnHourDoesNotBlock(): void
    {
        $owner = $this->createUser('a@test.local');
        $scan = $this->doneScan($owner);
        $stuck = $this->createScan($owner); // worker arrêté en plein scan : reste « pending » pour toujours
        $this->em->createQuery('UPDATE App\Entity\Scan s SET s.startedAt = :old WHERE s.id = :id')
            ->setParameters(['old' => new \DateTimeImmutable('-2 hours'), 'id' => $stuck->getId()])
            ->execute();
        $this->client->loginUser($owner);

        $this->rescan($scan, $this->csrfToken($scan));

        self::assertCount(2, $this->scansOf($scan->getProject()));
    }

    public function testRescanButtonIsShownOnScanList(): void
    {
        $owner = $this->createUser('a@test.local');
        $scan = $this->doneScan($owner);
        $this->client->loginUser($owner);
        $this->em->clear(); // sinon /scan relit $owner en mémoire, dont la collection projects est vide

        $this->client->request('GET', '/scan');

        self::assertSelectorExists('form[action="/scan/'.$scan->getId().'/rescan"] button');
    }

    private function scanWithLocalPath($owner, string $source): Scan
    {
        $scan = $this->doneScan($owner);
        $scan->getProject()->setSource($source)->setLocalPath('/chemin/du/code');
        $this->em->flush();

        return $scan;
    }

    /** Le bouton n'est affiché que pour un scan terminé. */
    private function doneScan($owner): Scan
    {
        $scan = $this->createScan($owner)->setStatus(Scan::STATUS_DONE);
        $this->em->flush();

        return $scan;
    }

    private function csrfToken(Scan $scan): string
    {
        $crawler = $this->client->request('GET', '/scan/'.$scan->getId());

        return $crawler->filter('form[action$="/rescan"] input[name="_token"]')->attr('value');
    }

    private function rescan(Scan $scan, string $csrfToken): void
    {
        $this->client->request('POST', '/scan/'.$scan->getId().'/rescan', ['_token' => $csrfToken]);
    }

    /** @return list<Scan> scans du projet, du plus ancien au plus récent */
    private function scansOf(Project $project): array
    {
        $em = static::getContainer()->get(EntityManagerInterface::class);
        $em->clear();

        return $em->getRepository(Scan::class)->findBy(['project' => $project->getId()], ['id' => 'ASC']);
    }
}
