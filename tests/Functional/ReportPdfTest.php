<?php

namespace App\Tests\Functional;

final class ReportPdfTest extends FunctionalTestCase
{
    public function testPdfIsSentToTheOwnerWithoutLeavingAPublicCopy(): void
    {
        $owner = $this->createUser('a@test.local');
        $scan = $this->createScan($owner);
        $this->client->loginUser($owner);
        $publicDir = static::getContainer()->getParameter('kernel.project_dir') . '/public';
        $filesBefore = $this->filesUnder($publicDir);

        $this->client->request('GET', '/report/' . $scan->getId() . '/pdf');

        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('Content-Type', 'application/pdf');
        // Une copie dans public/ serait servie par nginx à n'importe qui, sans connexion
        self::assertSame($filesBefore, $this->filesUnder($publicDir));
    }

    public function testOtherUserCannotDownloadThePdf(): void
    {
        $scanOfA = $this->createScan($this->createUser('a@test.local'));
        $this->client->loginUser($this->createUser('b@test.local'));

        $this->client->request('GET', '/report/' . $scanOfA->getId() . '/pdf');

        self::assertResponseStatusCodeSame(403);
    }

    /** @return list<string> fichiers de public/, hors assets compilés */
    private function filesUnder(string $dir): array
    {
        $files = [];
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS)) as $file) {
            if (!str_contains($file->getPathname(), DIRECTORY_SEPARATOR . 'assets' . DIRECTORY_SEPARATOR)) {
                $files[] = $file->getPathname();
            }
        }
        sort($files);

        return $files;
    }
}
