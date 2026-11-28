<?php

namespace App\Tests\Functional;

use App\Entity\Project;
use Symfony\Component\HttpFoundation\File\UploadedFile;

final class ZipUploadTest extends FunctionalTestCase
{
    public function testFileThatIsNotAZipIsRejected(): void
    {
        $this->client->loginUser($this->createUser('a@test.local'));
        // Extension .zip, contenu PHP : le type est vérifié sur le contenu
        $fake = tempnam(sys_get_temp_dir(), 'fake');
        file_put_contents($fake, '<?php system($_GET["c"]);');

        $this->client->request('GET', '/scan/new');
        $this->client->submitForm("Lancer l'analyse", [
            'project[name]' => 'Faux ZIP',
            'project[source]' => Project::SOURCE_ZIP,
            'project[zipFile]' => new UploadedFile($fake, 'projet.zip', 'application/zip', test: true),
        ]);

        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('body', 'Le fichier doit être une archive ZIP.');
        self::assertSame(0, $this->em->getRepository(Project::class)->count([]));
    }

    public function testValidZipIsStoredInTheConfiguredUploadsDir(): void
    {
        $this->client->loginUser($this->createUser('a@test.local'));
        $zipPath = tempnam(sys_get_temp_dir(), 'zip');
        $zip = new \ZipArchive();
        $zip->open($zipPath, \ZipArchive::OVERWRITE);
        $zip->addFromString('index.php', '<?php echo 1;');
        $zip->close();

        $this->client->request('GET', '/scan/new');
        $this->client->submitForm("Lancer l'analyse", [
            'project[name]' => 'Vrai ZIP',
            'project[source]' => Project::SOURCE_ZIP,
            'project[zipFile]' => new UploadedFile($zipPath, 'projet.zip', 'application/zip', test: true),
        ]);

        self::assertResponseRedirects();
        $stored = $this->em->getRepository(Project::class)->findOneBy(['name' => 'Vrai ZIP'])?->getZipPath();
        $uploadsDir = static::getContainer()->getParameter('app.uploads_dir');
        // Chemin issu du paramètre (ici le cache de test), plus de /var/www/html en dur (#61)
        self::assertStringStartsWith($uploadsDir . '/', (string) $stored);
        self::assertFileExists($stored);
        @unlink($stored);
    }
}
