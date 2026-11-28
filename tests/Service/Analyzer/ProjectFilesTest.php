<?php

namespace App\Tests\Service\Analyzer;

use App\Entity\Scan;
use App\Service\Analyzer\A03Analyzer;
use App\Service\Analyzer\ProjectFiles;

class ProjectFilesTest extends AnalyzerTestCase
{
    private string $outside;

    protected function setUp(): void
    {
        // Un « fichier du serveur » hors du projet, que des liens symboliques du dépôt pointent
        $this->outside = $this->createProject([
            'secret.env' => "DATABASE_URL=mysql://app:mot-de-passe-du-serveur@db/app\n",
            'config/packages/security.yaml' => "secret: valeur-du-serveur\n",
        ]);
    }

    public function testListsRegularFilesOnlyAndSkipsLinksAndThirdPartyDirs(): void
    {
        $project = $this->createProject([
            'index.php' => '<?php',
            'src/app.js' => '//',
            'vendor/lib/a.php' => '<?php',
            'node_modules/pkg/b.js' => '//',
            '.git/config' => '[core]',
        ]);
        $this->link($this->outside . '/secret.env', $project . '/leak.php');
        $this->link($this->outside . '/config', $project . '/config');

        $this->assertSame(['index.php', 'src/app.js'], $this->relative($project, ProjectFiles::in($project)));
        $this->assertSame(['index.php'], $this->relative($project, ProjectFiles::in($project, ['php'])));
    }

    public function testIsInsideRejectsPathsThatEscapeThroughALink(): void
    {
        $project = $this->createProject(['composer.json' => '{}']);
        $this->link($this->outside . '/secret.env', $project . '/requirements.txt');
        $this->link($this->outside . '/config', $project . '/config');

        $this->assertTrue(ProjectFiles::isInside($project, $project . '/composer.json'));
        $this->assertFalse(ProjectFiles::isInside($project, $project . '/requirements.txt'), 'lien vers un fichier du serveur');
        $this->assertFalse(ProjectFiles::isInside($project, $project . '/config/packages/security.yaml'), 'fichier sous un dossier lié');
        $this->assertFalse(ProjectFiles::isInside($project, $project . '/absent.txt'));
    }

    public function testA03NeverShowsTheContentOfAFileOutsideTheProject(): void
    {
        $project = $this->createProject([]);
        // Avant : chaque ligne de requirements.txt sans « == » devenait le titre d'un constat
        $this->link($this->outside . '/secret.env', $project . '/requirements.txt');

        $findings = (new A03Analyzer())->analyze(new Scan(), $project);

        foreach ($findings as $finding) {
            $this->assertStringNotContainsString('mot-de-passe-du-serveur', $finding->getTitle() . $finding->getDescription());
        }
        $this->assertSame([], $findings);
    }

    private function link(string $target, string $link): void
    {
        if (!@symlink($target, $link)) {
            $this->markTestSkipped('Impossible de créer un lien symbolique sur ce système.');
        }
    }

    /** @return list<string> chemins relatifs, triés, avec des « / » */
    private function relative(string $project, iterable $paths): array
    {
        $relative = [];
        foreach ($paths as $path) {
            $relative[] = str_replace('\\', '/', substr($path, strlen($project) + 1));
        }
        sort($relative);

        return $relative;
    }
}
