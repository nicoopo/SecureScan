<?php

namespace App\Tests\Service;

use App\Entity\Project;
use App\Service\ProjectCloner;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class ProjectClonerTest extends TestCase
{
    private ProjectCloner $cloner;

    /** @var string[] */
    private array $tempDirs = [];

    /** @var string[] dossiers des tests ZIP (sous-dossiers possibles) */
    private array $zipDirs = [];

    protected function setUp(): void
    {
        $this->cloner = new ProjectCloner();
    }

    protected function tearDown(): void
    {
        foreach ($this->tempDirs as $dir) {
            foreach (glob($dir . '/*') ?: [] as $file) {
                unlink($file);
            }
            rmdir($dir);
        }
        $this->tempDirs = [];

        foreach ($this->zipDirs as $dir) {
            $this->removeDir($dir);
        }
        $this->zipDirs = [];
    }

    #[DataProvider('markerFileProvider')]
    public function testDetectsLanguageFromMarkerFile(string $markerFile, string $expectedLanguage): void
    {
        $project = $this->createProjectWithFile($markerFile);

        $this->assertSame($expectedLanguage, $this->cloner->detectLanguage($project));
    }

    public static function markerFileProvider(): array
    {
        return [
            'composer.json'    => ['composer.json', Project::LANGUAGE_PHP],
            'package.json'     => ['package.json', Project::LANGUAGE_JAVASCRIPT],
            'requirements.txt' => ['requirements.txt', Project::LANGUAGE_PYTHON],
            'pyproject.toml'   => ['pyproject.toml', Project::LANGUAGE_PYTHON],
            'go.mod'           => ['go.mod', Project::LANGUAGE_GO],
            'Gemfile'          => ['Gemfile', Project::LANGUAGE_RUBY],
            'pom.xml'          => ['pom.xml', Project::LANGUAGE_JAVA],
            'build.gradle'     => ['build.gradle', Project::LANGUAGE_JAVA],
        ];
    }

    public function testComposerJsonTakesPrecedenceOverPackageJson(): void
    {
        $dir = sys_get_temp_dir() . '/securescan_test_' . bin2hex(random_bytes(8));
        mkdir($dir, 0777, true);
        $this->tempDirs[] = $dir;
        file_put_contents($dir . '/composer.json', '{}');
        file_put_contents($dir . '/package.json', '{}');

        $this->assertSame(Project::LANGUAGE_PHP, $this->cloner->detectLanguage($dir));
    }

    public function testReturnsUnknownWhenNoMarkerFilePresent(): void
    {
        $dir = sys_get_temp_dir() . '/securescan_test_' . bin2hex(random_bytes(8));
        mkdir($dir, 0777, true);
        $this->tempDirs[] = $dir;
        file_put_contents($dir . '/README.md', '# empty project');

        $this->assertSame(Project::LANGUAGE_UNKNOWN, $this->cloner->detectLanguage($dir));
    }

    #[DataProvider('unsafeRepositoryUrlProvider')]
    public function testRefusesNonHttpsRepositoryUrls(string $url): void
    {
        $workDir = sys_get_temp_dir() . '/securescan_test_' . bin2hex(random_bytes(8));
        $source  = sys_get_temp_dir() . '/securescan_src_' . bin2hex(random_bytes(8));
        mkdir($source, 0777, true);
        exec('git init -q ' . escapeshellarg($source));
        $project = (new Project())->setSource(Project::SOURCE_GIT)->setRepositoryUrl(str_replace('{src}', $source, $url));

        try {
            $this->expectException(\RuntimeException::class);
            (new ProjectCloner($workDir))->clone($project);
        } finally {
            $this->removeDir($workDir);
            $this->removeDir($source);
        }
    }

    public static function unsafeRepositoryUrlProvider(): array
    {
        return [
            'chemin local'       => ['{src}'],
            'file://'            => ['file://{src}'],
            'option git injectée' => ['--upload-pack=touch /tmp/pwned'],
            'ext::'              => ['ext::sh -c touch% /tmp/pwned'],
        ];
    }

    public function testExtractsValidZip(): void
    {
        $dest = $this->cloneZip(['composer.json' => '{}', 'src/index.php' => '<?php']);

        $this->assertFileExists($dest . '/src/index.php');
    }

    #[DataProvider('unsafeZipEntryProvider')]
    public function testRefusesZipEntryEscapingDestination(string $entryName): void
    {
        $this->expectExceptionMessage('chemin interdit');

        $this->cloneZip(['ok.php' => '<?php', $entryName => 'pwned']);
    }

    public static function unsafeZipEntryProvider(): array
    {
        return [
            'remontée ../'         => ['../evil.php'],
            'remontée au milieu'   => ['src/../../evil.php'],
            'antislash Windows'    => ['src\\..\\..\\evil.php'],
            'chemin absolu'        => ['/tmp/evil.php'],
            'lecteur Windows'      => ['C:/evil.php'],
        ];
    }

    public function testRefusesZipWithTooManyEntries(): void
    {
        $this->expectExceptionMessage('3 fichiers (maximum 2)');

        $this->cloneZip(['a' => '1', 'b' => '2', 'c' => '3'], maxEntries: 2);
    }

    public function testRefusesZipTooLargeOnceUncompressed(): void
    {
        $this->expectExceptionMessage('une fois décompressée');

        // 2 Mo de zéros : quelques Ko compressés, comme une petite « zip bomb »
        $this->cloneZip(['zeros.bin' => str_repeat("\0", 2 * 1024 * 1024)], maxBytes: 1024 * 1024);
    }

    /** @param array<string, string> $entries */
    private function cloneZip(array $entries, int $maxEntries = 20_000, int $maxBytes = 500 * 1024 * 1024): string
    {
        $base = sys_get_temp_dir() . '/securescan_zip_' . bin2hex(random_bytes(8));
        mkdir($base, 0777, true);
        $this->zipDirs[] = $base;

        $zipPath = $base . '/upload.zip';
        $zip = new \ZipArchive();
        $zip->open($zipPath, \ZipArchive::CREATE);
        foreach ($entries as $name => $content) {
            $zip->addFromString($name, $content);
        }
        $zip->close();

        $project = (new Project())->setSource(Project::SOURCE_ZIP)->setZipPath($zipPath);

        return (new ProjectCloner($base . '/work', $maxEntries, $maxBytes))->clone($project);
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) {
            @chmod($f->getPathname(), 0777);
            $f->isDir() ? rmdir($f->getPathname()) : unlink($f->getPathname());
        }
        rmdir($dir);
    }

    private function createProjectWithFile(string $markerFile): string
    {
        $dir = sys_get_temp_dir() . '/securescan_test_' . bin2hex(random_bytes(8));
        mkdir($dir, 0777, true);
        $this->tempDirs[] = $dir;
        file_put_contents($dir . '/' . $markerFile, '');

        return $dir;
    }
}