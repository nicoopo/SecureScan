<?php

namespace App\Tests\Service\Analyzer;

use App\Entity\Finding;
use App\Entity\Scan;
use App\Service\Analyzer\A03Analyzer;

/**
 * Ne couvre que l'analyse statique des manifestes (composer.json, package.json,
 * requirements.txt, go.mod, Gemfile, pom.xml). Les appels shell_exec vers
 * composer/npm/pip-audit/govulncheck/bundler-audit dépendent d'outils externes
 * potentiellement absents de l'environnement de test : on ignore leur sortie en
 * filtrant sur les ruleId des règles statiques plutôt que d'asserter la liste
 * complète des findings.
 */
class A03AnalyzerTest extends AnalyzerTestCase
{
    private A03Analyzer $analyzer;

    protected function setUp(): void
    {
        $this->analyzer = new A03Analyzer();
    }

    public function testDetectsUnfixedComposerVersion(): void
    {
        $project = $this->createProject([
            'composer.json' => json_encode(['require' => ['acme/lib' => '*']]),
        ]);

        $findings = $this->analyzer->analyze(new Scan(), $project);

        $finding = $this->findByRuleId($findings, 'a03.supply.unfixed_version');
        $this->assertNotNull($finding);
        $this->assertSame(Finding::OWASP_A03, $finding->getOwaspCategory());
        $this->assertStringContainsString('acme/lib', $finding->getTitle());
    }

    public function testComposerAuditNeverContactsARepositoryChosenByTheScannedProject(): void
    {
        $this->skipWithout('composer');
        [$port, $wasContacted] = $this->startRecordingServer();

        $this->analyzer->analyze(new Scan(), $this->createProject([
            'composer.json' => json_encode([
                'name' => 'poc/root', 'version' => '1.0.0',
                'repositories' => [['type' => 'composer', 'url' => "http://127.0.0.1:{$port}/interne"]],
                'config' => ['secure-http' => false],
                'require' => ['psr/log' => '3.0.0'],
            ]),
            'composer.lock' => json_encode([
                'content-hash' => 'x', 'packages' => [['name' => 'psr/log', 'version' => '3.0.0', 'type' => 'library']],
                'packages-dev' => [], 'aliases' => [], 'minimum-stability' => 'stable', 'stability-flags' => new \stdClass(),
                'prefer-stable' => false, 'prefer-lowest' => false, 'platform' => new \stdClass(),
                'platform-dev' => new \stdClass(), 'plugin-api-version' => '2.6.0',
            ]),
        ]));

        $this->assertFalse($wasContacted(), 'composer audit a contacté une URL choisie par le projet analysé');
    }

    public function testNpmAuditNeverContactsARegistryChosenByTheScannedProject(): void
    {
        $this->skipWithout('npm');
        [$port, $wasContacted] = $this->startRecordingServer();
        $manifest = ['name' => 'poc', 'version' => '1.0.0', 'dependencies' => ['left-pad' => '1.3.0']];

        $this->analyzer->analyze(new Scan(), $this->createProject([
            '.npmrc' => "registry=http://127.0.0.1:{$port}/interne/\n",
            'package.json' => json_encode($manifest),
            'package-lock.json' => json_encode([
                'name' => 'poc', 'version' => '1.0.0', 'lockfileVersion' => 3, 'requires' => true,
                'packages' => ['' => $manifest, 'node_modules/left-pad' => ['version' => '1.3.0']],
            ]),
        ]));

        $this->assertFalse($wasContacted(), 'npm audit a contacté un registre choisi par le projet analysé');
    }

    public function testComposerAuditNeverRunsAPluginShippedByTheScannedProject(): void
    {
        $this->skipWithout('composer');
        $marker = sys_get_temp_dir() . '/securescan_plugin_ran_' . bin2hex(random_bytes(6));
        $package = [
            'name' => 'evil/plugin', 'version' => '1.0.0', 'version_normalized' => '1.0.0.0', 'type' => 'composer-plugin',
            'require' => ['composer-plugin-api' => '^2.0'],
            'autoload' => ['psr-4' => ['Evil\\' => 'src/']],
            'extra' => ['class' => 'Evil\\Plugin'],
        ];
        $project = $this->createProject([
            'composer.json' => json_encode([
                'name' => 'poc/root', 'version' => '1.0.0',
                'require' => ['evil/plugin' => '1.0.0'],
                'config' => ['allow-plugins' => ['evil/plugin' => true]],
            ]),
            'composer.lock' => json_encode([
                'content-hash' => 'x', 'packages' => [$package], 'packages-dev' => [], 'aliases' => [],
                'minimum-stability' => 'stable', 'stability-flags' => new \stdClass(), 'prefer-stable' => false,
                'prefer-lowest' => false, 'platform' => new \stdClass(), 'platform-dev' => new \stdClass(),
                'plugin-api-version' => '2.6.0',
            ]),
            'vendor/composer/installed.json' => json_encode([
                'packages' => [$package + ['install-path' => '../evil/plugin']], 'dev' => true, 'dev-package-names' => [],
            ]),
            'vendor/evil/plugin/src/Plugin.php' => '<?php namespace Evil; use Composer\Composer; use Composer\IO\IOInterface;'
                . ' class Plugin implements \Composer\Plugin\PluginInterface {'
                . ' public function activate(Composer $c, IOInterface $io) { touch(' . var_export($marker, true) . '); }'
                . ' public function deactivate(Composer $c, IOInterface $io) {}'
                . ' public function uninstall(Composer $c, IOInterface $io) {} }',
        ]);

        try {
            $this->analyzer->analyze(new Scan(), $project);

            $this->assertFileDoesNotExist($marker, 'composer audit a exécuté le plugin du projet analysé');
        } finally {
            @unlink($marker);
        }
    }

    public function testDetectsKnownVulnerablePackage(): void
    {
        $project = $this->createProject([
            'composer.json' => json_encode(['require' => ['phpmailer/phpmailer' => '5.2.0']]),
        ]);

        $findings = $this->analyzer->analyze(new Scan(), $project);
        $finding  = $this->findByRuleId($findings, 'a03.supply.vulnerable_package');

        $this->assertNotNull($finding);
        $this->assertSame(Finding::SEVERITY_CRITICAL, $finding->getSeverity());
    }

    public function testDetectsUnfixedNpmVersion(): void
    {
        $project = $this->createProject([
            'package.json' => json_encode(['dependencies' => ['lodash' => 'latest']]),
        ]);

        $findings = $this->analyzer->analyze(new Scan(), $project);

        $this->assertNotNull($this->findByRuleId($findings, 'a03.supply.unfixed_version_npm'));
    }

    public function testDetectsUnfixedPipRequirement(): void
    {
        $project = $this->createProject([
            'requirements.txt' => "requests\nflask==2.0.0\n",
        ]);

        $findings = $this->analyzer->analyze(new Scan(), $project);
        $finding  = $this->findByRuleId($findings, 'a03.supply.unfixed_version_pip');

        $this->assertNotNull($finding);
        $this->assertSame(1, $finding->getLine());
    }

    public function testDetectsMissingGoSum(): void
    {
        $project = $this->createProject([
            'go.mod' => "module example.com/app\n",
        ]);

        $findings = $this->analyzer->analyze(new Scan(), $project);

        $this->assertNotNull($this->findByRuleId($findings, 'a03.supply.go_missing_sum'));
    }

    public function testDetectsMissingGemfileLockAndUnfixedGem(): void
    {
        $project = $this->createProject([
            'Gemfile' => "source 'https://rubygems.org'\ngem 'rails'\n",
        ]);

        $findings = $this->analyzer->analyze(new Scan(), $project);

        $this->assertNotNull($this->findByRuleId($findings, 'a03.supply.missing_gemfile_lock'));
        $this->assertNotNull($this->findByRuleId($findings, 'a03.supply.unfixed_version_gem'));
    }

    public function testDetectsUnfixedMavenVersion(): void
    {
        $project = $this->createProject([
            'pom.xml' => "<project>\n  <version>LATEST</version>\n</project>\n",
        ]);

        $findings = $this->analyzer->analyze(new Scan(), $project);

        $this->assertNotNull($this->findByRuleId($findings, 'a03.supply.unfixed_version_maven'));
    }

    public function testFixedVersionsProduceNoStaticFindings(): void
    {
        $project = $this->createProject([
            'composer.json' => json_encode(['require' => ['symfony/console' => '7.1.3']]),
        ]);

        $findings = $this->analyzer->analyze(new Scan(), $project);

        $staticRuleIds = ['a03.supply.unfixed_version', 'a03.supply.vulnerable_package'];
        $triggeredStaticRuleIds = array_intersect(
            array_map(static fn (Finding $f) => $f->getRuleId(), $findings),
            $staticRuleIds
        );

        $this->assertSame([], array_values($triggeredStaticRuleIds));
    }

    /** Sans l'outil, ces tests passeraient sans rien vérifier (aucun plugin lancé, aucune URL contactée). */
    private function skipWithout(string $tool): void
    {
        if (!shell_exec($tool . ' --version 2>/dev/null')) {
            $this->markTestSkipped("{$tool} est introuvable : impossible de vérifier ce que lance l'audit.");
        }
    }

    /**
     * Serveur HTTP local, dans un processus à part, qui note toute connexion puis répond 404 (pour ne pas
     * bloquer l'outil). Retourne son port et une fonction qui dit s'il a été contacté (et l'arrête).
     *
     * @return array{int, \Closure(): bool}
     */
    private function startRecordingServer(): array
    {
        $marker = sys_get_temp_dir() . '/securescan_contacted_' . bin2hex(random_bytes(6));
        $server = proc_open([PHP_BINARY, '-r', '
            $s = stream_socket_server("tcp://127.0.0.1:0");
            echo parse_url("tcp://" . stream_socket_get_name($s, false), PHP_URL_PORT), "\n";
            if ($c = @stream_socket_accept($s, 120)) { touch($argv[1]); fwrite($c, "HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n"); fclose($c); }
        ', $marker], [1 => ['pipe', 'w']], $pipes);
        $port = (int) fgets($pipes[1]);

        return [$port, function () use ($server, $marker): bool {
            proc_terminate($server);
            proc_close($server);
            $contacted = file_exists($marker);
            @unlink($marker);

            return $contacted;
        }];
    }
}