<?php

namespace App\Tests\Service;

use App\Entity\Finding;
use App\Entity\Fix;
use App\Entity\Project;
use App\Entity\Scan;
use App\Service\ReportGeneratorService;
use PHPUnit\Framework\TestCase;
use Twig\Environment;
use Twig\Loader\FilesystemLoader;

/**
 * Rend le vrai template `report/pdf.html.twig` avec un `Twig\Environment` autonome
 * (pas besoin du bridge Symfony : le template n'utilise que des filtres Twig core)
 * et un vrai Dompdf (déjà une dépendance réelle du projet). Aucune dépendance mockée.
 */
class ReportGeneratorServiceTest extends TestCase
{
    public function testGeneratesAPdfWithTheScanFindings(): void
    {
        $twig = new Environment(new FilesystemLoader(dirname(__DIR__, 2) . '/templates'));

        $pdfContent = (new ReportGeneratorService($twig))->generate($this->buildScan());

        $this->assertStringStartsWith('%PDF-', $pdfContent);
    }

    private function buildScan(): Scan
    {
        $project = new Project();
        $project->setRepositoryUrl('https://github.com/acme/demo')->setLanguage('php');

        $scan = new Scan();
        $scan->setProject($project);

        $critical = $this->buildFinding(Finding::SEVERITY_CRITICAL);
        $scan->addFinding($critical);

        $fixed = $this->buildFinding(Finding::SEVERITY_HIGH);
        $fix = new Fix();
        $fix->setProposedCode('fixed code')->accept();
        $fixed->addFix($fix);
        $scan->addFinding($fixed);

        return $scan;
    }

    private function buildFinding(string $severity): Finding
    {
        $finding = new Finding();
        $finding
            ->setTool('securescan')
            ->setSeverity($severity)
            ->setOwaspCategory(Finding::OWASP_A05)
            ->setRuleId('a05.injection.sql_raw')
            ->setTitle('Injection SQL')
            ->setDescription('Description de test.')
            ->setFilePath('db.php')
            ->setLine(12);

        return $finding;
    }
}
