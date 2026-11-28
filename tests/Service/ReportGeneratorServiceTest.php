<?php

namespace App\Tests\Service;

use App\Entity\Finding;
use App\Entity\Fix;
use App\Entity\Project;
use App\Entity\Scan;
use App\Entity\ScanReport;
use App\Service\ReportGeneratorService;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Twig\Environment;
use Twig\Loader\FilesystemLoader;

/**
 * Rend le vrai template `report/pdf.html.twig` avec un `Twig\Environment` autonome
 * (pas besoin du bridge Symfony : le template n'utilise que des filtres Twig core)
 * et un vrai Dompdf (déjà une dépendance réelle du projet) — seul l'EntityManager est mocké.
 */
#[AllowMockObjectsWithoutExpectations]
class ReportGeneratorServiceTest extends TestCase
{
    private EntityManagerInterface&MockObject $em;
    private ReportGeneratorService $service;

    protected function setUp(): void
    {
        $this->em = $this->createMock(EntityManagerInterface::class);
        $twig = new Environment(new FilesystemLoader(dirname(__DIR__, 2) . '/templates'));

        $this->service = new ReportGeneratorService($twig, $this->em);
    }

    public function testGeneratesAPdfAndPersistsANewScanReportWithoutAFile(): void
    {
        $scan = $this->buildScan();

        $this->em->expects($this->once())->method('persist')->with($this->isInstanceOf(ScanReport::class));
        $this->em->expects($this->once())->method('flush');

        $pdfContent = $this->service->generate($scan);

        $this->assertStringStartsWith('%PDF-', $pdfContent);
        $this->assertNotNull($scan->getReport());
        $this->assertSame($scan, $scan->getReport()->getScan());
        $this->assertNull($scan->getReport()->getPdfPath(), 'le PDF ne doit plus être écrit sur disque');
    }

    public function testReusesTheExistingScanReportOnRegeneration(): void
    {
        $scan = $this->buildScan();
        $this->service->generate($scan);
        $existingReport = $scan->getReport();

        $this->service->generate($scan);

        $this->assertSame($existingReport, $scan->getReport());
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
