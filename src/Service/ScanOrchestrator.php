<?php

namespace App\Service;

use App\Entity\Scan;
use App\Service\Analyzer\A01Analyzer;
use App\Service\Analyzer\A02Analyzer;
use App\Service\Analyzer\A03Analyzer;
use App\Service\Analyzer\A04Analyzer;
use App\Service\Analyzer\A05Analyzer;
use App\Service\Analyzer\A06Analyzer;
use App\Service\Analyzer\A07Analyzer;
use App\Service\Analyzer\A08Analyzer;
use App\Service\Analyzer\A09Analyzer;
use App\Service\Analyzer\A010Analyzer;
use App\Service\Analyzer\SemgrepAnalyzer;
use App\Service\FixGeneratorService;
use App\Service\ProjectCloner;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Log\LoggerInterface;

class ScanOrchestrator
{
    public function __construct(
        private readonly A01Analyzer $a01Analyzer,
        private readonly A02Analyzer $a02Analyzer,
        private readonly A03Analyzer $a03Analyzer,
        private readonly A04Analyzer $a04Analyzer,
        private readonly A05Analyzer $a05Analyzer,
        private readonly A06Analyzer $a06Analyzer,
        private readonly A07Analyzer $a07Analyzer,
        private readonly A08Analyzer $a08Analyzer,
        private readonly A09Analyzer $a09Analyzer,
        private readonly A010Analyzer  $a010Analyzer,
        private readonly SemgrepAnalyzer $semgrepAnalyzer,
        private readonly ProjectCloner $cloner,
        private readonly FixGeneratorService $fixGenerator,
        private readonly EntityManagerInterface $em,
        private readonly LoggerInterface        $logger,
    ) {}

    public function run(Scan $scan): void
    {
        $projectPath = $scan->getProject()?->getLocalPath();

        if (!$projectPath || !is_dir($projectPath)) {
            try {
                $projectPath = $this->cloner->clone($scan->getProject());
            } catch (\Throwable $e) {
                // Sans ça le scan reste "pending" pour toujours et la page se recharge sans fin
                $scan->fail($e->getMessage());
                $this->em->flush();
                $this->logger->error('[ScanOrchestrator] Scan #{id} — échec de récupération du code : {message}', [
                    'id'      => $scan->getId(),
                    'message' => $e->getMessage(),
                ]);

                return;
            }
            $scan->getProject()->setLocalPath($projectPath);
            $this->em->flush();
        }

        if ($projectPath === null || !is_dir($projectPath)) {
            $scan->fail('Chemin du projet introuvable : ' . ($projectPath ?? 'null'));
            $this->em->flush();

            $this->logger->warning('[ScanOrchestrator] Scan #{id} — répertoire introuvable : {path}', [
                'id'   => $scan->getId(),
                'path' => $projectPath ?? 'null',
            ]);

            return;
        }

        $scan->getProject()->setLanguage($this->cloner->detectLanguage($projectPath));

        $scan->setStatus(Scan::STATUS_RUNNING);
        $this->em->flush();

        try {
            $findings = [
                ...$this->a01Analyzer->analyze($scan, $projectPath),
                ...$this->a02Analyzer->analyze($scan, $projectPath),
                ...$this->a03Analyzer->analyze($scan, $projectPath),
                ...$this->a04Analyzer->analyze($scan, $projectPath),
                ...$this->a05Analyzer->analyze($scan, $projectPath),
                ...$this->a06Analyzer->analyze($scan, $projectPath),
                ...$this->a07Analyzer->analyze($scan, $projectPath),
                ...$this->a08Analyzer->analyze($scan, $projectPath),
                ...$this->a09Analyzer->analyze($scan, $projectPath),
                ...$this->a010Analyzer->analyze($scan, $projectPath),
                ...$this->semgrepAnalyzer->analyze($scan, $projectPath),
            ];

            foreach ($findings as $finding) {
                $scan->addFinding($finding);
                $this->em->persist($finding);

                $fix = $this->fixGenerator->generate($finding);
                $this->em->persist($fix);
            }

            $scan->finish();

            $this->logger->info('[ScanOrchestrator] Scan #{id} terminé — {count} finding(s) détecté(s).', [
                'id'    => $scan->getId(),
                'count' => count($findings),
            ]);
        } catch (\Throwable $e) {
            $scan->fail($e->getMessage());

            $this->logger->error('[ScanOrchestrator] Erreur lors du scan #{id} : {message}', [
                'id'      => $scan->getId(),
                'message' => $e->getMessage(),
            ]);
        }

        $this->em->flush();
    }
}
