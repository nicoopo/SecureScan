<?php
namespace App\Controller;

use App\Entity\Project;
use App\Entity\Scan;
use App\Form\ProjectType;
use App\Message\RunScanMessage;
use App\Repository\ScanRepository;
use App\Security\Voter\ProjectVoter;
use App\Service\ProjectCloner;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Messenger\MessageBusInterface;
use Symfony\Component\Routing\Attribute\Route;

final class ScanController extends AbstractController
{
    #[Route('/scan/new', name: 'app_scan_new')]
    public function new(
        Request $request,
        EntityManagerInterface $em,
        MessageBusInterface $bus,
        ScanRepository $scans,
        #[Autowire('%app.uploads_dir%')] string $uploadsDir,
    ): Response
    {
        if (!$this->getUser()->isVerified()) {
            $this->addFlash('verify_email', 'Confirmez votre adresse email pour lancer un scan.');

            return $this->redirectToRoute('app_dashboard');
        }

        $project = new Project();
        $project->setOwner($this->getUser()); // avant isValid() : owner est NotNull
        $form = $this->createForm(ProjectType::class, $project);
        $form->handleRequest($request);
        if ($form->isSubmitted() && $form->isValid()) {
            if ($scans->hasActiveScan($this->getUser())) {
                return $this->refuseWhileScanRuns();
            }
            $zipFile = $form->get('zipFile')->getData();
            if ($zipFile) {
                $project->setSource(Project::SOURCE_ZIP);
                $zipName = uniqid() . '.zip';
                $zipFile->move($uploadsDir, $zipName);
                $project->setZipPath($uploadsDir . '/' . $zipName);
            }
            $scan = new Scan();
            $project->addScan($scan);
            $em->persist($project);
            $em->persist($scan);
            $em->flush();
            $bus->dispatch(new RunScanMessage($scan->getId()));
            return $this->redirectToRoute('app_scan_detail', ['id' => $scan->getId()]);
        }
        return $this->render('scan/new.html.twig', [
            'form' => $form,
        ]);
    }

    #[Route('/scan/{id}/rescan', name: 'app_scan_rescan', methods: ['POST'])]
    public function rescan(Scan $scan, Request $request, EntityManagerInterface $em, MessageBusInterface $bus, ScanRepository $scans, ProjectCloner $cloner): Response
    {
        $project = $scan->getProject();
        $this->denyAccessUnlessGranted(ProjectVoter::SCAN, $project);
        if (!$this->isCsrfTokenValid('rescan'.$scan->getId(), $request->request->getString('_token'))) {
            throw $this->createAccessDeniedException('Jeton CSRF invalide.');
        }
        if ($scans->hasActiveScan($this->getUser())) {
            return $this->refuseWhileScanRuns();
        }

        // Dépôt Git : nouveau clone pour analyser le code à jour. ZIP : on garde le dossier extrait (corrections acceptées incluses).
        if ($project->getSource() === Project::SOURCE_GIT) {
            // L'ancien clone n'est supprimé que s'il ne porte aucune branche de corrections : sinon il peut
            // contenir des corrections acceptées mais pas encore poussées (#60)
            $hasFixBranch = $project->getScans()->exists(static fn ($i, Scan $s) => $s->getFixBranch() !== null);
            if (!$hasFixBranch) {
                $cloner->remove($project->getLocalPath());
            }
            $project->setLocalPath(null);
        }

        $newScan = new Scan();
        $project->addScan($newScan);
        $em->persist($newScan);
        $em->flush();
        $bus->dispatch(new RunScanMessage($newScan->getId()));

        return $this->redirectToRoute('app_scan_detail', ['id' => $newScan->getId()]);
    }

    /** Un seul worker traite les scans à la suite : un scan à la fois par utilisateur, pour ne pas bloquer les autres. */
    private function refuseWhileScanRuns(): Response
    {
        $this->addFlash('scan_refused', 'Un de vos scans est déjà en cours : attendez qu\'il se termine avant d\'en lancer un autre.');

        return $this->redirectToRoute('app_scan_list');
    }

    #[Route('/scan', name: 'app_scan_list')]
    public function list(EntityManagerInterface $em): Response
    {
        $scans = $em->getRepository(Scan::class)->findBy(
            ['project' => array_map(fn($p) => $p->getId(), $this->getUser()->getProjects()->toArray())],
            ['id' => 'DESC']
        );

        return $this->render('scan/list.html.twig', [
            'scans' => $scans,
        ]);
    }

    #[Route('/scan/{id}', name: 'app_scan_detail')]
    public function detail(int $id, EntityManagerInterface $em): Response
    {
        $scan = $em->getRepository(Scan::class)->find($id);

        if (!$scan) {
            throw $this->createNotFoundException('Scan introuvable');
        }
        $this->denyAccessUnlessGranted(ProjectVoter::VIEW, $scan->getProject());

        return $this->render('scan/detail.html.twig', [
            'scan' => $scan,
        ]);
    }
}
