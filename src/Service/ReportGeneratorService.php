<?php


namespace App\Service;

use App\Entity\Scan;
use App\Entity\ScanReport;
use Doctrine\ORM\EntityManagerInterface;
use Dompdf\Dompdf;
use Dompdf\Options;
use Twig\Environment;

class ReportGeneratorService
{
    public function __construct(
        private Environment $twig,
        private EntityManagerInterface $em,
    ) {}

    public function generate(Scan $scan): string
    {
        $html = $this->twig->render('report/pdf.html.twig', [
            'scan' => $scan,
        ]);

        $options = new Options();
        $options->set('defaultFont', 'DejaVu Sans');
        $options->set('isHtml5ParserEnabled', true);

        $dompdf = new Dompdf($options);
        $dompdf->loadHtml($html);
        $dompdf->setPaper('A4', 'portrait');
        $dompdf->render();

        $pdfContent = $dompdf->output();

        // Le PDF n'est plus écrit sur disque : dans public/reports/, nginx le servait à n'importe qui, sans
        // connexion, sous un nom devinable (id du scan + heure). Il n'est envoyé qu'à son propriétaire.
        $report = $scan->getReport() ?? new ScanReport();
        $report->setScan($scan);
        $scan->setReport($report);
        $this->em->persist($report);
        $this->em->flush();

        return $pdfContent;
    }
}
