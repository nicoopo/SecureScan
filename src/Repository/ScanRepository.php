<?php

namespace App\Repository;

use App\Entity\Scan;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * @extends ServiceEntityRepository<Scan>
 */
class ScanRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, Scan::class);
    }

    /**
     * Un scan en attente ou en cours de cet utilisateur, lancé il y a moins d'une heure.
     * La limite d'âge évite qu'un scan bloqué (worker arrêté en plein travail) interdise tout nouveau scan.
     */
    public function hasActiveScan(UserInterface $user): bool
    {
        return (bool) $this->createQueryBuilder('s')
            ->select('1')
            ->join('s.project', 'p')
            ->where('p.owner = :user')
            ->andWhere('s.status IN (:active)')
            ->andWhere('s.startedAt > :since')
            ->setParameter('user', $user)
            ->setParameter('active', [Scan::STATUS_PENDING, Scan::STATUS_RUNNING])
            ->setParameter('since', new \DateTimeImmutable('-1 hour'))
            ->setMaxResults(1)
            ->getQuery()
            ->getOneOrNullResult();
    }
    public function findByUser(UserInterface $user): array
    {
        return $this->createQueryBuilder('s')
            ->distinct()
            ->join('s.project', 'p')
            ->where('p.owner = :user')
            ->setParameter('user', $user)
            ->orderBy('s.startedAt', 'DESC')
            ->getQuery()
            ->getResult();
    }
}
