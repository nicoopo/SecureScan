<?php

namespace App\Tests\Functional;

use App\Entity\Project;
use App\Entity\Scan;
use App\Entity\User;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Tools\SchemaTool;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

/**
 * Base des tests fonctionnels : kernel complet, base SQLite recréée à chaque test.
 */
abstract class FunctionalTestCase extends WebTestCase
{
    protected KernelBrowser $client;
    protected EntityManagerInterface $em;

    protected function setUp(): void
    {
        $this->client = static::createClient();
        $this->em = static::getContainer()->get(EntityManagerInterface::class);

        $metadata = $this->em->getMetadataFactory()->getAllMetadata();
        $schemaTool = new SchemaTool($this->em);
        $schemaTool->dropSchema($metadata);
        $schemaTool->createSchema($metadata);
    }

    protected function createUser(string $email, bool $verified = true): User
    {
        $user = (new User())
            ->setEmail($email)
            ->setFullName('Test '.$email)
            ->setPassword('') // jamais vérifié : connexion via loginUser()
            ->setRoles(['ROLE_USER'])
            ->setIsVerified($verified);
        $this->em->persist($user);
        $this->em->flush();

        return $user;
    }

    protected function createScan(User $owner): Scan
    {
        $project = (new Project())->setOwner($owner)->setName('Projet de '.$owner->getEmail());
        $scan = new Scan();
        $project->addScan($scan);
        $this->em->persist($project);
        $this->em->persist($scan);
        $this->em->flush();

        return $scan;
    }
}
