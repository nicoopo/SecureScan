<?php

namespace App\Controller;

use App\Entity\User;
use App\Form\GitCredentialsType;
use App\Service\GitTokenCipher;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\Form\FormError;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

final class ProfileController extends AbstractController
{
    #[Route('/profile', name: 'app_profile')]
    public function index(Request $request, EntityManagerInterface $em, GitTokenCipher $cipher): Response
    {
        /** @var User $user */
        $user = $this->getUser();
        $form = $this->createForm(GitCredentialsType::class, $user);
        $form->handleRequest($request);

        if ($form->isSubmitted() && $form->isValid()) {
            // Champ vide = on garde le token déjà enregistré
            $token = trim((string) $form->get('gitToken')->getData());
            if ($token !== '') {
                if ($cipher->isConfigured()) {
                    $user->setGitToken($cipher->encrypt($token));
                } else {
                    $form->get('gitToken')->addError(new FormError('Enregistrement impossible : GIT_TOKEN_KEY n\'est pas configurée sur le serveur.'));
                }
            }

            if ($form->isValid()) {
                $em->flush();
                $this->addFlash('success', 'Identifiants Git enregistrés.');

                return $this->redirectToRoute('app_profile');
            }
        }

        return $this->render('profile/index.html.twig', [
            'form' => $form,
        ]);
    }

    #[Route('/profile/git-token/delete', name: 'app_profile_git_token_delete', methods: ['POST'])]
    public function deleteGitToken(Request $request, EntityManagerInterface $em): Response
    {
        if (!$this->isCsrfTokenValid('delete_git_token', $request->request->getString('_token'))) {
            throw $this->createAccessDeniedException('Jeton CSRF invalide.');
        }

        /** @var User $user */
        $user = $this->getUser();
        $user->setGitToken(null);
        $em->flush();
        $this->addFlash('success', 'Token Git supprimé.');

        return $this->redirectToRoute('app_profile');
    }
}
