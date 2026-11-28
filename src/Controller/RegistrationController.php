<?php
namespace App\Controller;

use App\Entity\User;
use App\Form\RegistrationFormType;
use App\Repository\UserRepository;
use App\Security\EmailVerifier;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Contracts\Translation\TranslatorInterface;
use SymfonyCasts\Bundle\VerifyEmail\Exception\VerifyEmailExceptionInterface;

class RegistrationController extends AbstractController
{
    #[Route('/register', name: 'app_register')]
    public function register(Request $request, UserPasswordHasherInterface $userPasswordHasher, Security $security, EntityManagerInterface $entityManager, EmailVerifier $emailVerifier): Response
    {
        $user = new User();
        $form = $this->createForm(RegistrationFormType::class, $user);
        $form->handleRequest($request);

        if ($form->isSubmitted() && $form->isValid()) {
            $plainPassword = $form->get('plainPassword')->getData();
            $user->setPassword($userPasswordHasher->hashPassword($user, $plainPassword));
            $user->setRoles(['ROLE_USER']);

            $entityManager->persist($user);
            $entityManager->flush();

            // Connecté mais non vérifié : peut se connecter, pas lancer de scan (voir ProjectVoter et ScanController)
            $emailVerifier->sendConfirmation($user);

            return $security->login($user, 'form_login', 'main');
        }

        return $this->render('pages/auth/register.html.twig', [
            'registrationForm' => $form,
        ]);
    }

    /** Lien reçu par email ; accessible sans être connecté (voir access_control). */
    #[Route('/verify/email', name: 'app_verify_email')]
    public function verifyEmail(Request $request, UserRepository $users, EmailVerifier $emailVerifier, EntityManagerInterface $em, TranslatorInterface $translator): Response
    {
        $user = $users->find($request->query->getInt('id'));
        if (!$user) {
            $this->addFlash('verify_email_error', 'Lien de confirmation invalide.');

            return $this->redirectToRoute('app_register');
        }

        try {
            $emailVerifier->confirm($request, $user);
        } catch (VerifyEmailExceptionInterface $e) {
            $this->addFlash('verify_email_error', $translator->trans($e->getReason(), [], 'VerifyEmailBundle', 'fr'));

            return $this->redirectToRoute('app_register');
        }

        $em->flush();
        $this->addFlash('verify_email', 'Adresse email confirmée : vous pouvez lancer des scans.');

        return $this->redirectToRoute('app_dashboard');
    }

    #[Route('/verify/resend', name: 'app_verify_resend', methods: ['POST'])]
    public function resend(Request $request, EmailVerifier $emailVerifier): Response
    {
        if (!$this->isCsrfTokenValid('verify_resend', $request->request->getString('_token'))) {
            throw $this->createAccessDeniedException('Jeton CSRF invalide.');
        }

        /** @var User $user */
        $user = $this->getUser();
        // shortcut: pas de limite de fréquence, ajouter un RateLimiter si le bouton est abusé
        if (!$user->isVerified()) {
            $emailVerifier->sendConfirmation($user);
            $this->addFlash('verify_email', 'Un nouveau lien de confirmation a été envoyé à ' . $user->getEmail() . '.');
        }

        return $this->redirectToRoute('app_dashboard');
    }
}
