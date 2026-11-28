<?php

namespace App\Controller;

use App\Entity\User;
use App\Form\ChangePasswordFormType;
use App\Form\ResetPasswordRequestFormType;
use App\Repository\UserRepository;
use App\Security\EmailVerifier;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bridge\Twig\Mime\TemplatedEmail;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Mailer\MailerInterface;
use Symfony\Component\Mime\Address;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Contracts\Translation\TranslatorInterface;
use SymfonyCasts\Bundle\ResetPassword\Exception\ResetPasswordExceptionInterface;
use SymfonyCasts\Bundle\ResetPassword\ResetPasswordHelperInterface;

class ForgotPasswordController extends AbstractController
{
    private const SESSION_TOKEN = 'reset_password_token';

    public function __construct(
        private readonly ResetPasswordHelperInterface $resetPasswordHelper,
        #[Autowire('%env(DEFAULT_URI)%')] private readonly string $defaultUri,
    ) {}

    #[Route('/forgot-password', name: 'app_forgot_password')]
    public function request(Request $request, UserRepository $users, MailerInterface $mailer): Response
    {
        $form = $this->createForm(ResetPasswordRequestFormType::class);
        $form->handleRequest($request);

        if ($form->isSubmitted() && $form->isValid()) {
            $user = $users->findOneBy(['email' => $form->get('email')->getData()]);

            // Compte inconnu, demande trop rapprochée : on n'envoie rien, mais la réponse reste la même (pas d'énumération)
            if ($user) {
                try {
                    $resetToken = $this->resetPasswordHelper->generateResetToken($user);
                    $mailer->send((new TemplatedEmail())
                        ->from(new Address(EmailVerifier::FROM, 'SecureScan'))
                        ->to($user->getEmail())
                        ->subject('Réinitialisation de votre mot de passe')
                        ->htmlTemplate('reset_password/email.html.twig')
                        ->context([
                            // Hôte tiré de DEFAULT_URI, jamais de la requête : un en-tête Host piégé enverrait sinon le jeton
                            // de la victime vers le site de l'attaquant. Construit ici car le worker qui rend l'email n'a pas de requête.
                            'resetUrl' => rtrim($this->defaultUri, '/') . $this->generateUrl('app_reset_password', ['token' => $resetToken->getToken()]),
                            'expiresAtMessageKey' => $resetToken->getExpirationMessageKey(),
                            'expiresAtMessageData' => $resetToken->getExpirationMessageData(),
                        ]));
                } catch (ResetPasswordExceptionInterface) {
                }
            }

            return $this->redirectToRoute('app_check_email');
        }

        return $this->render('pages/auth/forgot_password.html.twig', [
            'requestForm' => $form,
        ]);
    }

    #[Route('/reset-password/check-email', name: 'app_check_email')]
    public function checkEmail(): Response
    {
        return $this->render('reset_password/check_email.html.twig');
    }

    #[Route('/reset-password/{token}', name: 'app_reset_password')]
    public function reset(Request $request, UserPasswordHasherInterface $hasher, EntityManagerInterface $em, TranslatorInterface $translator, ?string $token = null): Response
    {
        if ($token) {
            // Jeton retiré de l'URL (historique, en-tête Referer) et gardé en session
            $request->getSession()->set(self::SESSION_TOKEN, $token);

            return $this->redirectToRoute('app_reset_password');
        }

        $token = $request->getSession()->get(self::SESSION_TOKEN);
        if (!$token) {
            throw $this->createNotFoundException('Aucun lien de réinitialisation en cours.');
        }

        try {
            /** @var User $user */
            $user = $this->resetPasswordHelper->validateTokenAndFetchUser($token);
        } catch (ResetPasswordExceptionInterface $e) {
            $request->getSession()->remove(self::SESSION_TOKEN);
            $this->addFlash('reset_password_error', $translator->trans($e->getReason(), [], 'ResetPasswordBundle', 'fr'));

            return $this->redirectToRoute('app_forgot_password');
        }

        $form = $this->createForm(ChangePasswordFormType::class);
        $form->handleRequest($request);

        if ($form->isSubmitted() && $form->isValid()) {
            // Usage unique : la demande est supprimée avant de changer le mot de passe
            $this->resetPasswordHelper->removeResetRequest($token);
            $request->getSession()->remove(self::SESSION_TOKEN);

            $user->setPassword($hasher->hashPassword($user, $form->get('plainPassword')->getData()));
            $em->flush();

            $this->addFlash('reset_password_success', 'Mot de passe modifié : vous pouvez vous connecter.');

            return $this->redirectToRoute('app_login');
        }

        return $this->render('reset_password/reset.html.twig', [
            'resetForm' => $form,
        ]);
    }
}
