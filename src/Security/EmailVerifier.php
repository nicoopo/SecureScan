<?php

namespace App\Security;

use App\Entity\User;
use Symfony\Bridge\Twig\Mime\TemplatedEmail;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Mailer\MailerInterface;
use Symfony\Component\Mime\Address;
use SymfonyCasts\Bundle\VerifyEmail\VerifyEmailHelperInterface;

/** Envoie et valide le lien signé de confirmation d'adresse email. */
final class EmailVerifier
{
    // shortcut: expéditeur en dur, à passer en variable d'environnement au premier déploiement réel
    private const FROM = 'no-reply@securescan.fr';

    public function __construct(
        private readonly VerifyEmailHelperInterface $helper,
        private readonly MailerInterface $mailer,
    ) {}

    public function sendConfirmation(User $user): void
    {
        // « id » dans l'URL : le lien fonctionne aussi sans être connecté (autre navigateur, téléphone)
        $signature = $this->helper->generateSignature(
            'app_verify_email',
            (string) $user->getId(),
            $user->getEmail(),
            ['id' => $user->getId()],
        );

        $this->mailer->send((new TemplatedEmail())
            ->from(new Address(self::FROM, 'SecureScan'))
            ->to($user->getEmail())
            ->subject('Confirmez votre adresse email')
            ->htmlTemplate('registration/confirmation_email.html.twig')
            ->context([
                'signedUrl' => $signature->getSignedUrl(),
                'expiresAtMessageKey' => $signature->getExpirationMessageKey(),
                'expiresAtMessageData' => $signature->getExpirationMessageData(),
            ]));
    }

    /** @throws \SymfonyCasts\Bundle\VerifyEmail\Exception\VerifyEmailExceptionInterface lien invalide ou expiré */
    public function confirm(Request $request, User $user): void
    {
        $this->helper->validateEmailConfirmationFromRequest($request, (string) $user->getId(), $user->getEmail());
        $user->setIsVerified(true);
    }
}
