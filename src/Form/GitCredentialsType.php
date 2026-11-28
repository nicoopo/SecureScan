<?php

namespace App\Form;

use App\Entity\User;
use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\PasswordType;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\OptionsResolver\OptionsResolver;
use Symfony\Component\Validator\Constraints\Length;

class GitCredentialsType extends AbstractType
{
    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        $builder
            ->add('gitUsername', TextType::class, [
                'label' => 'Nom d\'utilisateur Git',
                'required' => false,
                'constraints' => [new Length(max: 100)],
            ])
            // Non mappé et jamais réaffiché (PasswordType vide le champ) : chiffré par le contrôleur
            ->add('gitToken', PasswordType::class, [
                'label' => 'Token d\'accès personnel',
                'mapped' => false,
                'required' => false,
                'attr' => ['autocomplete' => 'off'],
                // La colonne fait 512 caractères une fois chiffrée et encodée en base64
                'constraints' => [new Length(max: 300)],
            ])
        ;
    }

    public function configureOptions(OptionsResolver $resolver): void
    {
        $resolver->setDefaults(['data_class' => User::class]);
    }
}
