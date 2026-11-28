<?php
namespace App\Form;

use App\Entity\Project;
use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\ChoiceType;
use Symfony\Component\Form\Extension\Core\Type\FileType;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\OptionsResolver\OptionsResolver;
use Symfony\Component\Validator\Constraints\File;
use Symfony\Component\Validator\Constraints\Url;

class ProjectType extends AbstractType
{
    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        $builder
            ->add('name', TextType::class, [
                'label' => 'Nom du projet',
            ])
            ->add('source', ChoiceType::class, [
                'label' => 'Source',
                'choices' => [
                    'URL Git' => Project::SOURCE_GIT,
                    'Archive ZIP' => Project::SOURCE_ZIP,
                ],
            ])
            ->add('repositoryUrl', TextType::class, [
                'label' => 'URL du repository Git',
                'required' => false,
                'constraints' => [
                    new Url(protocols: ['https'], requireTld: true, message: 'L\'URL doit être une adresse https valide (ex. https://github.com/owner/repo).'),
                ],
            ])
            ->add('zipFile', FileType::class, [
                'label' => 'Archive ZIP',
                'mapped' => false,
                'required' => false,
                'constraints' => [
                    // Type vérifié sur le contenu (fileinfo), pas sur l'extension ; 50M = upload_max_filesize de docker/php/php.ini
                    new File(
                        maxSize: '50M',
                        mimeTypes: ['application/zip'],
                        mimeTypesMessage: 'Le fichier doit être une archive ZIP.',
                        maxSizeMessage: 'L\'archive ne doit pas dépasser {{ limit }} {{ suffix }}.',
                    ),
                ],
            ])
        ;
    }

    public function configureOptions(OptionsResolver $resolver): void
    {
        $resolver->setDefaults([
            'data_class' => Project::class,
        ]);
    }
}
