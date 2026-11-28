<?php

declare(strict_types=1);

namespace DoctrineMigrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

/**
 * Auto-generated Migration: Please modify to your needs!
 */
final class Version20261128160832 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Jeton du lien public de partage d\'un rapport (scan.share_token)';
    }

    public function up(Schema $schema): void
    {
        // this up() migration is auto-generated, please modify it to your needs
        $this->addSql('ALTER TABLE scan ADD share_token VARCHAR(32) DEFAULT NULL');
        $this->addSql('CREATE UNIQUE INDEX UNIQ_C4B3B3AED6594DD6 ON scan (share_token)');
    }

    public function down(Schema $schema): void
    {
        // this down() migration is auto-generated, please modify it to your needs
        $this->addSql('DROP INDEX UNIQ_C4B3B3AED6594DD6 ON scan');
        $this->addSql('ALTER TABLE scan DROP share_token');
    }
}
