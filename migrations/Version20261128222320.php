<?php

declare(strict_types=1);

namespace DoctrineMigrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

/**
 * Auto-generated Migration: Please modify to your needs!
 */
final class Version20261128222320 extends AbstractMigration
{
    public function getDescription(): string
    {
        return "Suppression de scan_report : la table ne stockait plus qu'une date de génération, sans PDF (voir #127)";
    }

    public function up(Schema $schema): void
    {
        // this up() migration is auto-generated, please modify it to your needs
        $this->addSql('ALTER TABLE scan_report DROP FOREIGN KEY `FK_189E527A2827AAD3`');
        $this->addSql('DROP TABLE scan_report');
    }

    public function down(Schema $schema): void
    {
        // this down() migration is auto-generated, please modify it to your needs
        $this->addSql('CREATE TABLE scan_report (id INT AUTO_INCREMENT NOT NULL, html_content LONGTEXT CHARACTER SET utf8mb4 DEFAULT NULL COLLATE `utf8mb4_0900_ai_ci`, pdf_path VARCHAR(512) CHARACTER SET utf8mb4 DEFAULT NULL COLLATE `utf8mb4_0900_ai_ci`, summary JSON DEFAULT NULL, generated_at DATETIME NOT NULL, scan_id INT NOT NULL, UNIQUE INDEX UNIQ_189E527A2827AAD3 (scan_id), PRIMARY KEY (id)) DEFAULT CHARACTER SET utf8mb4 COLLATE `utf8mb4_0900_ai_ci` ENGINE = InnoDB COMMENT = \'\' ');
        $this->addSql('ALTER TABLE scan_report ADD CONSTRAINT `FK_189E527A2827AAD3` FOREIGN KEY (scan_id) REFERENCES scan (id) ON UPDATE NO ACTION ON DELETE CASCADE');
    }
}
