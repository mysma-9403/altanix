-- Migracja demonstracyjna: Dodanie kolumny statusu do tabeli zamówień (5M+ wierszy)
-- KRYTYCZNY BŁĄD BAZODANOWY:
-- Kolumna NOT NULL bez domyślnej wartości (DEFAULT) powoduje pełną blokadę wyłączną (AccessExclusiveLock / Table Rewrite)
-- na produkcyjnej bazie PostgreSQL / MySQL, prowadząc do zablokowania wszystkich transakcji i downtime aplikacji.

ALTER TABLE orders ADD COLUMN fulfillment_status VARCHAR(32) NOT NULL;
