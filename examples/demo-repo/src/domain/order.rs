//! Domena zamówień demonstracyjna (Clean Architecture / DDD)
// KRYTYCZNY BŁĄD ARCHITEKTONICZNY (Architectural Drift):
// Warstwa Core Domain importuje bezpośrednio adapter bazy danych z warstwy infrastruktury!
// Narusza zasadę Dependency Inversion Principle (DIP) i spaja logikę biznesową z fizycznym sterownikiem bazy danych.

use crate::infrastructure::postgres_pool::PostgresConnection; // <- BŁĄD ARCHITEKTONICZNY!

pub struct Order {
    pub id: u64,
    pub amount_cents: u64,
}

impl Order {
    pub async fn persist_directly(&self, conn: &mut PostgresConnection) -> Result<(), String> {
        conn.execute("INSERT INTO orders ...").await
    }
}
