//! Przykładowy serwis płatności demonstracyjny dla Altanix
use tokio::sync::Mutex;
use std::sync::Arc;
use std::time::Duration;

pub struct PaymentGatewayClient {
    api_key: String,
}

impl PaymentGatewayClient {
    pub async fn charge(&self, amount_cents: u64) -> Result<String, String> {
        // Symulacja zewnętrznego wywołania sieciowego (Stripe/Adyen)
        tokio::time::sleep(Duration::from_millis(150)).await;
        Ok(format!("ch_{}", amount_cents))
    }
}

pub struct UserBalance {
    pub user_id: u64,
    pub available_cents: u64,
}

pub struct PaymentService {
    balance_lock: Arc<Mutex<UserBalance>>,
    gateway: Arc<PaymentGatewayClient>,
}

impl PaymentService {
    pub fn new(user_id: u64, initial_balance: u64, api_key: String) -> Self {
        Self {
            balance_lock: Arc::new(Mutex::new(UserBalance {
                user_id,
                available_cents: initial_balance,
            })),
            gateway: Arc::new(PaymentGatewayClient { api_key }),
        }
    }

    /// KRYTYCZNY BŁĄD WSPÓŁBIEŻNOŚCI:
    /// Trzymanie `tokio::sync::MutexGuard` w poprzek punktu zawieszenia `.await`!
    /// Blokuje cały stan konta dla wszystkich innych żądań na czas odpowiedzi sieciowej bramki płatności.
    /// Przy wolnym łączu lub timeoutach powoduje całkowity starvation wątków wykonawczych!
    pub async fn process_checkout(&self, amount_cents: u64) -> Result<String, String> {
        let mut guard = self.balance_lock.lock().await;

        if guard.available_cents < amount_cents {
            return Err("Insufficient balance".to_string());
        }

        // BŁĄD: MutexGuard trzymany podczas zewnętrznego żądania HTTP (.await)!
        let charge_id = self.gateway.charge(amount_cents).await?;

        // Modyfikacja stanu dopiero po zakończeniu żądania zewnętrznego:
        guard.available_cents -= amount_cents;

        Ok(charge_id)
    }
}
