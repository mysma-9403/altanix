//! Szyna zdarzeń demonstracyjna
use tokio::sync::mpsc;

pub struct OrderEvent {
    pub order_id: u64,
    pub payload: Vec<u8>,
}

pub struct OrderEventPublisher {
    // KRYTYCZNY BŁĄD ARCHITEKTONICZNY:
    // Użycie nieograniczonego kanału mpsc::unbounded_channel().
    // Brak backpressure w pętli obsługi zamówień prowadzi do niekontrolowanego wycieku pamięci (OOM)
    // w przypadku opóźnień konsumenta zdarzeń.
    sender: mpsc::UnboundedSender<OrderEvent>,
}

impl OrderEventPublisher {
    pub fn new() -> (Self, mpsc::UnboundedReceiver<OrderEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Self { sender: tx }, rx)
    }

    pub fn publish(&self, event: OrderEvent) -> Result<(), String> {
        self.sender
            .send(event)
            .map_err(|e| format!("Failed to queue event: {}", e))
    }
}
