//! Demo: HTTP input flowing straight into an SQL string.
use crate::http::Request;

pub async fn find_user(req: &Request, db: &Database) -> Option<User> {
    let user_id = req.query("user_id");
    let sql = format!("SELECT id, email FROM users WHERE id = '{}'", user_id);
    db.query(&sql).await.ok()
}
