use std::time::Duration;

use serde::{Deserialize, Serialize};

pub struct TelegramClient {
    agent: ureq::Agent,
    base_url: String,
    token: String,
    chat_id: String,
}

#[derive(Serialize)]
struct SendMessageReq<'a> {
    chat_id: &'a str,
    text: &'a str,
}

#[derive(Serialize)]
struct EditMessageReq<'a> {
    chat_id: &'a str,
    message_id: i64,
    text: &'a str,
}

#[derive(Serialize)]
struct DeleteMessageReq<'a> {
    chat_id: &'a str,
    message_id: i64,
}

#[derive(Deserialize)]
struct TgResponse {
    ok: bool,
    result: Option<TgMessage>,
}

#[derive(Deserialize)]
struct TgMessage {
    message_id: i64,
}

impl TelegramClient {
    pub fn new(token: String, chat_id: String, base_override: Option<String>) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout_read(Duration::from_secs(15))
            .max_idle_connections(1)
            .build();
        Self {
            agent,
            base_url: base_override.unwrap_or_else(|| "https://api.telegram.org".into()),
            token,
            chat_id,
        }
    }

    pub fn send_message(&self, text: &str) -> Option<i64> {
        let url = format!("{}/bot{}/sendMessage", self.base_url, self.token);
        let resp = self
            .agent
            .post(&url)
            .send_json(SendMessageReq {
                chat_id: &self.chat_id,
                text,
            })
            .ok()?;
        let body: TgResponse = resp.into_json().ok()?;
        if body.ok {
            body.result.map(|m| m.message_id)
        } else {
            None
        }
    }

    pub fn edit_message(&self, message_id: i64, text: &str) -> bool {
        let url = format!("{}/bot{}/editMessageText", self.base_url, self.token);
        self.agent
            .post(&url)
            .send_json(EditMessageReq {
                chat_id: &self.chat_id,
                message_id,
                text,
            })
            .is_ok()
    }

    pub fn delete_message(&self, message_id: i64) -> bool {
        let url = format!("{}/bot{}/deleteMessage", self.base_url, self.token);
        self.agent
            .post(&url)
            .send_json(DeleteMessageReq {
                chat_id: &self.chat_id,
                message_id,
            })
            .is_ok()
    }
}

#[derive(Serialize)]
struct DiscordWebhookReq<'a> {
    content: &'a str,
}

pub fn send_discord_webhook(url: &str, content: &str) -> Result<(), String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(15))
        .max_idle_connections(1)
        .build();
    agent
        .post(url)
        .set("User-Agent", "oci-claimer/0.1")
        .send_json(DiscordWebhookReq { content })
        .map(|_| ())
        .map_err(|e| e.to_string())
}
