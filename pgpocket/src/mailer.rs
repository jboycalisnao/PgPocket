use lettre::{
    message::Mailbox,
    transport::smtp::authentication::Credentials,
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};

use crate::models::AppSettings;

pub async fn send_email(
    settings: &AppSettings,
    to_email: &str,
    subject: &str,
    body: &str,
) -> Result<(), String> {
    let host = settings.smtp_host.trim();
    let sender_addr = settings.sender_address.trim();
    if host.is_empty() || sender_addr.is_empty() {
        return Err("SMTP host and sender address must be configured in Mail settings".to_string());
    }

    let from_mailbox: Mailbox = if settings.sender_name.trim().is_empty() {
        sender_addr
            .parse()
            .map_err(|e| format!("Invalid sender address: {e}"))?
    } else {
        format!("{} <{}>", settings.sender_name.trim(), sender_addr)
            .parse()
            .map_err(|e| format!("Invalid sender mailbox: {e}"))?
    };

    let to_mailbox: Mailbox = to_email
        .trim()
        .parse()
        .map_err(|e| format!("Invalid recipient email: {e}"))?;

    let email = Message::builder()
        .from(from_mailbox)
        .to(to_mailbox)
        .subject(subject)
        .body(body.to_string())
        .map_err(|e| format!("Failed building email message: {e}"))?;

    let port = if settings.smtp_port <= 0 {
        587u16
    } else {
        settings.smtp_port as u16
    };

    let mut builder = if port == 465 {
        AsyncSmtpTransport::<Tokio1Executor>::relay(host)
            .map_err(|e| format!("SMTP TLS setup failed: {e}"))?
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
            .map_err(|e| format!("SMTP STARTTLS setup failed: {e}"))?
    }
    .port(port);

    if !settings.smtp_username.trim().is_empty() {
        builder = builder.credentials(Credentials::new(
            settings.smtp_username.trim().to_string(),
            settings.smtp_password.clone(),
        ));
    }

    let mailer = builder.build();
    mailer
        .send(email)
        .await
        .map_err(|e| format!("Failed sending email: {e}"))?;
    Ok(())
}
