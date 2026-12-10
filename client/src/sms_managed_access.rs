use hbb_common::base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hbb_common::serde_json::{self, Value};
use hbb_common::sodiumoxide::crypto::sign::ed25519::{verify_detached, PublicKey, Signature};
use std::time::{Duration, Instant};

const PURPOSE: &str = "sms-lagarto:remote-session:v1";
const TTL_SECONDS: u64 = 60;

fn decode(text: &str) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    (URL_SAFE_NO_PAD.encode(&bytes) == text).then_some(bytes)
}

pub struct PendingSession {
    pub device: String,
    pub challenge: Option<String>,
    created_at: Instant,
}

pub fn is_managed_receiver() -> bool {
    branded_executable("Suporte SMS Lagarto - Vinculo.exe")
}

impl PendingSession {
    pub fn for_receiver() -> Option<Self> {
        is_managed_receiver().then(|| Self {
            device: hbb_common::config::Config::get_id(),
            challenge: Some(URL_SAFE_NO_PAD.encode(hbb_common::sodiumoxide::randombytes::randombytes(32))),
            created_at: Instant::now(),
        })
    }

    pub fn accept_from_panel(&mut self, ticket: &str, proof: &str) -> bool {
        let Some(issuer) = option_env!("SMS_LAGARTO_ISSUER_PUBLIC_KEY")
            .and_then(decode)
            .and_then(|bytes| PublicKey::from_slice(&bytes))
        else {
            return false;
        };
        self.accept(&issuer, ticket, proof, self.created_at.elapsed()).is_some()
    }

    pub fn accept(
        &mut self,
        issuer: &PublicKey,
        ticket: &str,
        controller_proof: &str,
        challenge_age: Duration,
    ) -> Option<String> {
        // A ticket can only be signed after the receiver generates this random
        // challenge. Expire it using elapsed time, independent of wall clocks.
        if challenge_age >= Duration::from_secs(TTL_SECONDS) {
            return None;
        }
        let challenge = self.challenge.as_ref()?;
        if ticket.len() > 2048 || controller_proof.len() != 86 || decode(challenge)?.len() != 32 {
            return None;
        }
        let (body, signature) = ticket.split_once('.')?;
        let body = decode(body)?;
        let signature = Signature::from_bytes(&decode(signature)?).ok()?;
        if !verify_detached(&signature, &body, issuer) {
            return None;
        }
        let typed: Value = serde_json::from_slice(&body).ok()?;
        if typed["purpose"].as_str()? != PURPOSE
            || typed["device"].as_str()? != self.device
            || typed["challenge"].as_str()? != challenge
        {
            return None;
        }
        let issued = typed["issuedAt"].as_u64()?;
        let expires = typed["expires"].as_u64()?;
        if expires != issued.checked_add(TTL_SECONDS)? {
            return None;
        }
        let account = typed["account"].as_str()?;
        if account.is_empty() || account.len() > 128 {
            return None;
        }
        let controller = PublicKey::from_slice(&decode(typed["controllerKey"].as_str()?)?)?;
        let proof = Signature::from_bytes(&decode(controller_proof)?).ok()?;
        if !verify_detached(&proof, ticket.as_bytes(), &controller) {
            return None;
        }
        self.challenge = None;
        Some(account.to_owned())
    }
}


fn branded_executable(expected: &str) -> bool {
    cfg!(windows) && std::env::current_exe().ok().is_some_and(|path| {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case(expected))
    })
}

pub fn is_managed_technician() -> bool {
    branded_executable("Suporte SMS Lagarto - Tecnico TI.exe")
}

pub const ORIGIN_OPTION: &str = "sms-ti-panel-origin";
pub const SESSION_OPTION: &str = "sms-ti-session-in-memory";
static SESSION: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub fn panel_origin() -> Option<&'static str> {
    if !is_managed_technician() && !is_managed_receiver() {
        return None;
    }
    let value = option_env!("SMS_LAGARTO_PANEL_ORIGIN")?;
    let parsed = reqwest::Url::parse(value).ok()?;
    (parsed.scheme() == "https" && parsed.origin().ascii_serialization() == value).then_some(value)
}

pub fn has_session() -> bool {
    is_managed_technician() && SESSION.lock().is_ok_and(|token| token.is_some())
}

pub fn set_session(token: String) {
    if !is_managed_technician() {
        return;
    }
    if let Ok(mut value) = SESSION.lock() {
        *value = if token.len() == 43 && decode(&token).is_some_and(|bytes| bytes.len() == 32) {
            Some(token)
        } else {
            None
        };
    }
}


pub enum ConnectionAuthorization {
    Ticket { ticket: String, proof: String },
    Enrollment(String),
}

fn panel_http() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

pub async fn request_ticket(
    device: &str, challenge: &str, device_public_key: &str,
) -> hbb_common::ResultType<ConnectionAuthorization> {
    use hbb_common::sodiumoxide::crypto::sign::ed25519::{gen_keypair, sign_detached};
    let origin = panel_origin().ok_or_else(|| hbb_common::anyhow::anyhow!("TI panel not configured"))?;
    let session = SESSION.lock().ok().and_then(|value| value.clone())
        .ok_or_else(|| hbb_common::anyhow::anyhow!("TI session unavailable"))?;
    if challenge.len() != 43 || !decode(challenge).is_some_and(|value| value.len() == 32) {
        hbb_common::bail!("PC does not advertise the managed protocol");
    }
    let (public, private) = gen_keypair();
    let client = panel_http()?;
    let cookie = format!("__Host-sms-ti={session}");
    let response = client.post(format!("{origin}/api/connections"))
        .header(reqwest::header::ORIGIN, origin)
        .header(reqwest::header::COOKIE, &cookie)
        .json(&serde_json::json!({ "device": device, "challenge": challenge,
            "controllerKey": URL_SAFE_NO_PAD.encode(public.as_ref()) }))
        .send().await?;
    if response.status() == reqwest::StatusCode::FORBIDDEN {
        if device_public_key.len() != 43 || !decode(device_public_key).is_some_and(|value| value.len() == 32) {
            hbb_common::bail!("PC does not advertise its enrollment key");
        }
        let enrollment: Value = client.post(format!("{origin}/api/device-enrollment"))
            .header(reqwest::header::ORIGIN, origin)
            .header(reqwest::header::COOKIE, cookie)
            .json(&serde_json::json!({ "device": device, "devicePublicKey": device_public_key }))
            .send().await?.error_for_status()?.json().await?;
        let token = enrollment["token"].as_str().filter(|value| value.len() == 43)
            .ok_or_else(|| hbb_common::anyhow::anyhow!("Invalid enrollment request"))?;
        return Ok(ConnectionAuthorization::Enrollment(token.to_owned()));
    }
    let response: Value = response.error_for_status()?.json().await?;
    let ticket = response["ticket"].as_str()
        .filter(|value| value.len() <= 2048)
        .ok_or_else(|| hbb_common::anyhow::anyhow!("Invalid TI ticket"))?;
    let proof = sign_detached(ticket.as_bytes(), &private);
    Ok(ConnectionAuthorization::Ticket { ticket: ticket.to_owned(), proof: URL_SAFE_NO_PAD.encode(proof.as_ref()) })
}

pub fn receiver_public_key() -> String {
    if !is_managed_receiver() {
        return String::new();
    }
    URL_SAFE_NO_PAD.encode(hbb_common::config::Config::get_key_pair().1)
}

pub const PENDING_ENROLLMENT_OPTION: &str = "sms-ti-enrollment-pending";
pub const ENROLLMENT_DECISION_OPTION: &str = "sms-ti-enrollment-decision";

struct EnrollmentPrompt {
    nonce: String,
    decision: hbb_common::tokio::sync::oneshot::Sender<bool>,
}

static ENROLLMENT: std::sync::Mutex<Option<EnrollmentPrompt>> = std::sync::Mutex::new(None);

pub fn pending_enrollment() -> String {
    if !is_managed_receiver() {
        return String::new();
    }
    ENROLLMENT.lock().ok()
        .and_then(|pending| pending.as_ref().map(|prompt| prompt.nonce.clone()))
        .unwrap_or_default()
}

pub fn approve_enrollment(value: String) {
    if !is_managed_receiver() {
        return;
    }
    let Some((decision, nonce)) = value.split_once(':') else { return };
    if !matches!(decision, "accept" | "decline") {
        return;
    }
    if let Ok(mut state) = ENROLLMENT.lock() {
        if state.as_ref().is_some_and(|prompt| prompt.nonce == nonce) {
            if let Some(prompt) = state.take() {
                let _ = prompt.decision.send(decision == "accept");
            }
        }
    }
}

pub async fn request_local_enrollment(token: &str) -> bool {
    use hbb_common::sodiumoxide::crypto::sign::ed25519::{sign_detached, SecretKey};
    let (Some(origin), Ok(client)) = (panel_origin(), panel_http()) else { return false };
    if !is_managed_receiver() || token.len() != 43 ||
       !decode(token).is_some_and(|value| value.len() == 32) {
        return false;
    }
    let Ok(response) = client.post(format!("{origin}/api/device-enrollment/info"))
        .json(&serde_json::json!({ "token": token })).send().await
        .and_then(|response| response.error_for_status()) else { return false };
    let Ok(info) = response.json::<Value>().await else { return false };
    let (Some(device), Some(account), Some(expires)) =
        (info["device"].as_str(), info["account"].as_str(), info["expires"].as_u64())
    else { return false };
    let (private, public) = hbb_common::config::Config::get_key_pair();
    if device != hbb_common::config::Config::get_id() ||
        info["devicePublicKey"].as_str() != Some(URL_SAFE_NO_PAD.encode(&public).as_str()) {
        return false;
    }
    let (sender, receiver) = hbb_common::tokio::sync::oneshot::channel();
    let nonce = uuid::Uuid::new_v4().to_string();
    {
        let Ok(mut state) = ENROLLMENT.lock() else { return false };
        if state.is_some() {
            return false;
        }
        *state = Some(EnrollmentPrompt { nonce: nonce.clone(), decision: sender });
    }
    let approved = matches!(hbb_common::tokio::time::timeout(std::time::Duration::from_secs(90), receiver).await, Ok(Ok(true)));
    if let Ok(mut state) = ENROLLMENT.lock() {
        if state.as_ref().is_some_and(|prompt| prompt.nonce == nonce) {
            *state = None;
        }
    }
    if !approved {
        return false;
    }
    let Some(private) = SecretKey::from_slice(&private) else { return false };
    let Ok(proof) = serde_json::to_vec(&serde_json::json!([
        "sms-lagarto:approve-enrollment:v1", token, device, account, expires
    ])) else { return false };
    let signature = URL_SAFE_NO_PAD.encode(sign_detached(&proof, &private).as_ref());
    client.post(format!("{origin}/api/device-enrollment/approve"))
        .json(&serde_json::json!({ "token": token, "signature": signature }))
        .send().await.is_ok_and(|response| response.status() == reqwest::StatusCode::CREATED)
}
