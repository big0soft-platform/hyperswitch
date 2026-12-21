use common_enums::enums;
use common_utils::{
    pii::{self, Email},
    types::StringMajorUnit,
};
use error_stack::ResultExt;
use hyperswitch_domain_models::{
    payment_method_data::{CardRedirectData, PaymentMethodData},
    router_data::{ConnectorAuthType, ErrorResponse, RouterData},
    router_request_types::ResponseId,
    router_response_types::{PaymentsResponseData, RedirectForm},
    types::{PaymentsAuthorizeRouterData, PaymentsSyncRouterData},
};
use hyperswitch_interfaces::errors;
use hyperswitch_masking::{ExposeInterface, PeekInterface, Secret};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    types::ResponseRouterData,
    utils::{self, PaymentsAuthorizeRequestData, RouterData as OtherRouterData},
};

pub const PAYTABS_JORDAN_HOST: &str = "https://secure-jordan.paytabs.com";

const ALLOWED_PAYTABS_HOSTS: [&str; 10] = [
    "https://secure.paytabs.sa",
    "https://secure.paytabs.com",
    "https://secure-egypt.paytabs.com",
    "https://secure-oman.paytabs.com",
    "https://secure-jordan.paytabs.com",
    "https://secure-kuwait.paytabs.com",
    "https://secure-iraq.paytabs.com",
    "https://secure-morocco.paytabs.com",
    "https://secure-doha.paytabs.com",
    "https://secure-global.paytabs.com",
];

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub enum PaytabsRegion {
    #[serde(alias = "KSA", alias = "ksa", alias = "SAU", alias = "sau")]
    Ksa,
    #[serde(alias = "UAE", alias = "uae")]
    Uae,
    #[serde(alias = "EGYPT", alias = "egypt", alias = "EGY", alias = "egy")]
    Egypt,
    #[serde(alias = "OMAN", alias = "oman", alias = "OMN", alias = "omn")]
    Oman,
    #[default]
    #[serde(
        alias = "JORDAN",
        alias = "jordan",
        alias = "JOR",
        alias = "jor",
        alias = "Jordan"
    )]
    Jordan,
    #[serde(alias = "KUWAIT", alias = "kuwait", alias = "KWT", alias = "kwt")]
    Kuwait,
    #[serde(alias = "IRAQ", alias = "iraq", alias = "IRQ", alias = "irq")]
    Iraq,
    #[serde(alias = "MOROCCO", alias = "morocco", alias = "MAR", alias = "mar")]
    Morocco,
    #[serde(alias = "QATAR", alias = "qatar", alias = "QAT", alias = "qat")]
    Qatar,
    #[serde(alias = "GLOBAL", alias = "global", alias = "Global")]
    Global,
}

impl PaytabsRegion {
    pub fn host(&self) -> &'static str {
        match self {
            Self::Ksa => "https://secure.paytabs.sa",
            Self::Uae => "https://secure.paytabs.com",
            Self::Egypt => "https://secure-egypt.paytabs.com",
            Self::Oman => "https://secure-oman.paytabs.com",
            Self::Jordan => PAYTABS_JORDAN_HOST,
            Self::Kuwait => "https://secure-kuwait.paytabs.com",
            Self::Iraq => "https://secure-iraq.paytabs.com",
            Self::Morocco => "https://secure-morocco.paytabs.com",
            Self::Qatar => "https://secure-doha.paytabs.com",
            Self::Global => "https://secure-global.paytabs.com",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PaytabsConnectorMetadata {
    #[serde(default)]
    pub region: Option<PaytabsRegion>,
}

impl TryFrom<&Option<pii::SecretSerdeValue>> for PaytabsConnectorMetadata {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(meta_data: &Option<pii::SecretSerdeValue>) -> Result<Self, Self::Error> {
        match meta_data {
            None => Ok(Self { region: None }),
            Some(_) => utils::to_connector_meta_from_secret::<Self>(meta_data.clone())
                .change_context(errors::ConnectorError::InvalidConnectorConfig {
                    config: "metadata",
                }),
        }
    }
}

pub fn normalize_paytabs_host(base_url: &str) -> String {
    base_url.trim().trim_end_matches('/').to_string()
}

pub fn is_allowed_paytabs_host(base_url: &str) -> bool {
    let normalized = normalize_paytabs_host(base_url);
    ALLOWED_PAYTABS_HOSTS.contains(&normalized.as_str())
}

pub fn resolve_paytabs_base_url(
    configured_base_url: &str,
    connector_meta_data: &Option<pii::SecretSerdeValue>,
) -> Result<String, error_stack::Report<errors::ConnectorError>> {
    let metadata = PaytabsConnectorMetadata::try_from(connector_meta_data)?;
    if let Some(region) = metadata.region {
        return Ok(region.host().to_string());
    }

    let configured = normalize_paytabs_host(configured_base_url);
    if configured.is_empty() {
        return Ok(PAYTABS_JORDAN_HOST.to_string());
    }
    if is_allowed_paytabs_host(&configured) {
        Ok(configured)
    } else {
        Err(errors::ConnectorError::InvalidConnectorConfig {
            config: "base_url",
        }
        .into())
    }
}

pub fn paytabs_host_from_base_url(base_url: &str) -> Option<String> {
    Url::parse(base_url)
        .ok()
        .and_then(|url| url.host_str().map(ToOwned::to_owned))
}

pub fn validate_https_url(url: &str, field_name: &'static str) -> Result<(), errors::ConnectorError> {
    let parsed = Url::parse(url).map_err(|_| errors::ConnectorError::InvalidDataFormat {
        field_name: field_name.into(),
    })?;
    if parsed.scheme() != "https" {
        return Err(errors::ConnectorError::InvalidDataFormat {
            field_name: field_name.into(),
        });
    }
    Ok(())
}

pub fn validate_redirect_url_host(
    redirect_url: &str,
    expected_base_url: &str,
) -> Result<Url, errors::ConnectorError> {
    let parsed = Url::parse(redirect_url).map_err(|_| errors::ConnectorError::ResponseHandlingFailed)?;
    if parsed.scheme() != "https" {
        return Err(errors::ConnectorError::ResponseHandlingFailed);
    }
    let expected_host = paytabs_host_from_base_url(expected_base_url)
        .ok_or(errors::ConnectorError::InvalidConnectorConfig { config: "base_url" })?;
    match parsed.host_str() {
        Some(host) if host.eq_ignore_ascii_case(&expected_host) => Ok(parsed),
        _ => Err(errors::ConnectorError::ResponseHandlingFailed),
    }
}

pub fn validate_redirect_url_against_allowlist(
    redirect_url: &str,
) -> Result<Url, errors::ConnectorError> {
    let parsed = Url::parse(redirect_url).map_err(|_| errors::ConnectorError::ResponseHandlingFailed)?;
    if parsed.scheme() != "https" {
        return Err(errors::ConnectorError::ResponseHandlingFailed);
    }
    let host = parsed
        .host_str()
        .ok_or(errors::ConnectorError::ResponseHandlingFailed)?;
    let allowed = ALLOWED_PAYTABS_HOSTS.iter().any(|base| {
        paytabs_host_from_base_url(base).is_some_and(|allowed_host| allowed_host.eq_ignore_ascii_case(host))
    });
    if allowed {
        Ok(parsed)
    } else {
        Err(errors::ConnectorError::ResponseHandlingFailed)
    }
}

pub struct PaytabsAuthType {
    pub(super) server_key: Secret<String>,
    pub(super) profile_id: Secret<String>,
}

impl PaytabsAuthType {
    pub fn profile_id_as_i64(&self) -> Result<i64, errors::ConnectorError> {
        self.profile_id
            .peek()
            .trim()
            .parse::<i64>()
            .map_err(|_| errors::ConnectorError::InvalidConnectorConfig {
                config: "profile_id",
            })
    }
}

impl TryFrom<&ConnectorAuthType> for PaytabsAuthType {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(auth_type: &ConnectorAuthType) -> Result<Self, Self::Error> {
        match auth_type {
            ConnectorAuthType::BodyKey { api_key, key1 } => {
                if api_key.peek().trim().is_empty() || key1.peek().trim().is_empty() {
                    return Err(errors::ConnectorError::FailedToObtainAuthType.into());
                }
                Ok(Self {
                    server_key: api_key.to_owned(),
                    profile_id: key1.to_owned(),
                })
            }
            _ => Err(errors::ConnectorError::FailedToObtainAuthType.into()),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PaytabsCustomerDetails {
    name: Secret<String>,
    email: Email,
    phone: Secret<String>,
    country: enums::CountryAlpha2,
    #[serde(skip_serializing_if = "Option::is_none")]
    street1: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    zip: Option<Secret<String>>,
}

#[derive(Debug, Serialize)]
pub struct PaytabsPaymentsRequest {
    profile_id: i64,
    tran_type: &'static str,
    tran_class: &'static str,
    cart_id: String,
    cart_description: String,
    cart_currency: enums::Currency,
    cart_amount: StringMajorUnit,
    #[serde(rename = "return")]
    return_url: String,
    callback: String,
    customer_details: PaytabsCustomerDetails,
    #[serde(skip_serializing_if = "Option::is_none")]
    paypage_lang: Option<String>,
}

impl TryFrom<&PaytabsRouterData<&PaymentsAuthorizeRouterData>> for PaytabsPaymentsRequest {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: &PaytabsRouterData<&PaymentsAuthorizeRouterData>,
    ) -> Result<Self, Self::Error> {
        let router_data = item.router_data;
        match router_data.request.payment_method_data {
            PaymentMethodData::CardRedirect(CardRedirectData::CardRedirect {}) => {}
            _ => {
                return Err(errors::ConnectorError::NotImplemented(
                    "PayTabs phase 1 supports CardRedirect only".to_string(),
                )
                .into());
            }
        }

        if !router_data.request.is_auto_capture()? {
            return Err(errors::ConnectorError::FlowNotSupported {
                flow: "Manual capture".to_string(),
                connector: "Paytabs".to_string(),
            }
            .into());
        }

        let cart_id = router_data.connector_request_reference_id.clone();
        if cart_id.is_empty() || cart_id.len() > 64 {
            return Err(errors::ConnectorError::InvalidDataFormat {
                field_name: "cart_id".into(),
            }
            .into());
        }

        let cart_description = truncate_utf8(
            &router_data
                .description
                .clone()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| "Payment".to_string()),
            128,
        );

        let return_url = router_data.request.get_router_return_url()?.expose();
        validate_https_url(&return_url, "return_url")?;

        let callback = router_data.request.get_webhook_url()?.expose();
        validate_https_url(&callback, "webhook_url")?;

        let auth = PaytabsAuthType::try_from(&router_data.connector_auth_type)?;
        let name = router_data.get_billing_full_name()?;
        let email = router_data
            .get_optional_billing_email()
            .or_else(|| router_data.request.email.clone())
            .ok_or(errors::ConnectorError::MissingRequiredField {
                field_name: "billing.email".into(),
            })?;
        let phone = router_data.get_billing_phone_number()?;
        let country = router_data.get_billing_country()?;

        let paypage_lang = router_data
            .request
            .locale
            .clone()
            .or_else(|| router_data.request.get_optional_language_from_browser_info())
            .and_then(|locale| {
                let lowered = locale.to_ascii_lowercase();
                if lowered.starts_with("ar") {
                    Some("ar".to_string())
                } else if lowered.starts_with("en") {
                    Some("en".to_string())
                } else {
                    None
                }
            });

        Ok(Self {
            profile_id: auth.profile_id_as_i64()?,
            tran_type: "sale",
            tran_class: "ecom",
            cart_id,
            cart_description,
            cart_currency: router_data.request.currency,
            cart_amount: item.amount.clone(),
            return_url,
            callback,
            customer_details: PaytabsCustomerDetails {
                name,
                email,
                phone,
                country,
                street1: router_data.get_optional_billing_line1(),
                city: router_data.get_optional_billing_city(),
                state: router_data.get_optional_billing_state(),
                zip: router_data.get_optional_billing_zip(),
            },
            paypage_lang,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct PaytabsQueryRequest {
    profile_id: i64,
    tran_ref: String,
}

impl PaytabsQueryRequest {
    pub fn try_from_sync(
        router_data: &PaymentsSyncRouterData,
    ) -> Result<Self, error_stack::Report<errors::ConnectorError>> {
        let auth = PaytabsAuthType::try_from(&router_data.connector_auth_type)?;
        let tran_ref = router_data
            .request
            .connector_transaction_id
            .get_connector_transaction_id()
            .change_context(errors::ConnectorError::MissingConnectorTransactionID)?;
        Ok(Self {
            profile_id: auth.profile_id_as_i64()?,
            tran_ref,
        })
    }
}

pub struct PaytabsRouterData<T> {
    pub amount: StringMajorUnit,
    pub router_data: T,
}

impl<T> TryFrom<(StringMajorUnit, T)> for PaytabsRouterData<T> {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from((amount, router_data): (StringMajorUnit, T)) -> Result<Self, Self::Error> {
        Ok(Self {
            amount,
            router_data,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PaytabsAuthorizeResponse {
    pub tran_ref: Option<String>,
    pub redirect_url: Option<String>,
    pub code: Option<serde_json::Value>,
    pub message: Option<String>,
    pub trace: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PaytabsPaymentResult {
    pub response_status: Option<String>,
    pub response_code: Option<String>,
    pub response_message: Option<String>,
    pub acquirer_rrn: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PaytabsQueryResponse {
    pub tran_ref: Option<String>,
    pub previous_tran_ref: Option<String>,
    pub tran_type: Option<String>,
    pub cart_id: Option<String>,
    pub cart_currency: Option<String>,
    pub cart_amount: Option<serde_json::Value>,
    pub payment_result: Option<PaytabsPaymentResult>,
    pub code: Option<serde_json::Value>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PaytabsWebhookBody {
    pub tran_ref: Option<String>,
    pub previous_tran_ref: Option<String>,
    pub tran_type: Option<String>,
    pub cart_id: Option<String>,
    pub payment_result: Option<PaytabsPaymentResult>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PaytabsErrorResponse {
    pub code: Option<serde_json::Value>,
    pub message: Option<String>,
    pub trace: Option<String>,
}

pub fn paytabs_error_code(code: &Option<serde_json::Value>) -> String {
    match code {
        Some(serde_json::Value::Number(number)) => number.to_string(),
        Some(serde_json::Value::String(value)) => value.clone(),
        _ => hyperswitch_interfaces::consts::NO_ERROR_CODE.to_string(),
    }
}

pub fn cart_amount_as_string(amount: &serde_json::Value) -> Option<String> {
    match amount {
        serde_json::Value::String(value) => Some(value.clone()),
        serde_json::Value::Number(value) => Some(value.to_string()),
        _ => None,
    }
}

fn currency_decimal_places(currency: enums::Currency) -> u32 {
    if currency.is_zero_decimal_currency() {
        0
    } else if currency.is_three_decimal_currency() {
        3
    } else {
        2
    }
}

pub fn major_amount_to_minor_units(amount: &str, currency: enums::Currency) -> Option<i64> {
    let decimals = currency_decimal_places(currency);
    let trimmed = amount.trim();
    if trimmed.is_empty() {
        return None;
    }
    let negative = trimmed.starts_with('-');
    let unsigned = trimmed.trim_start_matches('-');
    let mut parts = unsigned.split('.');
    let whole = parts.next()?;
    let fraction = parts.next().unwrap_or("");
    if parts.next().is_some() || whole.is_empty() || !whole.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if !fraction.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if fraction.len() > decimals as usize {
        let extra = fraction.get(decimals as usize..)?;
        if extra.chars().any(|c| c != '0') {
            return None;
        }
    }
    let mut fraction_padded = fraction.chars().take(decimals as usize).collect::<String>();
    while fraction_padded.len() < decimals as usize {
        fraction_padded.push('0');
    }
    let combined = if decimals == 0 {
        whole.to_string()
    } else {
        format!("{whole}{fraction_padded}")
    };
    let value = combined.parse::<i64>().ok()?;
    Some(if negative { -value } else { value })
}

pub fn amounts_match(
    expected_minor: i64,
    currency: enums::Currency,
    cart_amount: &serde_json::Value,
    amount_converter: &dyn common_utils::types::AmountConvertor<Output = StringMajorUnit>,
) -> bool {
    let Some(received) = cart_amount_as_string(cart_amount) else {
        return false;
    };
    let Ok(expected_major) = amount_converter.convert(
        common_utils::types::MinorUnit::new(expected_minor),
        currency,
    ) else {
        return false;
    };
    match (
        major_amount_to_minor_units(&expected_major.get_amount_as_string(), currency),
        major_amount_to_minor_units(&received, currency),
    ) {
        (Some(expected), Some(actual)) => expected == actual,
        _ => false,
    }
}

pub fn map_query_status(
    response: &PaytabsQueryResponse,
    expected_cart_id: &str,
    expected_minor_amount: i64,
    expected_currency: enums::Currency,
    amount_converter: &dyn common_utils::types::AmountConvertor<Output = StringMajorUnit>,
) -> enums::AttemptStatus {
    if response.previous_tran_ref.is_some() {
        return enums::AttemptStatus::Pending;
    }
    let is_sale = response
        .tran_type
        .as_deref()
        .is_some_and(|tran_type| tran_type.eq_ignore_ascii_case("sale"));
    if !is_sale {
        return enums::AttemptStatus::Pending;
    }

    let status = response
        .payment_result
        .as_ref()
        .and_then(|result| result.response_status.as_deref())
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();

    match status.as_str() {
        "A" => {
            let cart_matches = response
                .cart_id
                .as_deref()
                .is_some_and(|cart_id| cart_id == expected_cart_id);
            let currency_matches = response.cart_currency.as_deref().is_some_and(|currency| {
                currency.eq_ignore_ascii_case(&expected_currency.to_string())
            });
            let amount_matches = response.cart_amount.as_ref().is_some_and(|amount| {
                amounts_match(
                    expected_minor_amount,
                    expected_currency,
                    amount,
                    amount_converter,
                )
            });
            if cart_matches && currency_matches && amount_matches {
                enums::AttemptStatus::Charged
            } else {
                enums::AttemptStatus::Pending
            }
        }
        "H" | "P" | "" => enums::AttemptStatus::Pending,
        "D" | "E" | "X" | "C" => enums::AttemptStatus::Failure,
        "V" => enums::AttemptStatus::Voided,
        _ => enums::AttemptStatus::Pending,
    }
}

impl<F, T> TryFrom<ResponseRouterData<F, PaytabsAuthorizeResponse, T, PaymentsResponseData>>
    for RouterData<F, T, PaymentsResponseData>
{
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: ResponseRouterData<F, PaytabsAuthorizeResponse, T, PaymentsResponseData>,
    ) -> Result<Self, Self::Error> {
        if item.response.redirect_url.is_none() || item.response.tran_ref.is_none() {
            return Ok(Self {
                status: enums::AttemptStatus::Failure,
                response: Err(ErrorResponse {
                    code: paytabs_error_code(&item.response.code),
                    message: item
                        .response
                        .message
                        .clone()
                        .unwrap_or_else(|| hyperswitch_interfaces::consts::NO_ERROR_MESSAGE.to_string()),
                    reason: item.response.trace.clone().or(item.response.message.clone()),
                    status_code: item.http_code,
                    attempt_status: Some(enums::AttemptStatus::Failure),
                    connector_transaction_id: item.response.tran_ref.clone(),
                    connector_response_reference_id: item.response.tran_ref.clone(),
                    network_advice_code: None,
                    network_decline_code: None,
                    network_error_message: None,
                    connector_metadata: None,
                }),
                ..item.data
            });
        }

        let tran_ref = item
            .response
            .tran_ref
            .clone()
            .ok_or(errors::ConnectorError::ResponseHandlingFailed)?;
        let redirect_url = item
            .response
            .redirect_url
            .clone()
            .ok_or(errors::ConnectorError::ResponseHandlingFailed)?;

        Ok(Self {
            status: enums::AttemptStatus::AuthenticationPending,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::ConnectorTransactionId(tran_ref.clone()),
                redirection_data: Box::new(Some(RedirectForm::from((
                    Url::parse(&redirect_url)
                        .map_err(|_| errors::ConnectorError::ResponseHandlingFailed)?,
                    common_utils::request::Method::Get,
                )))),
                mandate_reference: Box::new(None),
                connector_metadata: None,
                network_txn_id: None,
                network_txn_link_id: None,
                connector_response_reference_id: Some(tran_ref),
                payment_account_reference: None,
                incremental_authorization_allowed: None,
                authentication_data: None,
                charges: None,
            }),
            ..item.data
        })
    }
}

pub fn sync_router_data_from_query(
    data: PaymentsSyncRouterData,
    response: PaytabsQueryResponse,
    http_code: u16,
    amount_converter: &dyn common_utils::types::AmountConvertor<Output = StringMajorUnit>,
) -> Result<PaymentsSyncRouterData, error_stack::Report<errors::ConnectorError>> {
    if response.tran_ref.is_none() && response.payment_result.is_none() {
        return Ok(PaymentsSyncRouterData {
            status: data.status,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: data.request.connector_transaction_id.clone(),
                redirection_data: Box::new(None),
                mandate_reference: Box::new(None),
                connector_metadata: None,
                network_txn_id: None,
                network_txn_link_id: None,
                connector_response_reference_id: data.request.connector_reference_id.clone(),
                payment_account_reference: None,
                incremental_authorization_allowed: None,
                authentication_data: None,
                charges: None,
            }),
            ..data
        });
    }

    let status = map_query_status(
        &response,
        &data.connector_request_reference_id,
        data.request.amount.get_amount_as_i64(),
        data.request.currency,
        amount_converter,
    );

    let tran_ref = response
        .tran_ref
        .clone()
        .or_else(|| {
            data.request
                .connector_transaction_id
                .get_connector_transaction_id()
                .ok()
        })
        .unwrap_or_default();

    if status == enums::AttemptStatus::Failure {
        let payment_result = response.payment_result.clone();
        return Ok(PaymentsSyncRouterData {
            status,
            response: Err(ErrorResponse {
                code: payment_result
                    .as_ref()
                    .and_then(|result| result.response_code.clone())
                    .unwrap_or_else(|| paytabs_error_code(&response.code)),
                message: payment_result
                    .as_ref()
                    .and_then(|result| result.response_message.clone())
                    .or(response.message.clone())
                    .unwrap_or_else(|| {
                        hyperswitch_interfaces::consts::NO_ERROR_MESSAGE.to_string()
                    }),
                reason: payment_result
                    .as_ref()
                    .and_then(|result| result.response_message.clone())
                    .or(response.message.clone()),
                status_code: http_code,
                attempt_status: Some(enums::AttemptStatus::Failure),
                connector_transaction_id: Some(tran_ref.clone()),
                connector_response_reference_id: Some(tran_ref),
                network_advice_code: None,
                network_decline_code: None,
                network_error_message: None,
                connector_metadata: None,
            }),
            ..data
        });
    }

    Ok(PaymentsSyncRouterData {
        status,
        response: Ok(PaymentsResponseData::TransactionResponse {
            resource_id: ResponseId::ConnectorTransactionId(tran_ref.clone()),
            redirection_data: Box::new(None),
            mandate_reference: Box::new(None),
            connector_metadata: None,
            network_txn_id: response
                .payment_result
                .as_ref()
                .and_then(|result| result.acquirer_rrn.clone()),
            network_txn_link_id: None,
            connector_response_reference_id: Some(tran_ref),
            payment_account_reference: None,
            incremental_authorization_allowed: None,
            authentication_data: None,
            charges: None,
        }),
        ..data
    })
}

pub fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        value.to_string()
    } else {
        value[..value.floor_char_boundary(max_bytes)].to_string()
    }
}

pub fn is_refund_or_follow_up_webhook(body: &PaytabsWebhookBody) -> bool {
    if body.previous_tran_ref.is_some() {
        return true;
    }
    body.tran_type.as_deref().is_some_and(|tran_type| {
        let lowered = tran_type.to_ascii_lowercase();
        lowered != "sale"
    })
}

#[cfg(test)]
mod tests {
    use common_enums::enums::{AttemptStatus, Currency};
    use common_utils::types::StringMajorUnitForConnector;
    use serde_json::json;

    use super::*;

    #[test]
    fn jordan_is_default_host() {
        let resolved = resolve_paytabs_base_url("", &None).unwrap();
        assert_eq!(resolved, PAYTABS_JORDAN_HOST);
    }

    #[test]
    fn global_region_uses_global_host() {
        assert_eq!(
            PaytabsRegion::Global.host(),
            "https://secure-global.paytabs.com"
        );
        assert_ne!(PaytabsRegion::Global.host(), PaytabsRegion::Uae.host());
    }

    #[test]
    fn rejects_free_form_host() {
        let err = resolve_paytabs_base_url("https://evil.example", &None);
        assert!(err.is_err());
    }

    #[test]
    fn jod_keeps_three_decimals() {
        assert_eq!(
            major_amount_to_minor_units("12.350", Currency::JOD),
            Some(12350)
        );
        assert_eq!(
            major_amount_to_minor_units("12.35", Currency::USD),
            Some(1235)
        );
        assert_eq!(
            major_amount_to_minor_units("12.350", Currency::USD),
            Some(1235)
        );
    }

    #[test]
    fn charged_requires_sale_and_matching_cart() {
        let converter = StringMajorUnitForConnector;
        let response = PaytabsQueryResponse {
            tran_ref: Some("TST1".to_string()),
            previous_tran_ref: None,
            tran_type: Some("Sale".to_string()),
            cart_id: Some("cart-1".to_string()),
            cart_currency: Some("JOD".to_string()),
            cart_amount: Some(json!("12.350")),
            payment_result: Some(PaytabsPaymentResult {
                response_status: Some("A".to_string()),
                response_code: None,
                response_message: None,
                acquirer_rrn: None,
            }),
            code: None,
            message: None,
        };
        assert_eq!(
            map_query_status(&response, "cart-1", 12350, Currency::JOD, &converter),
            AttemptStatus::Charged
        );
        assert_eq!(
            map_query_status(&response, "other-cart", 12350, Currency::JOD, &converter),
            AttemptStatus::Pending
        );

        let mut missing_tran_type = response.clone();
        missing_tran_type.tran_type = None;
        assert_eq!(
            map_query_status(
                &missing_tran_type,
                "cart-1",
                12350,
                Currency::JOD,
                &converter
            ),
            AttemptStatus::Pending
        );
    }

    #[test]
    fn hold_and_pending_stay_pending() {
        let converter = StringMajorUnitForConnector;
        for status in ["H", "P", ""] {
            let response = PaytabsQueryResponse {
                tran_ref: Some("TST1".to_string()),
                previous_tran_ref: None,
                tran_type: Some("Sale".to_string()),
                cart_id: Some("cart-1".to_string()),
                cart_currency: Some("USD".to_string()),
                cart_amount: Some(json!("10.00")),
                payment_result: Some(PaytabsPaymentResult {
                    response_status: Some(status.to_string()),
                    response_code: None,
                    response_message: None,
                    acquirer_rrn: None,
                }),
                code: None,
                message: None,
            };
            assert_eq!(
                map_query_status(&response, "cart-1", 1000, Currency::USD, &converter),
                AttemptStatus::Pending
            );
        }
    }

    #[test]
    fn refund_reference_is_not_a_new_success() {
        let converter = StringMajorUnitForConnector;
        let response = PaytabsQueryResponse {
            tran_ref: Some("RFND1".to_string()),
            previous_tran_ref: Some("TST1".to_string()),
            tran_type: Some("Refund".to_string()),
            cart_id: Some("cart-1".to_string()),
            cart_currency: Some("USD".to_string()),
            cart_amount: Some(json!("10.00")),
            payment_result: Some(PaytabsPaymentResult {
                response_status: Some("A".to_string()),
                response_code: None,
                response_message: None,
                acquirer_rrn: None,
            }),
            code: None,
            message: None,
        };
        assert_eq!(
            map_query_status(&response, "cart-1", 1000, Currency::USD, &converter),
            AttemptStatus::Pending
        );
    }

    #[test]
    fn cart_description_truncation_keeps_utf8() {
        let mut description = "a".repeat(127);
        description.push('ا');
        assert_eq!(description.len(), 129);
        assert!(!description.is_char_boundary(128));
        let truncated = truncate_utf8(&description, 128);
        assert_eq!(truncated, "a".repeat(127));
        assert!(truncated.is_char_boundary(truncated.len()));
    }

    #[test]
    fn unexpected_redirect_host_is_rejected() {
        let result = validate_redirect_url_host(
            "https://evil.example/payment/page",
            PAYTABS_JORDAN_HOST,
        );
        assert!(result.is_err());
        let ok = validate_redirect_url_host(
            "https://secure-jordan.paytabs.com/payment/page",
            PAYTABS_JORDAN_HOST,
        );
        assert!(ok.is_ok());
    }
}
