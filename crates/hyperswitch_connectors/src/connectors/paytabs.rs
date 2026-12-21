pub mod transformers;

use std::sync::LazyLock;

use common_enums::enums;
use common_utils::{
    crypto,
    errors::CustomResult,
    ext_traits::{ByteSliceExt, BytesExt, ValueExt},
    request::{Method, Request, RequestBuilder, RequestContent},
    types::{AmountConvertor, StringMajorUnit, StringMajorUnitForConnector},
};
use error_stack::ResultExt;
use hyperswitch_domain_models::{
    router_data::{AccessToken, ConnectorAuthType, ErrorResponse, RouterData},
    router_flow_types::{
        access_token_auth::AccessTokenAuth,
        payments::{Authorize, Capture, PSync, PaymentMethodToken, Session, SetupMandate, Void},
        refunds::{Execute, RSync},
    },
    router_request_types::{
        AccessTokenRequestData, PaymentMethodTokenizationData, PaymentsAuthorizeData,
        PaymentsCancelData, PaymentsCaptureData, PaymentsSessionData, PaymentsSyncData,
        RefundsData, SetupMandateRequestData,
    },
    router_response_types::{
        ConnectorInfo, PaymentMethodDetails, PaymentsResponseData, RefundsResponseData,
        SupportedPaymentMethods, SupportedPaymentMethodsExt,
    },
    types::{PaymentsAuthorizeRouterData, PaymentsSyncRouterData},
};
use hyperswitch_interfaces::{
    api::{
        self, ConnectorCommon, ConnectorCommonExt, ConnectorIntegration, ConnectorValidation,
    },
    configs::Connectors,
    consts::NO_ERROR_MESSAGE,
    errors,
    events::connector_api_logs::ConnectorEvent,
    types::{self, Response},
    webhooks,
};
use hyperswitch_masking::{ExposeInterface, Mask, PeekInterface, Secret};
use ring::hmac;
use transformers as paytabs;

use crate::{
    constants::headers,
    types::ResponseRouterData,
    utils::{self, convert_amount},
};

#[derive(Clone)]
pub struct Paytabs {
    amount_converter: &'static (dyn AmountConvertor<Output = StringMajorUnit> + Sync),
}

impl Paytabs {
    pub fn new() -> &'static Self {
        &Self {
            amount_converter: &StringMajorUnitForConnector,
        }
    }

    fn endpoint(
        &self,
        connectors: &Connectors,
        connector_meta_data: &Option<common_utils::pii::SecretSerdeValue>,
    ) -> CustomResult<String, errors::ConnectorError> {
        paytabs::resolve_paytabs_base_url(self.base_url(connectors), connector_meta_data)
    }
}

impl api::Payment for Paytabs {}
impl api::PaymentSession for Paytabs {}
impl api::ConnectorAccessToken for Paytabs {}
impl api::MandateSetup for Paytabs {}
impl api::PaymentAuthorize for Paytabs {}
impl api::PaymentSync for Paytabs {}
impl api::PaymentCapture for Paytabs {}
impl api::PaymentVoid for Paytabs {}
impl api::Refund for Paytabs {}
impl api::RefundExecute for Paytabs {}
impl api::RefundSync for Paytabs {}
impl api::PaymentToken for Paytabs {}

impl ConnectorIntegration<PaymentMethodToken, PaymentMethodTokenizationData, PaymentsResponseData>
    for Paytabs
{
}

impl<Flow, Request, Response> ConnectorCommonExt<Flow, Request, Response> for Paytabs
where
    Self: ConnectorIntegration<Flow, Request, Response>,
{
    fn build_headers(
        &self,
        req: &RouterData<Flow, Request, Response>,
        _connectors: &Connectors,
    ) -> CustomResult<Vec<(String, hyperswitch_masking::Maskable<String>)>, errors::ConnectorError>
    {
        let mut header = vec![(
            headers::CONTENT_TYPE.to_string(),
            self.get_content_type().to_string().into(),
        )];
        let mut api_key = self.get_auth_header(&req.connector_auth_type)?;
        header.append(&mut api_key);
        Ok(header)
    }
}

impl ConnectorCommon for Paytabs {
    fn id(&self) -> &'static str {
        "paytabs"
    }

    fn get_currency_unit(&self) -> api::CurrencyUnit {
        api::CurrencyUnit::Base
    }

    fn common_get_content_type(&self) -> &'static str {
        "application/json"
    }

    fn base_url<'a>(&self, connectors: &'a Connectors) -> &'a str {
        connectors.paytabs.base_url.as_ref()
    }

    fn get_auth_header(
        &self,
        auth_type: &ConnectorAuthType,
    ) -> CustomResult<Vec<(String, hyperswitch_masking::Maskable<String>)>, errors::ConnectorError>
    {
        let auth = paytabs::PaytabsAuthType::try_from(auth_type)
            .change_context(errors::ConnectorError::FailedToObtainAuthType)?;
        Ok(vec![(
            headers::AUTHORIZATION.to_string(),
            auth.server_key.peek().to_owned().into_masked(),
        )])
    }

    fn build_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        let response: paytabs::PaytabsErrorResponse = match res
            .response
            .parse_struct("PaytabsErrorResponse")
        {
            Ok(response) => response,
            Err(_) => {
                let error_response =
                    utils::handle_json_response_deserialization_failure(res.clone(), "paytabs")?;
                paytabs::PaytabsErrorResponse {
                    code: Some(serde_json::Value::String(error_response.code)),
                    message: Some(error_response.message),
                    trace: error_response.reason,
                }
            }
        };

        event_builder.map(|i| i.set_response_body(&response));
        router_env::logger::info!(connector_response=?response);

        Ok(ErrorResponse {
            status_code: res.status_code,
            code: paytabs::paytabs_error_code(&response.code),
            message: response
                .message
                .clone()
                .unwrap_or_else(|| NO_ERROR_MESSAGE.to_string()),
            reason: response.trace.or(response.message),
            attempt_status: None,
            connector_transaction_id: None,
            connector_response_reference_id: None,
            network_advice_code: None,
            network_decline_code: None,
            network_error_message: None,
            connector_metadata: None,
        })
    }
}

impl ConnectorValidation for Paytabs {
    fn validate_connector_against_payment_request(
        &self,
        capture_method: Option<enums::CaptureMethod>,
        payment_method: enums::PaymentMethod,
        _pmt: Option<enums::PaymentMethodType>,
    ) -> CustomResult<(), errors::ConnectorError> {
        if payment_method != enums::PaymentMethod::CardRedirect {
            return Err(errors::ConnectorError::NotImplemented(
                "PayTabs phase 1 supports CardRedirect only".to_string(),
            )
            .into());
        }
        let capture_method = capture_method.unwrap_or_default();
        match capture_method {
            enums::CaptureMethod::Automatic | enums::CaptureMethod::SequentialAutomatic => Ok(()),
            enums::CaptureMethod::Manual
            | enums::CaptureMethod::ManualMultiple
            | enums::CaptureMethod::Scheduled => Err(
                utils::construct_not_implemented_error_report(capture_method, self.id()),
            ),
        }
    }

    fn is_webhook_source_verification_mandatory(&self) -> bool {
        true
    }
}

impl ConnectorIntegration<Session, PaymentsSessionData, PaymentsResponseData> for Paytabs {}

impl ConnectorIntegration<AccessTokenAuth, AccessTokenRequestData, AccessToken> for Paytabs {}

impl ConnectorIntegration<SetupMandate, SetupMandateRequestData, PaymentsResponseData> for Paytabs {}

impl ConnectorIntegration<Authorize, PaymentsAuthorizeData, PaymentsResponseData> for Paytabs {
    fn get_headers(
        &self,
        req: &PaymentsAuthorizeRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, hyperswitch_masking::Maskable<String>)>, errors::ConnectorError>
    {
        self.build_headers(req, connectors)
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &PaymentsAuthorizeRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        let endpoint = self.endpoint(connectors, &req.connector_meta_data)?;
        Ok(format!("{endpoint}/payment/request"))
    }

    fn get_request_body(
        &self,
        req: &PaymentsAuthorizeRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let amount = convert_amount(
            self.amount_converter,
            req.request.minor_amount,
            req.request.currency,
        )?;
        let connector_router_data = paytabs::PaytabsRouterData::try_from((amount, req))?;
        let connector_req = paytabs::PaytabsPaymentsRequest::try_from(&connector_router_data)?;
        Ok(RequestContent::Json(Box::new(connector_req)))
    }

    fn build_request(
        &self,
        req: &PaymentsAuthorizeRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Post)
                .url(&types::PaymentsAuthorizeType::get_url(
                    self, req, connectors,
                )?)
                .attach_default_headers()
                .headers(types::PaymentsAuthorizeType::get_headers(
                    self, req, connectors,
                )?)
                .set_body(types::PaymentsAuthorizeType::get_request_body(
                    self, req, connectors,
                )?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &PaymentsAuthorizeRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PaymentsAuthorizeRouterData, errors::ConnectorError> {
        let response: paytabs::PaytabsAuthorizeResponse = res
            .response
            .parse_struct("Paytabs PaymentsAuthorizeResponse")
            .change_context(errors::ConnectorError::ResponseDeserializationFailed)?;
        event_builder.map(|i| i.set_response_body(&response));
        router_env::logger::info!(connector_response=?response);

        if let Some(redirect_url) = response.redirect_url.as_deref() {
            let metadata = paytabs::PaytabsConnectorMetadata::try_from(&data.connector_meta_data)?;
            if let Some(region) = metadata.region {
                paytabs::validate_redirect_url_host(redirect_url, region.host())?;
            } else {
                paytabs::validate_redirect_url_against_allowlist(redirect_url)?;
            }
        }

        RouterData::try_from(ResponseRouterData {
            response,
            data: data.clone(),
            http_code: res.status_code,
        })
    }

    fn get_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        self.build_error_response(res, event_builder)
    }
}

impl ConnectorIntegration<PSync, PaymentsSyncData, PaymentsResponseData> for Paytabs {
    fn get_headers(
        &self,
        req: &PaymentsSyncRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, hyperswitch_masking::Maskable<String>)>, errors::ConnectorError>
    {
        self.build_headers(req, connectors)
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &PaymentsSyncRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        let endpoint = self.endpoint(connectors, &req.connector_meta_data)?;
        Ok(format!("{endpoint}/payment/query"))
    }

    fn get_request_body(
        &self,
        req: &PaymentsSyncRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let connector_req = paytabs::PaytabsQueryRequest::try_from_sync(req)?;
        Ok(RequestContent::Json(Box::new(connector_req)))
    }

    fn build_request(
        &self,
        req: &PaymentsSyncRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Post)
                .url(&types::PaymentsSyncType::get_url(self, req, connectors)?)
                .attach_default_headers()
                .headers(types::PaymentsSyncType::get_headers(self, req, connectors)?)
                .set_body(types::PaymentsSyncType::get_request_body(
                    self, req, connectors,
                )?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &PaymentsSyncRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PaymentsSyncRouterData, errors::ConnectorError> {
        let parsed: Result<paytabs::PaytabsQueryResponse, _> =
            res.response.parse_struct("Paytabs PaymentsSyncResponse");
        match parsed {
            Ok(response) => {
                event_builder.map(|i| i.set_response_body(&response));
                router_env::logger::info!(connector_response=?response);
                paytabs::sync_router_data_from_query(
                    data.clone(),
                    response,
                    res.status_code,
                    self.amount_converter,
                )
            }
            Err(_) => Ok(PaymentsSyncRouterData {
                status: data.status,
                ..data.clone()
            }),
        }
    }

    fn get_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        let mut error = self.build_error_response(res, event_builder)?;
        // Query outages must not fail a payment that may already have succeeded.
        error.attempt_status = None;
        Ok(error)
    }
}

impl ConnectorIntegration<Capture, PaymentsCaptureData, PaymentsResponseData> for Paytabs {}

impl ConnectorIntegration<Void, PaymentsCancelData, PaymentsResponseData> for Paytabs {}

impl ConnectorIntegration<Execute, RefundsData, RefundsResponseData> for Paytabs {}

impl ConnectorIntegration<RSync, RefundsData, RefundsResponseData> for Paytabs {}

fn webhook_signature_header(
    request: &webhooks::IncomingWebhookRequestDetails<'_>,
) -> CustomResult<String, errors::ConnectorError> {
    request
        .headers
        .get("signature")
        .ok_or(errors::ConnectorError::WebhookSignatureNotFound)?
        .to_str()
        .map(|value| value.trim().to_ascii_lowercase())
        .map_err(|_| errors::ConnectorError::WebhookSignatureNotFound.into())
}

fn webhook_hmac_secret(
    connector_webhook_details: Option<common_utils::pii::SecretSerdeValue>,
    connector_account_details: &crypto::Encryptable<Secret<serde_json::Value>>,
) -> CustomResult<Vec<u8>, errors::ConnectorError> {
    if let Some(details) = connector_webhook_details {
        if let Ok(webhook_details) =
            details.parse_value::<api_models::admin::MerchantConnectorWebhookDetails>(
                "MerchantConnectorWebhookDetails",
            )
        {
            let secret = webhook_details.merchant_secret.expose();
            if !secret.is_empty() {
                return Ok(secret.into_bytes());
            }
        }
    }

    let auth_type: ConnectorAuthType = connector_account_details
        .clone()
        .parse_value("ConnectorAuthType")
        .change_context(errors::ConnectorError::WebhookSourceVerificationFailed)?;
    let auth = paytabs::PaytabsAuthType::try_from(&auth_type)?;
    Ok(auth.server_key.peek().as_bytes().to_vec())
}

#[async_trait::async_trait]
impl webhooks::IncomingWebhook for Paytabs {
    fn get_webhook_source_verification_algorithm(
        &self,
        _request: &webhooks::IncomingWebhookRequestDetails<'_>,
    ) -> CustomResult<Box<dyn crypto::VerifySignature + Send>, errors::ConnectorError> {
        Ok(Box::new(crypto::HmacSha256))
    }

    fn get_webhook_source_verification_signature(
        &self,
        request: &webhooks::IncomingWebhookRequestDetails<'_>,
        _connector_webhook_secrets: &api_models::webhooks::ConnectorWebhookSecrets,
    ) -> CustomResult<Vec<u8>, errors::ConnectorError> {
        let signature = webhook_signature_header(request)?;
        hex::decode(signature).change_context(errors::ConnectorError::WebhookSignatureNotFound)
    }

    fn get_webhook_source_verification_message(
        &self,
        request: &webhooks::IncomingWebhookRequestDetails<'_>,
        _merchant_id: &common_utils::id_type::MerchantId,
        _connector_webhook_secrets: &api_models::webhooks::ConnectorWebhookSecrets,
    ) -> CustomResult<Vec<u8>, errors::ConnectorError> {
        Ok(request.body.to_vec())
    }

    async fn verify_webhook_source(
        &self,
        request: &webhooks::IncomingWebhookRequestDetails<'_>,
        _merchant_id: &common_utils::id_type::MerchantId,
        connector_webhook_details: Option<common_utils::pii::SecretSerdeValue>,
        connector_account_details: crypto::Encryptable<Secret<serde_json::Value>>,
        _connector_name: &str,
    ) -> CustomResult<bool, errors::ConnectorError> {
        let signature_hex = webhook_signature_header(request)?;
        let signature = hex::decode(signature_hex)
            .change_context(errors::ConnectorError::WebhookSignatureNotFound)?;
        let secret = webhook_hmac_secret(connector_webhook_details, &connector_account_details)?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
        hmac::verify(&key, request.body, &signature)
            .map(|_| true)
            .map_err(|_| errors::ConnectorError::WebhookSourceVerificationFailed.into())
    }

    fn get_webhook_object_reference_id(
        &self,
        request: &webhooks::IncomingWebhookRequestDetails<'_>,
    ) -> CustomResult<api_models::webhooks::ObjectReferenceId, errors::ConnectorError> {
        let body: paytabs::PaytabsWebhookBody = request
            .body
            .parse_struct("PaytabsWebhookBody")
            .change_context(errors::ConnectorError::WebhookReferenceIdNotFound)?;
        let tran_ref = body
            .tran_ref
            .ok_or(errors::ConnectorError::WebhookReferenceIdNotFound)?;
        Ok(api_models::webhooks::ObjectReferenceId::PaymentId(
            api_models::payments::PaymentIdType::ConnectorTransactionId(tran_ref),
        ))
    }

    fn get_webhook_event_type(
        &self,
        request: &webhooks::IncomingWebhookRequestDetails<'_>,
        _context: Option<&webhooks::WebhookContext>,
    ) -> CustomResult<api_models::webhooks::IncomingWebhookEvent, errors::ConnectorError> {
        let body: paytabs::PaytabsWebhookBody = request
            .body
            .parse_struct("PaytabsWebhookBody")
            .change_context(errors::ConnectorError::WebhookEventTypeNotFound)?;
        if paytabs::is_refund_or_follow_up_webhook(&body) {
            Ok(api_models::webhooks::IncomingWebhookEvent::EventNotSupported)
        } else {
            // Settlement happens only after PSync queries PayTabs.
            Ok(api_models::webhooks::IncomingWebhookEvent::PaymentIntentProcessing)
        }
    }

    fn get_webhook_resource_object(
        &self,
        request: &webhooks::IncomingWebhookRequestDetails<'_>,
    ) -> CustomResult<Box<dyn hyperswitch_masking::ErasedMaskSerialize>, errors::ConnectorError>
    {
        let body: paytabs::PaytabsWebhookBody = request
            .body
            .parse_struct("PaytabsWebhookBody")
            .change_context(errors::ConnectorError::WebhookResourceObjectNotFound)?;
        Ok(Box::new(body))
    }
}

impl api::ConnectorSpecifications for Paytabs {
    fn get_connector_about(&self) -> Option<&'static ConnectorInfo> {
        Some(&PAYTABS_CONNECTOR_INFO)
    }

    fn get_supported_payment_methods(&self) -> Option<&'static SupportedPaymentMethods> {
        Some(&*PAYTABS_SUPPORTED_PAYMENT_METHODS)
    }

    fn get_supported_webhook_flows(&self) -> Option<&'static [enums::EventClass]> {
        Some(&PAYTABS_SUPPORTED_WEBHOOK_FLOWS)
    }
}

static PAYTABS_SUPPORTED_PAYMENT_METHODS: LazyLock<SupportedPaymentMethods> =
    LazyLock::new(|| {
        let supported_capture_methods = vec![
            enums::CaptureMethod::Automatic,
            enums::CaptureMethod::SequentialAutomatic,
        ];
        let mut supported = SupportedPaymentMethods::new();
        supported.add(
            enums::PaymentMethod::CardRedirect,
            enums::PaymentMethodType::CardRedirect,
            PaymentMethodDetails {
                mandates: enums::FeatureStatus::NotSupported,
                refunds: enums::FeatureStatus::NotSupported,
                supported_capture_methods,
                specific_features: None,
            },
        );
        supported
    });

static PAYTABS_CONNECTOR_INFO: ConnectorInfo = ConnectorInfo {
    display_name: "PayTabs",
    description: "PayTabs Hosted Payment Page connector for sale transactions",
    connector_type: enums::HyperswitchConnectorCategory::PaymentGateway,
    integration_status: enums::ConnectorIntegrationStatus::Alpha,
};

static PAYTABS_SUPPORTED_WEBHOOK_FLOWS: [enums::EventClass; 1] = [enums::EventClass::Payments];
