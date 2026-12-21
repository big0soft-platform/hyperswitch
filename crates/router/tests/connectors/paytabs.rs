use router::types::{self, api};
use test_utils::connector_auth;

use crate::utils::{self, ConnectorActions};

#[derive(Clone, Copy)]
struct PaytabsTest;

impl ConnectorActions for PaytabsTest {}

impl utils::Connector for PaytabsTest {
    fn get_data(&self) -> api::ConnectorData {
        use router::connector::Paytabs;
        utils::construct_connector_data_old(
            Box::new(Paytabs::new()),
            types::Connector::Paytabs,
            api::GetToken::Connector,
            None,
        )
    }

    fn get_auth_token(&self) -> types::ConnectorAuthType {
        utils::to_connector_auth_type(
            connector_auth::ConnectorAuthentication::new()
                .paytabs
                .expect("Missing connector authentication configuration")
                .into(),
        )
    }

    fn get_name(&self) -> String {
        "paytabs".to_string()
    }
}

static CONNECTOR: PaytabsTest = PaytabsTest {};

fn get_default_payment_info() -> Option<utils::PaymentInfo> {
    None
}

fn payment_method_details() -> Option<types::PaymentsAuthorizeData> {
    None
}

#[actix_web::test]
#[ignore = "PayTabs sandbox credentials are required"]
async fn connector_name_is_paytabs() {
    assert_eq!(CONNECTOR.get_name(), "paytabs");
    let _ = get_default_payment_info();
    let _ = payment_method_details();
}
