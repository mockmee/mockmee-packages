use zcash_address::{ConversionError, TryFromAddress, unified};
use zcash_protocol::consensus::NetworkType;
use zip321::TransactionRequest;

#[derive(Debug, PartialEq, Eq)]
pub struct PaymentRequest {
    pub address: String,
    pub amount_zat: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid ZIP-321 payment request")]
    InvalidRequest,
    #[error("expected a single Orchard-only Unified Address on Zcash testnet")]
    InvalidRecipient,
    #[error("expected a nonzero payment amount")]
    InvalidAmount,
}

struct OrchardRecipient;

impl TryFromAddress for OrchardRecipient {
    type Error = Error;

    fn try_from_unified(
        _: NetworkType,
        address: unified::Address,
    ) -> Result<Self, ConversionError<Self::Error>> {
        use unified::{Container, Receiver};
        if matches!(address.items().as_slice(), [Receiver::Orchard(_)]) {
            return Ok(Self);
        }
        Err(ConversionError::User(Error::InvalidRecipient))
    }
}

pub fn parse_testnet_invoice(uri: &str) -> Result<PaymentRequest, Error> {
    let request = TransactionRequest::from_uri(uri).map_err(|_| Error::InvalidRequest)?;
    let mut payments = request.payments().values();
    let payment = payments.next().ok_or(Error::InvalidRequest)?;
    if payments.next().is_some() {
        return Err(Error::InvalidRecipient);
    }
    let address = payment.recipient_address();
    address
        .clone()
        .convert_if_network::<OrchardRecipient>(NetworkType::Test)
        .map_err(|_| Error::InvalidRecipient)?;
    let amount_zat = payment.amount().map(u64::from).unwrap_or_default();
    if amount_zat == 0 {
        return Err(Error::InvalidAmount);
    }
    Ok(PaymentRequest {
        address: address.encode(),
        amount_zat,
    })
}
